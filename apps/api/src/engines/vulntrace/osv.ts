/**
 * OSV.dev client (VULNTRACE).
 *
 * Uses POST /v1/querybatch for package coordinates and GET /v1/vulns/{id}
 * for full records. Every response is validated. A failed query is never
 * reported as "no known vulnerabilities".
 */

export type OsvFetch = typeof fetch;

export interface OsvQueryPackage {
  name: string;
  version: string;
  purl: string;
  ecosystem: 'npm';
}

export type OsvPackageStatus = 'vulnerable' | 'clean' | 'failed';

export interface OsvPackageOutcome {
  purl: string;
  name: string;
  version: string;
  status: OsvPackageStatus;
  vulnIds: string[];
  error?: string;
}

export type OsvVulnRecord = Record<string, unknown> & { id: string };

export interface OsvQueryStats {
  packages: number;
  uniquePackages: number;
  duplicateQueriesAvoided: number;
  queries: number;
  batchCount: number;
  failedBatches: number;
  detailRequests: number;
  detailFailures: number;
  requests: number;
  requestsFailed: number;
  durationMs: number;
}

export interface OsvQueryResult {
  outcomes: Map<string, OsvPackageOutcome>;
  records: Map<string, OsvVulnRecord>;
  stats: OsvQueryStats;
  queriedAt: string;
  warnings: string[];
  errors: string[];
}

export interface OsvClientOptions {
  baseUrl?: string;
  fetchImpl?: OsvFetch;
  timeoutMs?: number;
  batchSize?: number;
  retries?: number;
  retryDelayMs?: number;
  maxRecords?: number;
  concurrency?: number;
  now?: () => Date;
}

const MAX_BATCH_SIZE = 1000;

class OsvRequestError extends Error {
  readonly retryable: boolean;
  constructor(message: string, retryable: boolean) {
    super(message);
    this.name = 'OsvRequestError';
    this.retryable = retryable;
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function mapWithConcurrency<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (true) {
      const index = next++;
      if (index >= items.length) return;
      results[index] = await fn(items[index] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return results;
}

export class OsvClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: OsvFetch;
  private readonly timeoutMs: number;
  private readonly batchSize: number;
  private readonly retries: number;
  private readonly retryDelayMs: number;
  private readonly maxRecords: number;
  private readonly concurrency: number;
  private readonly now: () => Date;

  constructor(options: OsvClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? 'https://api.osv.dev').replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 8000;
    this.batchSize = Math.min(Math.max(options.batchSize ?? 100, 1), MAX_BATCH_SIZE);
    this.retries = Math.max(options.retries ?? 2, 0);
    this.retryDelayMs = options.retryDelayMs ?? 400;
    this.maxRecords = options.maxRecords ?? 500;
    this.concurrency = Math.min(Math.max(options.concurrency ?? 4, 1), 8);
    this.now = options.now ?? (() => new Date());
  }

  async query(packages: OsvQueryPackage[]): Promise<OsvQueryResult> {
    const started = Date.now();
    const warnings: string[] = [];
    const errors: string[] = [];

    const unique = new Map<string, OsvQueryPackage>();
    for (const pkg of packages) {
      if (!unique.has(pkg.purl)) unique.set(pkg.purl, pkg);
    }
    const list = [...unique.values()].sort((a, b) => a.purl.localeCompare(b.purl));
    const outcomes = new Map<string, OsvPackageOutcome>();
    const records = new Map<string, OsvVulnRecord>();
    const stats: OsvQueryStats = {
      packages: packages.length,
      uniquePackages: list.length,
      duplicateQueriesAvoided: packages.length - list.length,
      queries: 0,
      batchCount: 0,
      failedBatches: 0,
      detailRequests: 0,
      detailFailures: 0,
      requests: 0,
      requestsFailed: 0,
      durationMs: 0,
    };

    const batches: OsvQueryPackage[][] = [];
    for (let i = 0; i < list.length; i += this.batchSize) batches.push(list.slice(i, i + this.batchSize));

    for (const batch of batches) {
      stats.batchCount += 1;
      stats.queries += batch.length;
      const requestedAt = this.now().toISOString();
      let results: Array<{ vulnIds: string[] }>;
      try {
        results = await this.queryBatch(batch, stats);
      } catch (error) {
        stats.failedBatches += 1;
        const message = error instanceof Error ? error.message : String(error);
        errors.push(`OSV query batch failed (${batch.length} packages): ${message}`);
        for (const pkg of batch) {
          outcomes.set(pkg.purl, { purl: pkg.purl, name: pkg.name, version: pkg.version, status: 'failed', vulnIds: [], error: `OSV query failed: ${message}` });
        }
        continue;
      }
      results.forEach((entry, index) => {
        const pkg = batch[index];
        if (!pkg) return;
        if (entry.vulnIds.length === 0) {
          outcomes.set(pkg.purl, {
            purl: pkg.purl,
            name: pkg.name,
            version: pkg.version,
            status: 'clean',
            vulnIds: [],
            ...(requestedAt ? {} : {}),
          });
        } else {
          outcomes.set(pkg.purl, { purl: pkg.purl, name: pkg.name, version: pkg.version, status: 'vulnerable', vulnIds: entry.vulnIds });
        }
      });
    }

    // Full records for every unique advisory id, with a cap.
    const allIds = [...new Set([...outcomes.values()].flatMap((o) => o.vulnIds))].sort();
    const idsToFetch = allIds.slice(0, this.maxRecords);
    if (allIds.length > idsToFetch.length) {
      errors.push(`Advisory detail limit reached: fetched ${idsToFetch.length} of ${allIds.length} records. Results for the remaining advisories are marked as failed queries.`);
    }
    const failedDetailIds = new Set<string>();
    const fetched = await mapWithConcurrency(idsToFetch, this.concurrency, async (id) => {
      try {
        const record = await this.fetchRecord(id, stats);
        return { id, record };
      } catch (error) {
        failedDetailIds.add(id);
        stats.detailFailures += 1;
        const message = error instanceof Error ? error.message : String(error);
        errors.push(`OSV advisory ${id} could not be retrieved: ${message}`);
        return { id, record: null };
      }
    });
    for (const item of fetched) {
      if (item.record) records.set(item.id, item.record);
    }
    for (const id of allIds.slice(idsToFetch.length)) failedDetailIds.add(id);

    // Re-evaluate packages whose advisories could not be fully retrieved.
    for (const outcome of outcomes.values()) {
      if (outcome.status !== 'vulnerable') continue;
      const missing = outcome.vulnIds.filter((id) => !records.has(id));
      if (missing.length === 0) continue;
      if (missing.length === outcome.vulnIds.length) {
        outcome.status = 'failed';
        outcome.error = `OSV advisory details were unavailable for: ${missing.join(', ')}.`;
        outcome.vulnIds = [];
      } else {
        warnings.push(`Partial advisory data for ${outcome.name}@${outcome.version}: ${missing.join(', ')} could not be retrieved.`);
        outcome.vulnIds = outcome.vulnIds.filter((id) => records.has(id));
      }
    }

    stats.durationMs = Date.now() - started;
    return { outcomes, records, stats, queriedAt: this.now().toISOString(), warnings, errors };
  }

  private async request(url: string, init: RequestInit, stats: OsvQueryStats): Promise<unknown> {
    let lastError: OsvRequestError | null = null;
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      stats.requests += 1;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const response = await this.fetchImpl(url, { ...init, signal: controller.signal });
        if (response.status === 429 || response.status >= 500) {
          const retryAfter = Number(response.headers.get('retry-after'));
          lastError = new OsvRequestError(`OSV responded with HTTP ${response.status}`, true);
          if (attempt < this.retries) {
            const backoff = this.retryDelayMs * 2 ** attempt + (Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, 5) * 1000 : 0);
            await sleep(backoff);
            continue;
          }
          throw lastError;
        }
        if (!response.ok) {
          stats.requestsFailed += 1;
          throw new OsvRequestError(`OSV responded with HTTP ${response.status}`, false);
        }
        const text = await response.text();
        try {
          return JSON.parse(text) as unknown;
        } catch {
          throw new OsvRequestError('OSV returned a response that is not valid JSON', false);
        }
      } catch (error) {
        if (error instanceof OsvRequestError) {
          lastError = error;
          if (!error.retryable || attempt >= this.retries) {
            stats.requestsFailed += 1;
            throw error;
          }
          await sleep(this.retryDelayMs * 2 ** attempt);
          continue;
        }
        const aborted = error instanceof Error && (error.name === 'AbortError' || error.name === 'TimeoutError');
        lastError = new OsvRequestError(aborted ? `OSV request timed out after ${this.timeoutMs} ms` : `OSV request failed: ${error instanceof Error ? error.message : String(error)}`, true);
        if (attempt >= this.retries) {
          stats.requestsFailed += 1;
          throw lastError;
        }
        await sleep(this.retryDelayMs * 2 ** attempt);
      } finally {
        clearTimeout(timer);
      }
    }
    stats.requestsFailed += 1;
    throw lastError ?? new OsvRequestError('OSV request failed', false);
  }

  private async queryBatch(batch: OsvQueryPackage[], stats: OsvQueryStats): Promise<Array<{ vulnIds: string[] }>> {
    const body = JSON.stringify({
      queries: batch.map((pkg) => ({
        version: pkg.version,
        package: { name: pkg.name, ecosystem: pkg.ecosystem },
      })),
    });
    const data = await this.request(`${this.baseUrl}/v1/querybatch`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }, stats);
    if (data === null || typeof data !== 'object' || Array.isArray(data)) {
      throw new OsvRequestError('OSV querybatch response is not an object', false);
    }
    const results = (data as { results?: unknown }).results;
    if (!Array.isArray(results) || results.length !== batch.length) {
      throw new OsvRequestError('OSV querybatch response does not match the number of queries', false);
    }
    return results.map((entry: unknown) => {
      if (entry === null || entry === undefined) return { vulnIds: [] };
      if (typeof entry !== 'object' || Array.isArray(entry)) {
        throw new OsvRequestError('OSV querybatch returned an invalid result entry', false);
      }
      const vulns = (entry as { vulns?: unknown }).vulns;
      if (vulns === undefined || vulns === null) return { vulnIds: [] };
      if (!Array.isArray(vulns)) throw new OsvRequestError('OSV querybatch returned an invalid "vulns" field', false);
      const ids: string[] = [];
      for (const v of vulns) {
        if (v === null || typeof v !== 'object' || typeof (v as { id?: unknown }).id !== 'string') {
          throw new OsvRequestError('OSV querybatch returned a vulnerability without an id', false);
        }
        ids.push((v as { id: string }).id);
      }
      return { vulnIds: [...new Set(ids)].sort() };
    });
  }

  private async fetchRecord(id: string, stats: OsvQueryStats): Promise<OsvVulnRecord> {
    stats.detailRequests += 1;
    const data = await this.request(`${this.baseUrl}/v1/vulns/${encodeURIComponent(id)}`, { method: 'GET' }, stats);
    if (data === null || typeof data !== 'object' || Array.isArray(data)) {
      throw new OsvRequestError('OSV advisory record is not an object', false);
    }
    const record = data as Record<string, unknown>;
    if (typeof record.id !== 'string' || record.id.length === 0) {
      throw new OsvRequestError('OSV advisory record has no id', false);
    }
    if (record.id !== id) {
      throw new OsvRequestError(`OSV advisory record id mismatch (expected ${id})`, false);
    }
    return record as OsvVulnRecord;
  }
}
