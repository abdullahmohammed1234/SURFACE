import { describe, expect, it } from 'vitest';
import { OsvClient } from '../src/engines/vulntrace/osv.js';
import type { OsvFetch, OsvQueryPackage } from '../src/engines/vulntrace/osv.js';
import { createMockOsv, LODASH_GHSA, OSV_MATCHES, OSV_RECORDS } from './fixtures.js';

function pkg(name: string, version: string): OsvQueryPackage {
  return { name, version, purl: `pkg:npm/${name}@${version}`, ecosystem: 'npm' };
}

const FAST = { retryDelayMs: 0, timeoutMs: 1000 };

describe('OsvClient', () => {
  it('returns matches, no-match results and full records', async () => {
    const mock = createMockOsv({ matches: { 'lodash@4.17.20': ['GHSA-35jh-r3h4-6jhm', 'GHSA-29mw-wpgm-hmr9'] } });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl });
    const result = await client.query([pkg('lodash', '4.17.20'), pkg('left-pad', '1.3.0')]);

    const lodash = result.outcomes.get('pkg:npm/lodash@4.17.20');
    expect(lodash?.status).toBe('vulnerable');
    // Only advisories whose full record was retrieved are kept; the missing one is reported.
    expect(lodash?.vulnIds).toEqual(['GHSA-35jh-r3h4-6jhm']);
    expect(result.warnings.some((w) => w.includes('GHSA-29mw-wpgm-hmr9'))).toBe(true);
    const clean = result.outcomes.get('pkg:npm/left-pad@1.3.0');
    expect(clean?.status).toBe('clean');
    expect(clean?.vulnIds).toEqual([]);
    // The second advisory id is absent from the mock record table -> partial data, not silent success.
    expect(result.records.has('GHSA-35jh-r3h4-6jhm')).toBe(true);
    expect(result.records.has('GHSA-29mw-wpgm-hmr9')).toBe(false);
    expect(lodash?.status).toBe('vulnerable');
  });

  it('distinguishes a clean package from a failed detail lookup', async () => {
    const mock = createMockOsv({
      matches: { 'a@1.0.0': ['GHSA-MISSING'], 'b@1.0.0': [] },
    });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl });
    const result = await client.query([pkg('a', '1.0.0'), pkg('b', '1.0.0')]);
    const a = result.outcomes.get('pkg:npm/a@1.0.0');
    expect(a?.status).toBe('failed');
    expect(a?.error).toContain('GHSA-MISSING');
    expect(result.outcomes.get('pkg:npm/b@1.0.0')?.status).toBe('clean');
    expect(result.errors.some((e) => e.includes('GHSA-MISSING'))).toBe(true);
    expect(result.warnings.length).toBe(0);
  });

  it('deduplicates identical packages and splits large queries into batches', async () => {
    const mock = createMockOsv({ matches: {} });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl, batchSize: 100 });
    const packages: OsvQueryPackage[] = [];
    for (let i = 0; i < 250; i++) packages.push(pkg(`p${i}`, '1.0.0'));
    // 50 duplicates on top.
    for (let i = 0; i < 50; i++) packages.push(pkg(`p${i}`, '1.0.0'));
    const result = await client.query(packages);
    expect(mock.calls.queryBatch).toBe(3);
    expect(result.stats.packages).toBe(300);
    expect(result.stats.uniquePackages).toBe(250);
    expect(result.stats.duplicateQueriesAvoided).toBe(50);
    expect(result.stats.queries).toBe(250);
    expect(result.stats.batchCount).toBe(3);
    expect(result.outcomes.size).toBe(250);
    expect(result.stats.requests).toBe(3);
  });

  it('retries HTTP 500 and reports a failed package when all retries fail', async () => {
    let failures = 0;
    const mock = createMockOsv({
      onQueryBatch: (_queries, call) => {
        if (call === 1) {
          failures += 1;
          return new Response('server error', { status: 500 });
        }
        return null;
      },
    });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl, retries: 1 });
    const result = await client.query([pkg('lodash', '4.17.20')]);
    expect(failures).toBe(1);
    expect(mock.calls.queryBatch).toBe(2);
    expect(result.outcomes.get('pkg:npm/lodash@4.17.20')?.status).toBe('vulnerable');
    expect(result.errors).toEqual([]);

    const alwaysFail = createMockOsv({ onQueryBatch: () => new Response('down', { status: 503 }) });
    const failingClient = new OsvClient({ ...FAST, fetchImpl: alwaysFail.fetchImpl, retries: 2 });
    const failed = await failingClient.query([pkg('lodash', '4.17.20'), pkg('express', '4.18.2')]);
    expect(alwaysFail.calls.queryBatch).toBe(3);
    expect(failed.outcomes.get('pkg:npm/lodash@4.17.20')?.status).toBe('failed');
    expect(failed.outcomes.get('pkg:npm/express@4.18.2')?.status).toBe('failed');
    expect(failed.stats.failedBatches).toBe(1);
    expect(failed.errors[0]).toContain('HTTP 503');
    // A failed query is never reported as clean.
    expect([...failed.outcomes.values()].some((o) => o.status === 'clean')).toBe(false);
  });

  it('retries HTTP 429 and respects Retry-After', async () => {
    const mock = createMockOsv({
      onQueryBatch: (_queries, call) => {
        if (call === 1) {
          const res = new Response('slow down', { status: 429 });
          res.headers.set('retry-after', '0');
          return res;
        }
        return null;
      },
    });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl, retries: 1 });
    const result = await client.query([pkg('lodash', '4.17.20')]);
    expect(result.outcomes.get('pkg:npm/lodash@4.17.20')?.status).toBe('vulnerable');
  });

  it('treats a timeout as a failed query', async () => {
    const hangingFetch = ((_input: string | URL | Request, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const error = new Error('The operation was aborted');
          error.name = 'AbortError';
          reject(error);
        });
      })) as OsvFetch;
    const client = new OsvClient({ fetchImpl: hangingFetch, timeoutMs: 20, retries: 0, retryDelayMs: 0 });
    const result = await client.query([pkg('lodash', '4.17.20')]);
    const outcome = result.outcomes.get('pkg:npm/lodash@4.17.20');
    expect(outcome?.status).toBe('failed');
    expect(outcome?.error).toContain('timed out');
    expect(result.errors.length).toBe(1);
  });

  it('rejects invalid external responses', async () => {
    const cases: Array<() => Response> = [
      () => new Response('not json', { status: 200 }),
      () => new Response(JSON.stringify({ results: 'nope' }), { status: 200 }),
      // Result count does not match query count.
      () => new Response(JSON.stringify({ results: [] }), { status: 200 }),
      // Vulnerability entry without id.
      () => new Response(JSON.stringify({ results: [{ vulns: [{ modified: 'x' }] }] }), { status: 200 }),
    ];
    for (const makeResponse of cases) {
      const client = new OsvClient({ ...FAST, fetchImpl: (async () => makeResponse()) as unknown as OsvFetch, retries: 0 });
      const result = await client.query([pkg('lodash', '4.17.20')]);
      expect(result.outcomes.get('pkg:npm/lodash@4.17.20')?.status).toBe('failed');
      expect(result.stats.failedBatches).toBe(1);
    }
  });

  it('rejects a record whose id does not match the requested id', async () => {
    const mock = createMockOsv({ onRecord: () => new Response(JSON.stringify(LODASH_GHSA), { status: 200 }) });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl });
    const result = await client.query([pkg('lodash', '4.17.20')]);
    // Requested GHSA-35jh-r3h4-6jhm, record returned matches this one; now force a mismatch:
    expect(result.records.has('GHSA-35jh-r3h4-6jhm')).toBe(true);

    const mismatch = createMockOsv({ onRecord: () => new Response(JSON.stringify({ ...LODASH_GHSA, id: 'GHSA-other' }), { status: 200 }) });
    const client2 = new OsvClient({ ...FAST, fetchImpl: mismatch.fetchImpl });
    const result2 = await client2.query([pkg('lodash', '4.17.20')]);
    expect(result2.records.size).toBe(0);
    expect(result2.outcomes.get('pkg:npm/lodash@4.17.20')?.status).toBe('failed');
  });

  it('enforces the record limit and marks un-fetched advisories as failed', async () => {
    const mock = createMockOsv({ matches: { 'lodash@4.17.20': ['GHSA-35jh-r3h4-6jhm', 'GHSA-xvch-5gv4-984h'] } });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl, maxRecords: 1 });
    const result = await client.query([pkg('lodash', '4.17.20')]);
    expect(result.records.size).toBe(1);
    expect(result.errors.some((e) => e.includes('detail limit'))).toBe(true);
    expect(result.outcomes.get('pkg:npm/lodash@4.17.20')?.vulnIds).toEqual(['GHSA-35jh-r3h4-6jhm']);
  });

  it('sends ecosystem-specific queries with exact versions', async () => {
    const mock = createMockOsv({ matches: OSV_MATCHES, records: OSV_RECORDS });
    const client = new OsvClient({ ...FAST, fetchImpl: mock.fetchImpl });
    await client.query([pkg('lodash', '4.17.20')]);
    const body = JSON.parse(mock.calls.bodies[0] as string) as { queries: Array<{ package: { name: string; ecosystem: string }; version: string }> };
    expect(body.queries).toEqual([{ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' }]);
  });
});
