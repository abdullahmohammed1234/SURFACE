import { z } from 'zod';
import { canonicalJson, stableHash } from '@surface/shared';
import { parseCsvTable } from '../privilege/parser.js';

/**
 * GHOSTPRINT observation parser.
 *
 * GHOSTPRINT analyzes only authorized organizational exposure observations
 * supplied through a JSON bundle or a CSV file. It never performs network
 * discovery, crawling, scanning or collection. Files are parsed as data only.
 *
 * Two formats are accepted:
 * 1. JSON bundle: `{ schema_version?, asset_name?, reference_date?, source?,
 *    collection_method?, coverage?, organization_id?, observations: [...] }`.
 * 2. CSV: header with a `record_type` column and observation rows; `metadata`
 *    is a JSON object cell.
 *
 * Both formats normalize into the same observation dataset. Malformed, unknown,
 * duplicate or inconsistent records reject the whole import with an issue list.
 * An empty import is rejected: it is never treated as proof that no exposure
 * exists.
 */

export const GHOSTPRINT_CATEGORIES = ['public_information', 'domain_email', 'metadata_documents', 'digital_footprint'] as const;
export type GhostprintCategory = (typeof GHOSTPRINT_CATEGORIES)[number];
export type GhostprintCoverageMode = 'snapshot' | 'partial' | 'incremental';

/**
 * Explicit coverage semantics for an import.
 *
 * snapshot    Full authoritative snapshot. Missing findings inside the assessed
 *             scope may auto-resolve. With no declared categories/domains the
 *             whole organization is authoritative and all observations are replaced.
 * partial     Partial snapshot. Observations inside the assessed scope replace
 *             earlier ones; missing findings inside that scope may auto-resolve.
 *             Observations and findings outside the assessed scope are kept.
 * incremental Observations are merged by fingerprint. No finding auto-resolves.
 *
 * Assessed scope = declared coverage categories/domains when supplied, else the
 * categories and domains present in the uploaded observations. A CSV import
 * has no coverage metadata and is always treated as a partial snapshot over
 * the categories and domains it contains.
 */
export interface GhostprintCoverageScope {
  mode: GhostprintCoverageMode;
  categories: GhostprintCategory[];
  domains: string[];
  /** True when the import is authoritative for the whole organization. */
  fullOrganization: boolean;
  source: 'declared' | 'derived';
}

export const GHOSTPRINT_RECORD_TYPES = [
  'public_contact',
  'internal_metadata',
  'public_document',
  'information_disclosure',
  'internal_system_reference',
  'dns_observation',
  'document_metadata',
  'digital_footprint',
  'domain_identity',
  'obsolete_record',
] as const;
export type GhostprintRecordType = (typeof GHOSTPRINT_RECORD_TYPES)[number];

export const GHOSTPRINT_COLLECTION_METHODS = [
  'manual_assessment',
  'authorized_export',
  'document_review',
  'dns_resolver',
  'third_party_report',
  'other',
] as const;
export type GhostprintCollectionMethod = (typeof GHOSTPRINT_COLLECTION_METHODS)[number];

export const GHOSTPRINT_CATEGORY_BY_TYPE: Record<GhostprintRecordType, GhostprintCategory> = {
  public_contact: 'public_information',
  internal_metadata: 'public_information',
  public_document: 'public_information',
  information_disclosure: 'public_information',
  internal_system_reference: 'public_information',
  dns_observation: 'domain_email',
  document_metadata: 'metadata_documents',
  digital_footprint: 'digital_footprint',
  domain_identity: 'digital_footprint',
  obsolete_record: 'digital_footprint',
};

export type GhostprintObservationStatus = 'observed' | 'inferred_exposure' | 'missing_evidence' | 'unverified_hypothesis';

export interface GhostprintObservation {
  fingerprint: string;
  externalId: string | null;
  recordType: GhostprintRecordType;
  category: GhostprintCategory;
  domain: string;
  assetId: string | null;
  source: string;
  sourceUrl: string | null;
  observedAt: string;
  referenceDate: string;
  description: string;
  evidence: string;
  metadata: Record<string, unknown>;
  confidence: number | null;
  collectionMethod: GhostprintCollectionMethod;
}

export interface GhostprintDataset {
  format: 'json' | 'csv';
  assetName: string | null;
  referenceDate: string;
  coverageProvided: {
    complete: boolean | null;
    mode: GhostprintCoverageMode | null;
    note: string | null;
    domains: string[];
    categories: GhostprintCategory[];
    methods: string[];
  } | null;
  coverageScope: GhostprintCoverageScope;
  observations: GhostprintObservation[];
  warnings: string[];
  coverageGaps: string[];
}

export interface GhostprintIssue {
  path: string;
  message: string;
}

export class GhostprintImportError extends Error {
  readonly code = 'INVALID_GHOSTPRINT_IMPORT';
  readonly issues: GhostprintIssue[];
  constructor(issues: GhostprintIssue[]) {
    super(issues[0]?.message ?? 'The exposure observation import is not valid.');
    this.name = 'GhostprintImportError';
    this.issues = issues;
  }
}

export const GHOSTPRINT_LIMITS = {
  maxObservations: 2000,
  maxCsvRows: 4000,
  maxIssues: 40,
  maxMetadataJsonChars: 4000,
  maxDescriptionChars: 600,
  maxEvidenceChars: 1500,
} as const;

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,119}$/;
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const HOSTNAME_PATTERN = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

class IssueCollector {
  private readonly issues: GhostprintIssue[] = [];
  private overflow = 0;
  add(path: string, message: string): void {
    if (this.issues.length >= GHOSTPRINT_LIMITS.maxIssues) {
      this.overflow += 1;
      return;
    }
    this.issues.push({ path, message });
  }
  get hasIssues(): boolean {
    return this.issues.length > 0 || this.overflow > 0;
  }
  list(): GhostprintIssue[] {
    const list = [...this.issues];
    if (this.overflow > 0) list.push({ path: '$', message: `${this.overflow} more issue(s) were not listed.` });
    return list;
  }
  throwIfAny(): void {
    if (!this.hasIssues) return;
    throw new GhostprintImportError(this.list());
  }
}

/** Normalize a domain or hostname to lowercase without a trailing dot. */
export function normalizeGhostprintDomain(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  let value = raw.trim().toLowerCase();
  if (value.endsWith('.')) value = value.slice(0, -1);
  if (value.length === 0) return null;
  if (value.includes('://') || value.includes('/') || value.includes('@') || /\s/.test(value)) return null;
  if (!HOSTNAME_PATTERN.test(value)) return null;
  return value;
}

function validDate(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!DATE_PATTERN.test(trimmed)) return null;
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
}

function isHttpsUrl(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  if (value.length > 500) return false;
  if (!/^https:\/\//i.test(value.trim())) return false;
  try {
    const url = new URL(value.trim());
    return url.protocol === 'https:' && url.hostname.length > 0;
  } catch {
    return false;
  }
}

/** Mask contact values so the import does not retain unnecessary personal data. */
export function maskContactValue(raw: string): string {
  const value = raw.trim();
  if (value.length === 0) return '';
  if (EMAIL_PATTERN.test(value)) {
    const [local, domain] = value.split('@');
    return `${(local ?? '').slice(0, 1)}***@${domain ?? 'masked'}`;
  }
  const digits = value.replace(/\D/g, '');
  if (digits.length >= 7 && /^[+\d\s().-]+$/.test(value)) {
    return `***${digits.slice(-2)} (phone masked)`;
  }
  if (value.length <= 2) return '***';
  return `${value.slice(0, 1)}***`;
}

/** Mask email addresses and phone-like numbers in free text so stored evidence does not keep personal data. */
export function maskTextContactData(text: string): string {
  return text
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (match) => maskContactValue(match))
    .replace(/\+\d{1,3}[\s.-]?\(?\d{2,4}\)?(?:[\s.-]?\d{2,4}){2,3}/g, () => '*** (phone masked)');
}

// ------------------------- Metadata schemas ---------------------------------

const classificationSchema = z.enum(['public', 'internal', 'confidential', 'unknown']);
const hostnameSchema = z.string().trim().min(1).max(253);

const metadataSchemas: Record<GhostprintRecordType, z.ZodType<Record<string, unknown>>> = {
  public_contact: z
    .object({
      contact_type: z.enum(['role', 'generic', 'personal', 'department']),
      exposed_field: z.enum(['email', 'phone', 'form', 'social', 'handle']),
      value: z.string().trim().max(200).optional(),
    })
    .strict(),
  internal_metadata: z
    .object({
      indicator: z.enum(['hostname', 'internal_email', 'organizational_identifier', 'technology', 'other']),
      value: z.string().trim().min(1).max(300),
      classification: classificationSchema,
    })
    .strict(),
  public_document: z
    .object({
      title: z.string().trim().min(1).max(200),
      classification: classificationSchema,
      contains_organizational_info: z.boolean(),
      url: z.string().trim().max(500).optional(),
    })
    .strict(),
  information_disclosure: z
    .object({
      summary: z.string().trim().min(1).max(400),
      disclosed: z.enum(['organization', 'infrastructure', 'contact', 'other']),
    })
    .strict(),
  internal_system_reference: z
    .object({
      hostname: hostnameSchema,
      reference_kind: z.enum(['hostname', 'subdomain', 'ip', 'system_name']),
      referenced_in: z.string().trim().min(1).max(200),
    })
    .strict(),
  dns_observation: z
    .object({
      record: z.enum(['spf', 'dmarc', 'dkim', 'mx', 'caa', 'other']),
      selector: z.string().trim().max(80).optional(),
      presence: z.enum(['present', 'absent_verified', 'not_collected']),
      policy: z.enum(['none', 'quarantine', 'reject']).optional(),
      permissive: z.boolean().optional(),
      all: z.enum(['pass', 'fail', 'softfail', 'neutral', 'none', 'unknown']).optional(),
      key_bits: z.number().int().min(256).max(8192).optional(),
      issues: z.array(z.string().trim().min(1).max(160)).max(10).optional(),
    })
    .strict(),
  document_metadata: z
    .object({
      title: z.string().trim().min(1).max(200),
      metadata_fields: z.array(z.string().trim().min(1).max(80)).max(20),
      contains_internal_info: z.boolean(),
      classification: classificationSchema.optional(),
      internal_hostname: hostnameSchema.optional(),
      software: z.string().trim().max(160).optional(),
    })
    .strict(),
  digital_footprint: z
    .object({
      endpoint: hostnameSchema.optional(),
      service: z.string().trim().max(160).optional(),
      exposure: z.enum(['public', 'internal', 'unknown']),
      expected_public: z.boolean(),
      internal_asset_reference: z.string().trim().max(200).optional(),
    })
    .strict(),
  domain_identity: z
    .object({
      identity_type: z.enum(['domain', 'organization_name', 'contact', 'email_domain']),
      canonical: z.string().trim().min(1).max(200),
      observed: z.string().trim().min(1).max(200),
      issue: z.enum(['duplicate', 'inconsistent']),
    })
    .strict(),
  obsolete_record: z
    .object({
      record_kind: z.string().trim().min(1).max(120),
      last_verified_at: z.string().trim().min(1).max(40),
      still_public: z.boolean(),
    })
    .strict(),
};

// ------------------------------- JSON --------------------------------------

const jsonObservationSchema = z
  .object({
    id: z.string().trim().max(120).optional(),
    record_type: z.string().trim().max(60),
    domain: z.string().trim().max(300),
    asset_id: z.string().trim().max(120).optional(),
    source: z.string().trim().min(1).max(160),
    source_url: z.string().trim().max(500).optional(),
    observed_at: z.string().trim().min(1).max(40),
    reference_date: z.string().trim().min(1).max(40).optional(),
    description: z.string().trim().min(1).max(GHOSTPRINT_LIMITS.maxDescriptionChars),
    evidence: z.string().trim().min(1).max(GHOSTPRINT_LIMITS.maxEvidenceChars),
    metadata: z.record(z.string(), z.unknown()),
    confidence: z.number().min(0).max(1).optional(),
    collection_method: z.enum(GHOSTPRINT_COLLECTION_METHODS).optional(),
  })
  .strict();

const jsonTopSchema = z
  .object({
    schema_version: z.literal('ghostprint-observations-0.1').optional(),
    asset_name: z.string().trim().min(1).max(200).optional(),
    reference_date: z.string().trim().min(1).max(40).optional(),
    source: z.string().trim().min(1).max(160).optional(),
    collection_method: z.enum(GHOSTPRINT_COLLECTION_METHODS).optional(),
    coverage: z
      .object({
        complete: z.boolean().optional(),
        mode: z.enum(['snapshot', 'partial', 'incremental']).optional(),
        note: z.string().trim().max(400).optional(),
        domains: z.array(z.string().trim().max(300)).max(200).optional(),
        categories: z.array(z.enum(GHOSTPRINT_CATEGORIES)).max(4).optional(),
        methods: z.array(z.string().trim().max(120)).max(50).optional(),
      })
      .strict()
      .optional(),
    organization_id: z.string().trim().min(1).max(120).optional(),
    observations: z.array(z.unknown()).min(1).max(GHOSTPRINT_LIMITS.maxObservations),
  })
  .strict();

const CSV_COLUMNS = new Set([
  'record_type',
  'id',
  'domain',
  'asset_id',
  'source',
  'source_url',
  'observed_at',
  'reference_date',
  'description',
  'evidence',
  'metadata',
  'confidence',
  'collection_method',
]);
const CSV_REQUIRED = ['record_type', 'domain', 'source', 'observed_at', 'description', 'evidence', 'collection_method'];

function zodIssues(error: z.ZodError, prefix: string, issues: IssueCollector): void {
  for (const issue of error.issues) {
    const path = [prefix, ...issue.path.map(String)].filter(Boolean).join('.');
    issues.add(path, issue.message);
  }
}

function maskDeepContactData(value: unknown): unknown {
  if (typeof value === 'string') return maskTextContactData(value);
  if (Array.isArray(value)) return value.map(maskDeepContactData);
  if (value && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) result[key] = maskDeepContactData(entry);
    return result;
  }
  return value;
}

function redactMetadata(recordType: GhostprintRecordType, metadata: Record<string, unknown>): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...metadata };
  if (recordType === 'public_contact' && typeof copy.value === 'string') {
    copy.value = maskContactValue(copy.value);
  }
  if (recordType === 'internal_metadata' && copy.indicator === 'internal_email' && typeof copy.value === 'string') {
    copy.value = maskContactValue(copy.value);
  }
  // Mask contact data in every other metadata string as well (titles, summaries,
  // identifiers, descriptions) so raw contact information is never persisted.
  return maskDeepContactData(copy) as Record<string, unknown>;
}

interface RawObservation {
  raw: Record<string, unknown>;
  path: string;
}

function parseRawObservations(
  filename: string,
  content: string,
  options: { organizationId: string; nowIso: string },
): { format: 'json' | 'csv'; raw: RawObservation[]; top: { referenceDate: string | null; source: string | null; collectionMethod: string | null; assetName: string | null; coverage: GhostprintDataset['coverageProvided'] | null }; warnings: string[] } {
  const issues = new IssueCollector();
  const lower = filename.toLowerCase();
  const format: 'json' | 'csv' | null = lower.endsWith('.json') ? 'json' : lower.endsWith('.csv') ? 'csv' : null;
  if (!format) {
    throw new GhostprintImportError([{ path: 'filename', message: 'GHOSTPRINT accepts observations as .json or .csv files only.' }]);
  }
  if (typeof content !== 'string' || content.trim().length === 0) {
    throw new GhostprintImportError([{ path: '$', message: 'The uploaded file is empty.' }]);
  }
  const warnings: string[] = [];
  const raw: RawObservation[] = [];
  const top: {
    referenceDate: string | null;
    source: string | null;
    collectionMethod: string | null;
    assetName: string | null;
    coverage: GhostprintDataset['coverageProvided'] | null;
  } = { referenceDate: null, source: null, collectionMethod: null, assetName: null, coverage: null };

  if (format === 'json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(content);
    } catch (error) {
      throw new GhostprintImportError([
        { path: '$', message: `The file is not valid JSON: ${error instanceof Error ? error.message.slice(0, 120) : 'parse error'}.` },
      ]);
    }
    const check = jsonTopSchema.safeParse(parsed);
    if (!check.success) {
      zodIssues(check.error, '$', issues);
      issues.throwIfAny();
      throw new GhostprintImportError([{ path: '$', message: 'The JSON import could not be read.' }]);
    }
    const doc = check.data;
    if (doc.organization_id !== undefined && doc.organization_id !== options.organizationId) {
      issues.add('$.organization_id', 'organization_id does not match the authenticated workspace. Organization spoofing is rejected.');
    }
    if (doc.reference_date !== undefined) {
      top.referenceDate = validDate(doc.reference_date);
      if (!top.referenceDate) issues.add('$.reference_date', 'reference_date must be a valid YYYY-MM-DD or ISO 8601 date.');
    }
    top.source = doc.source ?? null;
    top.collectionMethod = doc.collection_method ?? null;
    top.assetName = doc.asset_name ?? null;
    if (doc.coverage) {
      top.coverage = {
        complete: doc.coverage.complete ?? null,
        mode: doc.coverage.mode ?? null,
        note: doc.coverage.note ?? null,
        domains: doc.coverage.domains ?? [],
        categories: doc.coverage.categories ?? [],
        methods: doc.coverage.methods ?? [],
      };
    }
    doc.observations.forEach((entry, index) => {
      const path = `$.observations[${index}]`;
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        issues.add(path, 'Each observation must be an object.');
        return;
      }
      raw.push({ raw: entry as Record<string, unknown>, path });
    });
    issues.throwIfAny();
  } else {
    let table: string[][];
    try {
      table = parseCsvTable(content);
    } catch (error) {
      throw new GhostprintImportError([{ path: '$csv', message: error instanceof Error ? error.message.slice(0, 200) : 'The CSV file could not be read.' }]);
    }
    if (table.length === 0) {
      throw new GhostprintImportError([{ path: '$csv', message: 'The CSV file is empty.' }]);
    }
    if (table.length - 1 > GHOSTPRINT_LIMITS.maxCsvRows) {
      throw new GhostprintImportError([
        { path: '$csv', message: `Too many rows: ${table.length - 1}. The limit is ${GHOSTPRINT_LIMITS.maxCsvRows} data rows per import.` },
      ]);
    }
    const header = (table[0] ?? []).map((cell) => cell.trim().toLowerCase());
    const index = new Map<string, number>();
    header.forEach((name, col) => {
      if (name.length === 0) issues.add(`$csv.header[${col}]`, 'Column names must not be empty.');
      else if (index.has(name)) issues.add(`$csv.header[${col}]`, `Duplicate column "${name}".`);
      else if (!CSV_COLUMNS.has(name)) issues.add(`$csv.header[${col}]`, `Unknown column "${name}".`);
      else index.set(name, col);
    });
    for (const required of CSV_REQUIRED) {
      if (!index.has(required)) issues.add('$csv.header', `A "${required}" column is required.`);
    }
    if (index.has('record_type')) {
      // Table may be header-only; that is rejected as an empty import below.
    }
    issues.throwIfAny();
    const dataRows = table.slice(1);
    if (dataRows.length === 0) {
      throw new GhostprintImportError([{ path: '$csv', message: 'The CSV file contains no observation rows.' }]);
    }
    dataRows.forEach((cells, rowIndex) => {
      const rowNumber = rowIndex + 2;
      const path = `$csv.row[${rowNumber}]`;
      if (cells.length !== header.length) {
        issues.add(path, `Row has ${cells.length} field(s) but the header has ${header.length}.`);
        return;
      }
      const record: Record<string, string> = {};
      header.forEach((name, col) => {
        record[name] = (cells[col] ?? '').trim();
      });
      const rawRecord: Record<string, unknown> = {};
      if (record.record_type) rawRecord.record_type = record.record_type.toLowerCase();
      if (record.id) rawRecord.id = record.id;
      if (record.domain) rawRecord.domain = record.domain;
      if (record.asset_id) rawRecord.asset_id = record.asset_id;
      if (record.source) rawRecord.source = record.source;
      if (record.source_url) rawRecord.source_url = record.source_url;
      if (record.observed_at) rawRecord.observed_at = record.observed_at;
      if (record.reference_date) rawRecord.reference_date = record.reference_date;
      if (record.description) rawRecord.description = record.description;
      if (record.evidence) rawRecord.evidence = record.evidence;
      if (record.collection_method) rawRecord.collection_method = record.collection_method.toLowerCase();
      if (record.confidence) {
        const numeric = Number(record.confidence);
        if (!Number.isFinite(numeric)) issues.add(`${path}.confidence`, 'confidence must be a number from 0 to 1.');
        else rawRecord.confidence = numeric;
      }
      if (record.metadata) {
        if (record.metadata.length > GHOSTPRINT_LIMITS.maxMetadataJsonChars) {
          issues.add(`${path}.metadata`, `metadata is longer than ${GHOSTPRINT_LIMITS.maxMetadataJsonChars} characters.`);
        } else {
          try {
            const parsed = JSON.parse(record.metadata) as unknown;
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
              issues.add(`${path}.metadata`, 'metadata must be a JSON object.');
            } else {
              rawRecord.metadata = parsed;
            }
          } catch {
            issues.add(`${path}.metadata`, 'metadata must be valid JSON object text.');
          }
        }
      } else {
        rawRecord.metadata = {};
      }
      raw.push({ raw: rawRecord, path });
    });
    issues.throwIfAny();
  }

  return { format, raw, top, warnings };
}

function validateMetadata(
  recordType: GhostprintRecordType,
  metadata: unknown,
  path: string,
  issues: IssueCollector,
): Record<string, unknown> | null {
  const schema = metadataSchemas[recordType];
  const result = schema.safeParse(metadata);
  if (!result.success) {
    zodIssues(result.error, `${path}.metadata`, issues);
    return null;
  }
  const value = { ...(result.data as Record<string, unknown>) };
  // Cross-field rules and URL/domain validation.
  if (recordType === 'public_document' && value.url !== undefined) {
    if (!isHttpsUrl(value.url)) issues.add(`${path}.metadata.url`, 'url must be an https URL.');
  }
  if (recordType === 'dns_observation') {
    if (value.presence === 'absent_verified' && (value.policy !== undefined || value.permissive !== undefined || value.key_bits !== undefined)) {
      issues.add(`${path}.metadata`, 'An absent_verified DNS observation must not state a policy, permissiveness or key size.');
    }
    if (value.record === 'dmarc' && value.presence === 'present' && value.policy === undefined) {
      issues.add(`${path}.metadata.policy`, 'A present DMARC observation must state the policy (none, quarantine or reject).');
    }
  }
  if (recordType === 'obsolete_record') {
    if (!validDate(value.last_verified_at)) issues.add(`${path}.metadata.last_verified_at`, 'last_verified_at must be a valid YYYY-MM-DD or ISO 8601 date.');
  }
  if (recordType === 'internal_system_reference') {
    const normalized = normalizeGhostprintDomain(String(value.hostname ?? ''));
    if (!normalized) issues.add(`${path}.metadata.hostname`, 'hostname is not a valid hostname.');
    else value.hostname = normalized;
  }
  if (recordType === 'document_metadata' && typeof value.internal_hostname === 'string') {
    const normalized = normalizeGhostprintDomain(value.internal_hostname);
    if (!normalized) issues.add(`${path}.metadata.internal_hostname`, 'internal_hostname is not a valid hostname.');
    else value.internal_hostname = normalized;
  }
  if (recordType === 'digital_footprint' && typeof value.endpoint === 'string') {
    const normalized = normalizeGhostprintDomain(value.endpoint);
    if (!normalized) issues.add(`${path}.metadata.endpoint`, 'endpoint is not a valid hostname.');
    else value.endpoint = normalized;
  }
  return redactMetadata(recordType, value);
}

/**
 * Parse and validate an uploaded GHOSTPRINT observation bundle. Throws
 * GhostprintImportError when anything is malformed, ambiguous, duplicated or
 * outside the organization scope.
 */
export function parseGhostprintImport(
  filename: string,
  content: string,
  options: { organizationId: string; nowIso?: string } = { organizationId: '' },
): GhostprintDataset {
  const nowIso = options.nowIso ?? new Date().toISOString();
  const parsed = parseRawObservations(filename, content, { organizationId: options.organizationId, nowIso });
  const issues = new IssueCollector();
  const warnings = [...parsed.warnings];
  const coverageGaps: string[] = [];
  const observations: GhostprintObservation[] = [];
  const seenIds = new Map<string, string>();
  const seenFingerprints = new Map<string, string>();
  const topReferenceDate = parsed.top.referenceDate;

  if (!topReferenceDate) {
    if (parsed.format === 'json') warnings.push(`No reference_date was supplied. The import time ${nowIso} is used as the reference date for time-based rules.`);
  }

  parsed.raw.forEach(({ raw, path }) => {
    const check = jsonObservationSchema.safeParse(raw);
    if (!check.success) {
      zodIssues(check.error, path, issues);
      return;
    }
    const record = check.data;
    const recordType = record.record_type.toLowerCase() as GhostprintRecordType;
    if (!(GHOSTPRINT_RECORD_TYPES as readonly string[]).includes(recordType)) {
      issues.add(`${path}.record_type`, `Unsupported record_type. Supported types: ${GHOSTPRINT_RECORD_TYPES.join(', ')}.`);
      return;
    }
    const domain = normalizeGhostprintDomain(record.domain);
    if (!domain) {
      issues.add(`${path}.domain`, 'domain must be a normalized hostname or domain (for example acme.example).');
      return;
    }
    const observedAt = validDate(record.observed_at);
    if (!observedAt) issues.add(`${path}.observed_at`, 'observed_at must be a valid YYYY-MM-DD or ISO 8601 date.');
    let referenceDate = topReferenceDate;
    if (record.reference_date !== undefined) {
      const own = validDate(record.reference_date);
      if (!own) issues.add(`${path}.reference_date`, 'reference_date must be a valid YYYY-MM-DD or ISO 8601 date.');
      else referenceDate = own;
    }
    const effectiveReference = referenceDate ?? nowIso;
    if (record.source_url !== undefined && !isHttpsUrl(record.source_url)) {
      issues.add(`${path}.source_url`, 'source_url must be an https URL.');
    }
    if (record.reference_date !== undefined && topReferenceDate && validDate(record.reference_date) !== topReferenceDate) {
      issues.add(`${path}.reference_date`, 'reference_date conflicts with the import reference_date.');
    }
    let externalId: string | null = null;
    if (record.id !== undefined) {
      if (!SAFE_ID.test(record.id)) issues.add(`${path}.id`, 'id must start with a letter or number and use only letters, numbers, dots, dashes, underscores, @ or : (max 120 chars).');
      else {
        externalId = record.id;
        const lower = externalId.toLowerCase();
        if (seenIds.has(lower)) issues.add(`${path}.id`, `Duplicate observation id (also at ${seenIds.get(lower)}).`);
        else seenIds.set(lower, path);
      }
    }
    const metadata = validateMetadata(recordType, record.metadata, path, issues);
    const source = record.source.trim();
    const collectionMethod = (record.collection_method ?? parsed.top.collectionMethod ?? 'other') as GhostprintCollectionMethod;
    if (record.collection_method === undefined && !parsed.top.collectionMethod) {
      coverageGaps.push(`Observation at ${path} did not state a collection_method; "other" is recorded.`);
    }
    if (!observedAt || !metadata) return;
    if (record.source_url !== undefined && !isHttpsUrl(record.source_url)) return;
    const fingerprintBase = {
      recordType,
      externalId,
      domain,
      description: maskTextContactData(record.description),
      metadata,
    };
    const fingerprint = stableHash(canonicalJson(fingerprintBase));
    const priorFingerprint = seenFingerprints.get(fingerprint);
    if (priorFingerprint) {
      issues.add(path, `Duplicate observation: the same observation already exists at ${priorFingerprint}.`);
      return;
    }
    seenFingerprints.set(fingerprint, path);
    if (record.asset_id !== undefined && !SAFE_ID.test(record.asset_id)) {
      issues.add(`${path}.asset_id`, 'asset_id contains unsupported characters.');
      return;
    }
    observations.push({
      fingerprint,
      externalId,
      recordType,
      category: GHOSTPRINT_CATEGORY_BY_TYPE[recordType],
      domain,
      assetId: record.asset_id ?? null,
      source: maskTextContactData(parsed.top.source && record.source === '' ? parsed.top.source : source),
      sourceUrl: record.source_url ?? null,
      observedAt,
      referenceDate: effectiveReference,
      description: maskTextContactData(record.description),
      evidence: maskTextContactData(record.evidence),
      metadata,
      confidence: record.confidence ?? null,
      collectionMethod,
    });
  });

  // Resolve and validate the coverage scope against the uploaded observations.
  const provided = parsed.top.coverage;
  const declaredCategories = [...new Set(provided?.categories ?? [])];
  const declaredDomains: string[] = [];
  for (const rawDomain of provided?.domains ?? []) {
    const normalized = normalizeGhostprintDomain(rawDomain);
    if (!normalized) issues.add('$.coverage.domains', 'coverage.domains contains an invalid domain. Use normalized hostnames such as acme.example.');
    else if (!declaredDomains.includes(normalized)) declaredDomains.push(normalized);
  }
  const observedCategories = [...new Set(observations.map((obs) => obs.category))].sort() as GhostprintCategory[];
  const observedDomains = [...new Set(observations.map((obs) => obs.domain))].sort();
  if (declaredCategories.length > 0) {
    for (const category of observedCategories) {
      if (!declaredCategories.includes(category)) {
        issues.add('$.coverage.categories', `An observation in category "${category}" is outside the declared coverage categories. Declared coverage must include every uploaded observation.`);
      }
    }
  }
  if (declaredDomains.length > 0) {
    for (const domain of observedDomains) {
      if (!declaredDomains.includes(domain)) {
        issues.add('$.coverage.domains', `An observation for domain "${domain}" is outside the declared coverage domains. Declared coverage must include every uploaded observation.`);
      }
    }
  }
  if (provided?.mode === 'snapshot' && provided.complete === false) {
    issues.add('$.coverage', 'coverage.mode "snapshot" conflicts with coverage.complete=false. Use mode "partial" for an incomplete snapshot.');
  }
  if (provided?.mode === 'partial' && provided.complete === true) {
    issues.add('$.coverage', 'coverage.mode "partial" conflicts with coverage.complete=true. Use mode "snapshot" for a full authoritative snapshot.');
  }
  if (observations.length === 0 && !issues.hasIssues) {
    issues.add('$', 'The import contains no observation records. An empty import is not treated as proof that no exposure exists.');
  }
  issues.throwIfAny();

  const mode: GhostprintCoverageMode = provided?.mode ?? (provided?.complete === true ? 'snapshot' : 'partial');
  const categories = declaredCategories.length > 0 ? (declaredCategories.sort() as GhostprintCategory[]) : observedCategories;
  const domains = declaredDomains.length > 0 ? declaredDomains.sort() : observedDomains;
  const coverageScope: GhostprintCoverageScope = {
    mode,
    categories,
    domains,
    fullOrganization: mode === 'snapshot' && declaredCategories.length === 0 && declaredDomains.length === 0,
    source: declaredCategories.length > 0 || declaredDomains.length > 0 ? 'declared' : 'derived',
  };

  const assetName = parsed.top.assetName ?? filename.replace(/\.(json|csv)$/i, '').slice(0, 200);
  return {
    format: parsed.format,
    assetName,
    referenceDate: topReferenceDate ?? nowIso,
    coverageProvided: parsed.top.coverage,
    coverageScope,
    observations,
    warnings,
    coverageGaps,
  };
}
