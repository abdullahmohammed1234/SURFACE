import type { AssetCriticality, AssetType } from '@surface/shared';

/**
 * ATTACKMAP infrastructure-model parser.
 *
 * Two authorized upload formats are accepted:
 * 1. JSON model: `{ asset_name?, assets, services, relationships }`.
 * 2. CSV bundle: one file with a `record_type` column and rows of type
 *    asset, service or relationship.
 *
 * Both formats normalize into the same dataset. Malformed, ambiguous or
 * inconsistent records are rejected with a list of issues. Nothing is
 * repaired silently, and uploaded text is parsed as data only (never executed).
 * Relationships may reference imported assets/services by id or cross-engine
 * entities with explicit prefixes (`asset:`, `identity:`, `role:`,
 * `permission:`, `package:`); resolution happens against stored organization
 * data later and unresolved references are reported, not invented.
 */

export type AttackmapRelationshipType =
  | 'connects_to'
  | 'hosts'
  | 'depends_on'
  | 'can_access'
  | 'administers'
  | 'trusts'
  | 'exposes';

export const ATTACKMAP_RELATIONSHIP_TYPES: AttackmapRelationshipType[] = [
  'connects_to',
  'hosts',
  'depends_on',
  'can_access',
  'administers',
  'trusts',
  'exposes',
];

export type ServiceExposure = 'internet' | 'internal' | 'restricted' | 'unknown';

export const SERVICE_EXPOSURES: ServiceExposure[] = ['internet', 'internal', 'restricted', 'unknown'];

const ASSET_TYPES = new Set(['domain', 'subdomain', 'ip_address', 'web_application', 'api', 'repository', 'cloud_resource', 'server', 'endpoint', 'other']);
const CRITICALITIES = new Set(['critical', 'high', 'medium', 'low']);
const REF_PREFIXES = new Set(['asset', 'identity', 'role', 'permission', 'package', 'service']);

export interface InfraAssetRecord {
  externalId: string;
  name: string;
  type: AssetType;
  environment: string | null;
  criticality: AssetCriticality;
  /** Null when the import did not explicitly supply exposure status. */
  internetExposed: boolean | null;
  description: string | null;
  owner: string | null;
}

export interface InfraServiceRecord {
  externalId: string;
  name: string;
  serviceType: string;
  /** Imported asset id or `asset:<key>` reference. */
  host: string;
  port: number | null;
  protocol: string | null;
  exposure: ServiceExposure | null;
  description: string | null;
}

export interface InfraRelationshipRecord {
  source: string;
  destination: string;
  type: AttackmapRelationshipType;
  provenance: string;
}

export interface InfrastructureDataset {
  format: 'json' | 'csv';
  assetName: string | null;
  assets: InfraAssetRecord[];
  services: InfraServiceRecord[];
  relationships: InfraRelationshipRecord[];
  warnings: string[];
}

export interface InfrastructureIssue {
  path: string;
  message: string;
}

export class InfrastructureImportError extends Error {
  readonly code = 'INVALID_INFRASTRUCTURE_IMPORT';
  readonly issues: InfrastructureIssue[];
  constructor(issues: InfrastructureIssue[]) {
    super(issues[0]?.message ?? 'The infrastructure import is not valid.');
    this.name = 'InfrastructureImportError';
    this.issues = issues;
  }
}

export const ATTACKMAP_LIMITS = {
  maxAssets: 1000,
  maxServices: 3000,
  maxRelationships: 10000,
  maxCsvRows: 15000,
  maxIssues: 40,
} as const;

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._@:-]{0,119}$/;
const REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._@:/%+-]{0,239}$/;
const SERVICE_TYPE_PATTERN = /^[a-z][a-z0-9_-]{1,39}$/;
const PROTOCOL_PATTERN = /^[a-z][a-z0-9+.-]{0,19}$/;

const JSON_TOP_KEYS = new Set(['asset_name', 'assets', 'services', 'relationships']);
const JSON_ASSET_KEYS = new Set(['id', 'name', 'type', 'environment', 'criticality', 'internet_exposed', 'description', 'owner']);
const JSON_SERVICE_KEYS = new Set(['id', 'name', 'service_type', 'host', 'port', 'protocol', 'exposure', 'description']);
const JSON_RELATIONSHIP_KEYS = new Set(['source', 'destination', 'type', 'provenance']);

const CSV_COLUMNS = new Set([
  'record_type',
  'id',
  'name',
  'asset_type',
  'environment',
  'criticality',
  'internet_exposed',
  'owner',
  'description',
  'service_type',
  'host',
  'port',
  'protocol',
  'exposure',
  'source',
  'destination',
  'relationship_type',
  'provenance',
]);
const CSV_COLUMNS_BY_TYPE: Record<string, string[]> = {
  asset: ['record_type', 'id', 'name', 'asset_type', 'environment', 'criticality', 'internet_exposed', 'owner', 'description'],
  service: ['record_type', 'id', 'name', 'service_type', 'host', 'port', 'protocol', 'exposure', 'description'],
  relationship: ['record_type', 'source', 'destination', 'relationship_type', 'provenance'],
};
const CSV_REQUIRED_BY_TYPE: Record<string, string[]> = {
  asset: ['id', 'name', 'asset_type'],
  service: ['id', 'name', 'service_type', 'host'],
  relationship: ['source', 'destination', 'relationship_type', 'provenance'],
};

class IssueCollector {
  private readonly issues: InfrastructureIssue[] = [];
  private overflow = 0;

  add(path: string, message: string): void {
    if (this.issues.length >= ATTACKMAP_LIMITS.maxIssues) {
      this.overflow += 1;
      return;
    }
    this.issues.push({ path, message });
  }

  get hasIssues(): boolean {
    return this.issues.length > 0 || this.overflow > 0;
  }

  throwIfAny(): void {
    if (!this.hasIssues) return;
    const issues = [...this.issues];
    if (this.overflow > 0) issues.push({ path: '$', message: `${this.overflow} more issue(s) were not listed.` });
    throw new InfrastructureImportError(issues);
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function rejectUnknownKeys(raw: Record<string, unknown>, allowed: Set<string>, path: string, issues: IssueCollector): void {
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) issues.add(`${path}.${key}`, `Unknown field "${key}" is not allowed.`);
  }
}

function optionalString(value: unknown, path: string, max: number, issues: IssueCollector): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') {
    issues.add(path, 'Value must be a string.');
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > max) {
    issues.add(path, `Value is longer than ${max} characters.`);
    return null;
  }
  return trimmed;
}

function requireId(value: unknown, path: string, label: string, issues: IssueCollector): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, `A non-empty ${label} is required.`);
    return null;
  }
  const id = value.trim();
  if (!ID_PATTERN.test(id)) {
    issues.add(path, `${label} must start with a letter or number and use only letters, numbers, dots, dashes, underscores, @ or : (max 120 chars).`);
    return null;
  }
  return id;
}

function normalizeReference(value: unknown, path: string, label: string, issues: IssueCollector): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, `A non-empty ${label} is required.`);
    return null;
  }
  const ref = value.trim();
  if (!REF_PATTERN.test(ref)) {
    issues.add(path, `${label} contains characters that are not allowed or is longer than 240 characters.`);
    return null;
  }
  return ref;
}

function splitReference(ref: string): { prefix: string | null; value: string } {
  const index = ref.indexOf(':');
  if (index > 0) {
    const prefix = ref.slice(0, index);
    if (REF_PREFIXES.has(prefix)) return { prefix, value: ref.slice(index + 1) };
  }
  return { prefix: null, value: ref };
}

function normalizeBoolean(value: unknown, path: string, issues: IssueCollector): boolean | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const lower = value.trim().toLowerCase();
    if (lower === 'true') return true;
    if (lower === 'false') return false;
  }
  issues.add(path, 'internet_exposed must be true or false when supplied.');
  return null;
}

function normalizeAssetType(value: unknown, path: string, issues: IssueCollector): AssetType | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, 'An asset type is required.');
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (!ASSET_TYPES.has(normalized)) {
    issues.add(path, `Asset type "${normalized.slice(0, 40)}" is not supported. Use one of: ${[...ASSET_TYPES].join(', ')}.`);
    return null;
  }
  return normalized as AssetType;
}

function normalizeCriticality(value: unknown, path: string, issues: IssueCollector): AssetCriticality {
  if (value === undefined || value === null || value === '') return 'medium';
  if (typeof value === 'string' && CRITICALITIES.has(value.trim().toLowerCase())) {
    return value.trim().toLowerCase() as AssetCriticality;
  }
  issues.add(path, 'criticality must be one of critical, high, medium, low.');
  return 'medium';
}

function normalizeServiceType(value: unknown, path: string, issues: IssueCollector): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, 'A service_type is required.');
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (!SERVICE_TYPE_PATTERN.test(normalized)) {
    issues.add(path, 'service_type must start with a letter and use only lowercase letters, numbers, underscores or dashes (2 to 40 chars).');
    return null;
  }
  return normalized;
}

function normalizePort(value: unknown, path: string, issues: IssueCollector): number | null {
  if (value === undefined || value === null || value === '') return null;
  const raw = typeof value === 'string' ? value.trim() : value;
  if (typeof raw !== 'number' && typeof raw !== 'string') {
    issues.add(path, 'port must be an integer between 1 and 65535.');
    return null;
  }
  const num = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    issues.add(path, 'port must be an integer between 1 and 65535.');
    return null;
  }
  return num;
}

function normalizeProtocol(value: unknown, path: string, issues: IssueCollector): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') {
    issues.add(path, 'protocol must be a string.');
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (!PROTOCOL_PATTERN.test(normalized)) {
    issues.add(path, 'protocol must start with a letter and use only lowercase letters, numbers, dots, plus or dash (max 20 chars).');
    return null;
  }
  return normalized;
}

function normalizeExposure(value: unknown, path: string, issues: IssueCollector): ServiceExposure | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') {
    issues.add(path, 'exposure must be one of internet, internal, restricted, unknown.');
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (normalized === 'internet_exposed') return 'internet';
  if ((SERVICE_EXPOSURES as string[]).includes(normalized)) return normalized as ServiceExposure;
  issues.add(path, 'exposure must be one of internet, internal, restricted, unknown.');
  return null;
}

function normalizeRelationshipType(value: unknown, path: string, issues: IssueCollector): AttackmapRelationshipType | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, 'A relationship type is required.');
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (!(ATTACKMAP_RELATIONSHIP_TYPES as string[]).includes(normalized)) {
    issues.add(path, `Relationship type "${normalized.slice(0, 40)}" is not supported. Use one of: ${ATTACKMAP_RELATIONSHIP_TYPES.join(', ')}.`);
    return null;
  }
  return normalized as AttackmapRelationshipType;
}

function normalizeProvenance(value: unknown, path: string, issues: IssueCollector): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, 'Source provenance is required for every relationship (where the relationship was documented).');
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length > 300) {
    issues.add(path, 'Source provenance is longer than 300 characters.');
    return null;
  }
  return trimmed;
}

interface RawItems {
  assets: Array<{ raw: Record<string, unknown>; path: string }>;
  services: Array<{ raw: Record<string, unknown>; path: string }>;
  relationships: Array<{ raw: Record<string, unknown>; path: string }>;
  assetName: string | null;
  warnings: string[];
}

function readJsonModel(text: string, issues: IssueCollector): RawItems | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    issues.add('$', `The file is not valid JSON: ${error instanceof Error ? error.message.slice(0, 120) : 'parse error'}.`);
    return null;
  }
  if (!isPlainObject(parsed)) {
    issues.add('$', 'The JSON model must be an object with assets, services and relationships arrays.');
    return null;
  }
  rejectUnknownKeys(parsed, JSON_TOP_KEYS, '$', issues);
  const items: RawItems = { assets: [], services: [], relationships: [], assetName: null, warnings: [] };
  if (parsed.asset_name !== undefined) {
    items.assetName = optionalString(parsed.asset_name, '$.asset_name', 200, issues);
  }
  const sections: Array<['assets' | 'services' | 'relationships', unknown]> = [
    ['assets', parsed.assets],
    ['services', parsed.services],
    ['relationships', parsed.relationships],
  ];
  for (const [section, value] of sections) {
    if (!Array.isArray(value)) {
      issues.add(`$.${section}`, `"${section}" is required and must be an array.`);
      continue;
    }
    value.forEach((entry, index) => {
      const path = `$.${section}[${index}]`;
      if (!isPlainObject(entry)) {
        issues.add(path, 'Each record must be an object.');
        return;
      }
      items[section].push({ raw: entry, path });
    });
  }
  const limits: Array<['assets' | 'services' | 'relationships', number]> = [
    ['assets', ATTACKMAP_LIMITS.maxAssets],
    ['services', ATTACKMAP_LIMITS.maxServices],
    ['relationships', ATTACKMAP_LIMITS.maxRelationships],
  ];
  for (const [section, max] of limits) {
    if (items[section].length > max) issues.add(`$.${section}`, `Too many ${section}: ${items[section].length}. The limit is ${max} per import.`);
  }
  if (issues.hasIssues) return null;
  return items;
}

/** Parse RFC 4180-style CSV text. Throws InfrastructureImportError on structural errors. */
export function parseCsvTable(text: string): string[][] {
  const clean = text.startsWith('\uFEFF') ? text.slice(1) : text;
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let fieldStarted = false;
  let rowHasContent = false;
  const errors = new IssueCollector();

  const pushField = () => {
    row.push(field);
    field = '';
    fieldStarted = false;
  };
  const pushRow = () => {
    pushField();
    if (rowHasContent || row.some((cell) => cell.trim().length > 0)) rows.push(row);
    row = [];
    rowHasContent = false;
  };

  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i];
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      if (fieldStarted || field.length > 0) {
        errors.add('$csv', `Unexpected quote in an unquoted field near character ${i + 1}.`);
        break;
      }
      inQuotes = true;
      fieldStarted = true;
    } else if (ch === ',') {
      pushField();
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && clean[i + 1] === '\n') i += 1;
      pushRow();
    } else {
      field += ch;
      if (ch !== ' ' && ch !== '\t') rowHasContent = true;
    }
  }
  if (inQuotes) {
    errors.add('$csv', 'A quoted field is not closed.');
  } else if (field.length > 0 || row.length > 0 || rowHasContent) {
    pushRow();
  }
  errors.throwIfAny();
  return rows;
}

function readCsvModel(text: string, issues: IssueCollector): RawItems | null {
  let table: string[][];
  try {
    table = parseCsvTable(text);
  } catch (error) {
    if (error instanceof InfrastructureImportError) {
      for (const issue of error.issues) issues.add(issue.path, issue.message);
      return null;
    }
    throw error;
  }
  if (table.length === 0) {
    issues.add('$csv', 'The CSV file is empty.');
    return null;
  }
  if (table.length - 1 > ATTACKMAP_LIMITS.maxCsvRows) {
    issues.add('$csv', `Too many rows: ${table.length - 1}. The limit is ${ATTACKMAP_LIMITS.maxCsvRows} data rows per import.`);
    return null;
  }
  const header = (table[0] ?? []).map((cell) => cell.trim().toLowerCase());
  const headerIndex = new Map<string, number>();
  header.forEach((name, index) => {
    if (name.length === 0) {
      issues.add(`$csv.header[${index}]`, 'Column names must not be empty.');
      return;
    }
    if (headerIndex.has(name)) {
      issues.add(`$csv.header[${index}]`, `Duplicate column "${name}".`);
      return;
    }
    if (!CSV_COLUMNS.has(name)) {
      issues.add(`$csv.header[${index}]`, `Unknown column "${name}".`);
      return;
    }
    headerIndex.set(name, index);
  });
  if (!headerIndex.has('record_type')) {
    issues.add('$csv.header', 'A "record_type" column is required (asset, service or relationship).');
    return null;
  }
  if (issues.hasIssues) return null;

  const items: RawItems = { assets: [], services: [], relationships: [], assetName: null, warnings: [] };
  const dataRows = table.slice(1);
  dataRows.forEach((cells, index) => {
    const rowNumber = index + 2;
    const path = `$csv.row[${rowNumber}]`;
    if (cells.length !== header.length) {
      issues.add(path, `Row has ${cells.length} field(s) but the header has ${header.length}.`);
      return;
    }
    const record: Record<string, string> = {};
    header.forEach((name, col) => {
      record[name] = (cells[col] ?? '').trim();
    });
    const recordType = (record.record_type ?? '').toLowerCase();
    if (recordType !== 'asset' && recordType !== 'service' && recordType !== 'relationship') {
      issues.add(`${path}.record_type`, `record_type must be asset, service or relationship (got "${(record.record_type ?? '').slice(0, 30)}").`);
      return;
    }
    const allowed = new Set(CSV_COLUMNS_BY_TYPE[recordType] ?? []);
    const unexpected = Object.entries(record)
      .filter(([name, value]) => value.length > 0 && name !== 'record_type' && !allowed.has(name))
      .map(([name]) => name);
    if (unexpected.length > 0) {
      issues.add(path, `Column(s) ${unexpected.join(', ')} do not apply to a "${recordType}" record.`);
      return;
    }
    for (const required of CSV_REQUIRED_BY_TYPE[recordType] ?? []) {
      if (!record[required]) {
        issues.add(`${path}.${required}`, `Column "${required}" is required for a "${recordType}" record.`);
        return;
      }
    }
    if (recordType === 'asset') {
      const raw: Record<string, unknown> = { id: record.id, name: record.name, type: record.asset_type };
      if (record.environment) raw.environment = record.environment;
      if (record.criticality) raw.criticality = record.criticality;
      if (record.internet_exposed) raw.internet_exposed = record.internet_exposed;
      if (record.description) raw.description = record.description;
      if (record.owner) raw.owner = record.owner;
      items.assets.push({ raw, path });
    } else if (recordType === 'service') {
      const raw: Record<string, unknown> = { id: record.id, name: record.name, service_type: record.service_type, host: record.host };
      if (record.port) raw.port = record.port;
      if (record.protocol) raw.protocol = record.protocol;
      if (record.exposure) raw.exposure = record.exposure;
      if (record.description) raw.description = record.description;
      items.services.push({ raw, path });
    } else {
      items.relationships.push({
        raw: { source: record.source, destination: record.destination, type: record.relationship_type, provenance: record.provenance },
        path,
      });
    }
  });
  if (items.assets.length > ATTACKMAP_LIMITS.maxAssets) issues.add('$csv', `Too many assets. The limit is ${ATTACKMAP_LIMITS.maxAssets} per import.`);
  if (items.services.length > ATTACKMAP_LIMITS.maxServices) issues.add('$csv', `Too many services. The limit is ${ATTACKMAP_LIMITS.maxServices} per import.`);
  if (items.relationships.length > ATTACKMAP_LIMITS.maxRelationships) {
    issues.add('$csv', `Too many relationships. The limit is ${ATTACKMAP_LIMITS.maxRelationships} per import.`);
  }
  if (!issues.hasIssues) items.warnings.push('CSV imports have no asset_name field; the file name is used as the model label.');
  return items;
}

function normalizeAssets(items: RawItems, issues: IssueCollector): InfraAssetRecord[] {
  const assets: InfraAssetRecord[] = [];
  const seenIds = new Map<string, string>();
  for (const { raw, path } of items.assets) {
    rejectUnknownKeys(raw, JSON_ASSET_KEYS, path, issues);
    const externalId = requireId(raw.id, `${path}.id`, 'asset id', issues);
    const name = optionalString(raw.name, `${path}.name`, 200, issues);
    if (!name) issues.add(`${path}.name`, 'An asset name is required.');
    const type = normalizeAssetType(raw.type, `${path}.type`, issues);
    const environment = optionalString(raw.environment, `${path}.environment`, 100, issues);
    const criticality = normalizeCriticality(raw.criticality, `${path}.criticality`, issues);
    const internetExposed = normalizeBoolean(raw.internet_exposed, `${path}.internet_exposed`, issues);
    const description = optionalString(raw.description, `${path}.description`, 600, issues);
    const owner = optionalString(raw.owner, `${path}.owner`, 200, issues);
    if (externalId) {
      const lower = externalId.toLowerCase();
      const prior = seenIds.get(lower);
      if (prior) issues.add(`${path}.id`, `Duplicate asset id "${externalId}" (also at ${prior}).`);
      else seenIds.set(lower, path);
    }
    if (externalId && name && type) {
      assets.push({ externalId, name, type, environment, criticality, internetExposed, description, owner });
    }
  }
  return assets;
}

function normalizeServices(items: RawItems, assetIds: Set<string>, issueIds: Map<string, string>, issues: IssueCollector): InfraServiceRecord[] {
  const services: InfraServiceRecord[] = [];
  const seenIds = new Map<string, string>();
  for (const { raw, path } of items.services) {
    rejectUnknownKeys(raw, JSON_SERVICE_KEYS, path, issues);
    const externalId = requireId(raw.id, `${path}.id`, 'service id', issues);
    const name = optionalString(raw.name, `${path}.name`, 200, issues);
    if (!name) issues.add(`${path}.name`, 'A service name is required.');
    const serviceType = normalizeServiceType(raw.service_type, `${path}.service_type`, issues);
    const host = normalizeReference(raw.host, `${path}.host`, 'host', issues);
    if (host) {
      const parsedRef = splitReference(host);
      if (parsedRef.prefix === null) {
        if (!assetIds.has(parsedRef.value)) {
          issues.add(`${path}.host`, `Service "${externalId ?? '?'}" references unknown host asset "${host}". The host must be an asset in this import or an explicit asset:<reference>.`);
        }
      } else if (parsedRef.prefix !== 'asset' || parsedRef.value.length === 0) {
        issues.add(`${path}.host`, 'host must be an asset id from this import or an "asset:<reference>" reference.');
      }
    }
    const port = normalizePort(raw.port, `${path}.port`, issues);
    const protocol = normalizeProtocol(raw.protocol, `${path}.protocol`, issues);
    const exposure = normalizeExposure(raw.exposure, `${path}.exposure`, issues);
    const description = optionalString(raw.description, `${path}.description`, 600, issues);
    if (externalId) {
      const lower = externalId.toLowerCase();
      const prior = seenIds.get(lower);
      if (prior) issues.add(`${path}.id`, `Duplicate service id "${externalId}" (also at ${prior}).`);
      else seenIds.set(lower, path);
      const assetPrior = issueIds.get(lower);
      if (assetPrior) {
        issues.add(`${path}.id`, `Identifier "${externalId}" is used by both an asset (${assetPrior}) and a service; identifiers must be unambiguous.`);
      }
    }
    if (externalId && name && serviceType && host) {
      services.push({ externalId, name, serviceType, host, port, protocol, exposure, description });
    }
  }
  return services;
}

function validateRelationshipRef(
  ref: string,
  path: string,
  field: string,
  importedIds: Set<string>,
  issues: IssueCollector,
  resolved: { kind: 'local' | 'prefixed'; value: string; prefix: string | null },
): void {
  const parsed = splitReference(ref);
  if (parsed.prefix === null) {
    if (!importedIds.has(parsed.value)) {
      issues.add(`${path}.${field}`, `Relationship ${field} "${ref}" does not match an asset or service id in this import. Use asset:, service:, identity:, role:, permission: or package: for references outside this file.`);
      return;
    }
    resolved.kind = 'local';
    resolved.value = parsed.value;
    resolved.prefix = null;
    return;
  }
  if (parsed.value.length === 0) {
    issues.add(`${path}.${field}`, `Relationship ${field} "${ref}" has an empty reference after the prefix.`);
    return;
  }
  resolved.kind = 'prefixed';
  resolved.value = parsed.value;
  resolved.prefix = parsed.prefix;
}

function normalizeRelationships(
  items: RawItems,
  assets: InfraAssetRecord[],
  services: InfraServiceRecord[],
  issues: IssueCollector,
): InfraRelationshipRecord[] {
  const assetIds = new Set(assets.map((a) => a.externalId));
  const serviceIds = new Set(services.map((s) => s.externalId));
  const importedIds = new Set([...assetIds, ...serviceIds]);
  const relationships: InfraRelationshipRecord[] = [];
  const seen = new Map<string, string>();
  for (const { raw, path } of items.relationships) {
    rejectUnknownKeys(raw, JSON_RELATIONSHIP_KEYS, path, issues);
    const source = normalizeReference(raw.source, `${path}.source`, 'source', issues);
    const destination = normalizeReference(raw.destination, `${path}.destination`, 'destination', issues);
    const type = normalizeRelationshipType(raw.type, `${path}.type`, issues);
    const provenance = normalizeProvenance(raw.provenance, `${path}.provenance`, issues);
    const sourceResolved = { kind: 'local' as 'local' | 'prefixed', value: '', prefix: null as string | null };
    const destinationResolved = { kind: 'local' as 'local' | 'prefixed', value: '', prefix: null as string | null };
    if (source) validateRelationshipRef(source, path, 'source', importedIds, issues, sourceResolved);
    if (destination) validateRelationshipRef(destination, path, 'destination', importedIds, issues, destinationResolved);
    if (source && destination) {
      if (source.split(':').pop() === destination.split(':').pop() && sourceResolved.prefix === destinationResolved.prefix) {
        issues.add(path, 'A relationship must connect two different entities.');
      }
      if (sourceResolved.kind === 'local' && destinationResolved.kind === 'local' && source === destination) {
        issues.add(path, 'A relationship must connect two different entities.');
      }
      if (type === 'hosts' && sourceResolved.kind === 'local' && !assetIds.has(sourceResolved.value)) {
        issues.add(`${path}.source`, 'A "hosts" relationship must start at an asset (the host).');
      }
      if (type === 'hosts' && destinationResolved.kind === 'local' && !serviceIds.has(destinationResolved.value)) {
        issues.add(`${path}.destination`, 'A "hosts" relationship must end at a service in this import.');
      }
    }
    if (type === 'connects_to' && sourceResolved.kind === 'local' && !assetIds.has(sourceResolved.value) && !serviceIds.has(sourceResolved.value)) {
      // already reported as unresolved above
    }
    if (source && destination && type && provenance) {
      const key = `${source}|${destination}|${type}`;
      const prior = seen.get(key);
      if (prior) {
        issues.add(path, `Duplicate relationship ${type} from "${source}" to "${destination}" (also at ${prior}).`);
      } else {
        seen.set(key, path);
        relationships.push({ source, destination, type, provenance });
      }
    }
  }
  return relationships;
}

/**
 * Parse and validate an uploaded infrastructure model. Throws
 * InfrastructureImportError when anything is malformed, duplicated or ambiguous.
 */
export function parseInfrastructureImport(filename: string, content: string): InfrastructureDataset {
  const issues = new IssueCollector();
  const lower = filename.toLowerCase();
  const format: 'json' | 'csv' | null = lower.endsWith('.json') ? 'json' : lower.endsWith('.csv') ? 'csv' : null;
  if (!format) {
    throw new InfrastructureImportError([{ path: 'filename', message: 'ATTACKMAP accepts .json or .csv infrastructure models only.' }]);
  }
  if (typeof content !== 'string' || content.trim().length === 0) {
    throw new InfrastructureImportError([{ path: '$', message: 'The uploaded file is empty.' }]);
  }
  const rawItems = format === 'json' ? readJsonModel(content, issues) : readCsvModel(content, issues);
  if (!rawItems || issues.hasIssues) {
    issues.throwIfAny();
    throw new InfrastructureImportError([{ path: '$', message: 'The uploaded file could not be read.' }]);
  }

  // First pass over asset ids so services can validate their host reference.
  const assetIdPaths = new Map<string, string>();
  for (const { raw, path } of rawItems.assets) {
    if (typeof raw.id === 'string' && raw.id.trim().length > 0) {
      const id = raw.id.trim();
      if (/^[A-Za-z0-9][A-Za-z0-9._@:-]{0,119}$/.test(id)) {
        const key = id.toLowerCase();
        if (!assetIdPaths.has(key)) assetIdPaths.set(key, path);
      }
    }
  }
  const assetIdsForHosts = new Set(
    rawItems.assets.map(({ raw }) => (typeof raw.id === 'string' ? raw.id.trim() : '')).filter((id) => id.length > 0),
  );

  const assets = normalizeAssets(rawItems, issues);
  const services = normalizeServices(rawItems, assetIdsForHosts, assetIdPaths, issues);
  const relationships = normalizeRelationships(rawItems, assets, services, issues);

  if (assets.length === 0 && services.length === 0 && relationships.length === 0) {
    issues.add('$', 'The model contains no asset, service or relationship records.');
  }
  if (assets.length === 0) {
    issues.add('$.assets', 'An infrastructure model must contain at least one asset.');
  }
  issues.throwIfAny();

  return {
    format,
    assetName: rawItems.assetName,
    assets,
    services,
    relationships,
    warnings: rawItems.warnings,
  };
}
