import type { IdentityType } from '@surface/shared';

/**
 * PRIVILEGE access-snapshot parser.
 *
 * Two authorized upload formats are accepted:
 * 1. JSON bundle: `{ users, roles, permissions, assignments, reference_date?, asset_name? }`.
 * 2. CSV bundle: one file with a `record_type` column and rows of type
 *    user, role, permission or assignment.
 *
 * Both formats are normalized into the same dataset. Malformed, ambiguous or
 * inconsistent data is rejected with a list of issues. Nothing is "repaired"
 * silently, and uploaded text is only parsed as data (never executed).
 */

export type PrivilegeUserStatus = 'active' | 'disabled' | 'unknown';

export interface PrivilegeUser {
  externalId: string;
  displayName: string | null;
  email: string | null;
  type: IdentityType;
  department: string | null;
  status: PrivilegeUserStatus;
  lastActiveAt: string | null;
}

export interface PrivilegeRole {
  externalId: string;
  name: string;
  description: string | null;
  permissionIds: string[];
  lastUsedAt: string | null;
}

export interface PrivilegePermission {
  externalId: string;
  key: string;
  resource: string;
  action: string;
  description: string | null;
}

export interface PrivilegeAssignment {
  externalId: string;
  userId: string;
  roleId: string;
  scope: string | null;
  assignedAt: string | null;
}

export interface PrivilegeDataset {
  format: 'json' | 'csv';
  users: PrivilegeUser[];
  roles: PrivilegeRole[];
  permissions: PrivilegePermission[];
  assignments: PrivilegeAssignment[];
  /** Date used to evaluate dormancy rules (ISO string). */
  referenceDate: string;
  assetName: string | null;
  warnings: string[];
}

export interface PrivilegeIssue {
  path: string;
  message: string;
}

export class PrivilegeImportError extends Error {
  readonly code = 'INVALID_ACCESS_IMPORT';
  readonly issues: PrivilegeIssue[];
  constructor(issues: PrivilegeIssue[]) {
    super(issues[0]?.message ?? 'The access import is not valid.');
    this.name = 'PrivilegeImportError';
    this.issues = issues;
  }
}

export const PRIVILEGE_LIMITS = {
  maxUsers: 2000,
  maxRoles: 500,
  maxPermissions: 2000,
  maxAssignments: 5000,
  maxRolePermissionLinks: 5000,
  maxCsvRows: 12000,
  maxIssues: 30,
} as const;

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._@:-]{0,119}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PERMISSION_KEY_PATTERN = /^(\*|[a-z][a-z0-9_-]*):(\*|[a-z][a-z0-9_-]*)$/;
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const IDENTITY_TYPES = new Set(['human', 'service', 'machine', 'api_key', 'other']);
const USER_STATUSES = new Set(['active', 'disabled', 'unknown']);
const RECORD_TYPES = new Set(['user', 'role', 'permission', 'assignment']);

const JSON_TOP_KEYS = new Set(['users', 'roles', 'permissions', 'assignments', 'reference_date', 'asset_name']);
const JSON_USER_KEYS = new Set(['id', 'name', 'email', 'type', 'department', 'status', 'last_active_at']);
const JSON_ROLE_KEYS = new Set(['id', 'name', 'description', 'permissions', 'last_used_at']);
const JSON_PERMISSION_KEYS = new Set(['id', 'key', 'resource', 'action', 'description']);
const JSON_ASSIGNMENT_KEYS = new Set(['id', 'user', 'role', 'scope', 'assigned_at']);

const CSV_COLUMNS = new Set([
  'record_type',
  'id',
  'name',
  'email',
  'type',
  'department',
  'status',
  'last_active_at',
  'description',
  'permissions',
  'last_used_at',
  'key',
  'resource',
  'action',
  'user',
  'role',
  'scope',
  'assigned_at',
]);

const CSV_COLUMNS_BY_TYPE: Record<string, string[]> = {
  user: ['record_type', 'id', 'name', 'email', 'type', 'department', 'status', 'last_active_at'],
  role: ['record_type', 'id', 'name', 'description', 'permissions', 'last_used_at'],
  permission: ['record_type', 'id', 'key', 'resource', 'action', 'description'],
  assignment: ['record_type', 'id', 'user', 'role', 'scope', 'assigned_at'],
};
const CSV_REQUIRED_BY_TYPE: Record<string, string[]> = {
  user: ['id'],
  role: ['id'],
  permission: ['id', 'key'],
  assignment: ['id', 'user', 'role'],
};

class IssueCollector {
  private readonly issues: PrivilegeIssue[] = [];
  private overflow = 0;

  add(path: string, message: string): void {
    if (this.issues.length >= PRIVILEGE_LIMITS.maxIssues) {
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
    throw new PrivilegeImportError(issues);
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function normalizeDate(value: unknown, path: string, issues: IssueCollector): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, 'Date must be a non-empty string (YYYY-MM-DD or ISO 8601).');
    return null;
  }
  const trimmed = value.trim();
  if (!DATE_PATTERN.test(trimmed)) {
    issues.add(path, `Date "${trimmed.slice(0, 40)}" is not in YYYY-MM-DD or ISO 8601 format.`);
    return null;
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    issues.add(path, `Date "${trimmed.slice(0, 40)}" is not a real calendar date.`);
    return null;
  }
  return parsed.toISOString();
}

function requireId(value: unknown, path: string, issues: IssueCollector): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) {
    issues.add(path, 'A non-empty id is required.');
    return null;
  }
  const id = value.trim();
  if (!ID_PATTERN.test(id)) {
    issues.add(path, 'Id must start with a letter or number and use only letters, numbers, dots, dashes, underscores, @ or : (max 120 chars).');
    return null;
  }
  return id;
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

interface RawItems {
  users: Array<{ raw: Record<string, unknown>; path: string }>;
  roles: Array<{ raw: Record<string, unknown>; path: string }>;
  permissions: Array<{ raw: Record<string, unknown>; path: string }>;
  assignments: Array<{ raw: Record<string, unknown>; path: string }>;
  referenceDate: string | null;
  assetName: string | null;
  warnings: string[];
}

function rejectUnknownKeys(raw: Record<string, unknown>, allowed: Set<string>, path: string, issues: IssueCollector): void {
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) issues.add(`${path}.${key}`, `Unknown field "${key}" is not allowed.`);
  }
}

// ------------------------------ JSON format --------------------------------

function readJsonBundle(text: string, nowIso: string, issues: IssueCollector): RawItems | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    issues.add('$', `The file is not valid JSON: ${error instanceof Error ? error.message.slice(0, 120) : 'parse error'}.`);
    return null;
  }
  if (!isPlainObject(parsed)) {
    issues.add('$', 'The JSON import must be an object with users, roles, permissions and assignments arrays.');
    return null;
  }
  rejectUnknownKeys(parsed, JSON_TOP_KEYS, '$', issues);
  const items: RawItems = { users: [], roles: [], permissions: [], assignments: [], referenceDate: null, assetName: null, warnings: [] };

  if (parsed.reference_date !== undefined) {
    items.referenceDate = normalizeDate(parsed.reference_date, '$.reference_date', issues);
  }
  if (parsed.asset_name !== undefined) {
    items.assetName = optionalString(parsed.asset_name, '$.asset_name', 200, issues);
  }

  const sections: Array<['users' | 'roles' | 'permissions' | 'assignments', unknown]> = [
    ['users', parsed.users],
    ['roles', parsed.roles],
    ['permissions', parsed.permissions],
    ['assignments', parsed.assignments],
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
  const limits: Array<[keyof Pick<RawItems, 'users' | 'roles' | 'permissions' | 'assignments'>, number, string]> = [
    ['users', PRIVILEGE_LIMITS.maxUsers, 'users'],
    ['roles', PRIVILEGE_LIMITS.maxRoles, 'roles'],
    ['permissions', PRIVILEGE_LIMITS.maxPermissions, 'permissions'],
    ['assignments', PRIVILEGE_LIMITS.maxAssignments, 'assignments'],
  ];
  for (const [section, max, label] of limits) {
    if (items[section].length > max) issues.add(`$.${section}`, `Too many ${label}: ${items[section].length}. The limit is ${max} per import.`);
  }
  if (issues.hasIssues) return null;
  void nowIso;
  return items;
}

/** Convert JSON records into the shared field shape used by both formats. */
function jsonToRaw(items: RawItems): RawItems {
  return items;
}

// ------------------------------- CSV format --------------------------------

/** Parse RFC 4180-style CSV text. Throws PrivilegeImportError on structural errors. */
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

function readCsvBundle(text: string, nowIso: string, issues: IssueCollector): RawItems | null {
  let table: string[][];
  try {
    table = parseCsvTable(text);
  } catch (error) {
    if (error instanceof PrivilegeImportError) {
      for (const issue of error.issues) issues.add(issue.path, issue.message);
      return null;
    }
    throw error;
  }
  if (table.length === 0) {
    issues.add('$csv', 'The CSV file is empty.');
    return null;
  }
  if (table.length - 1 > PRIVILEGE_LIMITS.maxCsvRows) {
    issues.add('$csv', `Too many rows: ${table.length - 1}. The limit is ${PRIVILEGE_LIMITS.maxCsvRows} data rows per import.`);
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
    issues.add('$csv.header', 'A "record_type" column is required (user, role, permission or assignment).');
    return null;
  }
  if (issues.hasIssues) return null;

  const items: RawItems = { users: [], roles: [], permissions: [], assignments: [], referenceDate: null, assetName: null, warnings: [] };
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
    if (!RECORD_TYPES.has(recordType)) {
      issues.add(`${path}.record_type`, `record_type must be user, role, permission or assignment (got "${(record.record_type ?? '').slice(0, 30)}").`);
      return;
    }
    const allowed = new Set(CSV_COLUMNS_BY_TYPE[recordType] ?? []);
    const unexpected = Object.entries(record)
      .filter(([name, value]) => value.length > 0 && !allowed.has(name))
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
    const raw: Record<string, unknown> = {};
    if (recordType === 'user') {
      if (record.id) raw.id = record.id;
      if (record.name) raw.name = record.name;
      if (record.email) raw.email = record.email;
      if (record.type) raw.type = record.type;
      if (record.department) raw.department = record.department;
      if (record.status) raw.status = record.status;
      if (record.last_active_at) raw.last_active_at = record.last_active_at;
      items.users.push({ raw, path });
    } else if (recordType === 'role') {
      if (record.id) raw.id = record.id;
      if (record.name) raw.name = record.name;
      if (record.description) raw.description = record.description;
      if (record.last_used_at) raw.last_used_at = record.last_used_at;
      if (record.permissions) {
        raw.permissions = record.permissions
          .split(';')
          .map((v) => v.trim())
          .filter((v) => v.length > 0);
      }
      items.roles.push({ raw, path });
    } else if (recordType === 'permission') {
      if (record.id) raw.id = record.id;
      if (record.key) raw.key = record.key;
      if (record.resource) raw.resource = record.resource;
      if (record.action) raw.action = record.action;
      if (record.description) raw.description = record.description;
      items.permissions.push({ raw, path });
    } else {
      if (record.id) raw.id = record.id;
      if (record.user) raw.user = record.user;
      if (record.role) raw.role = record.role;
      if (record.scope) raw.scope = record.scope;
      if (record.assigned_at) raw.assigned_at = record.assigned_at;
      items.assignments.push({ raw, path });
    }
  });

  items.warnings.push(`CSV imports have no reference_date column. The import time ${nowIso} is used as the reference date for dormancy rules.`);
  if (!issues.hasIssues) items.referenceDate = nowIso;
  return items;
}

// ------------------------ Normalization and validation ---------------------

function normalizeUsers(items: RawItems, issues: IssueCollector): PrivilegeUser[] {
  const users: PrivilegeUser[] = [];
  const seenIds = new Map<string, string>();
  const seenEmails = new Map<string, string>();
  for (const { raw, path } of items.users) {
    rejectUnknownKeys(raw, JSON_USER_KEYS, path, issues);
    const id = requireId(raw.id, `${path}.id`, issues);
    const displayName = optionalString(raw.name, `${path}.name`, 200, issues);
    let email: string | null = null;
    if (raw.email !== undefined && raw.email !== null && raw.email !== '') {
      if (typeof raw.email !== 'string' || !EMAIL_PATTERN.test(raw.email.trim())) {
        issues.add(`${path}.email`, 'Email must be a valid email address.');
      } else {
        email = raw.email.trim().toLowerCase();
      }
    }
    let type: IdentityType = 'other';
    if (raw.type !== undefined && raw.type !== null && raw.type !== '') {
      const normalized = typeof raw.type === 'string' ? raw.type.trim().toLowerCase() : '';
      if (!IDENTITY_TYPES.has(normalized)) {
        issues.add(`${path}.type`, 'type must be one of human, service, machine, api_key, other.');
      } else {
        type = normalized as IdentityType;
      }
    }
    let status: PrivilegeUserStatus = 'unknown';
    if (raw.status !== undefined && raw.status !== null && raw.status !== '') {
      const normalized = typeof raw.status === 'string' ? raw.status.trim().toLowerCase() : '';
      if (!USER_STATUSES.has(normalized)) {
        issues.add(`${path}.status`, 'status must be one of active, disabled, unknown.');
      } else {
        status = normalized as PrivilegeUserStatus;
      }
    }
    const department = optionalString(raw.department, `${path}.department`, 120, issues);
    const lastActiveAt =
      raw.last_active_at === undefined || raw.last_active_at === null || raw.last_active_at === ''
        ? null
        : normalizeDate(raw.last_active_at, `${path}.last_active_at`, issues);
    if (id) {
      const lower = id.toLowerCase();
      const prior = seenIds.get(lower);
      if (prior) issues.add(`${path}.id`, `Duplicate user id "${id}" (also at ${prior}).`);
      else seenIds.set(lower, path);
    }
    if (email) {
      const prior = seenEmails.get(email);
      if (prior) issues.add(`${path}.email`, `Email "${email}" is used by more than one user (also at ${prior}); user identity is ambiguous.`);
      else seenEmails.set(email, path);
    }
    if (id) {
      users.push({ externalId: id, displayName, email, type, department, status, lastActiveAt });
    }
  }
  return users;
}

function normalizePermissions(items: RawItems, issues: IssueCollector): PrivilegePermission[] {
  const permissions: PrivilegePermission[] = [];
  const seenIds = new Map<string, string>();
  const seenKeys = new Map<string, string>();
  for (const { raw, path } of items.permissions) {
    rejectUnknownKeys(raw, JSON_PERMISSION_KEYS, path, issues);
    const id = requireId(raw.id, `${path}.id`, issues);
    if (typeof raw.key !== 'string' || raw.key.trim().length === 0) {
      issues.add(`${path}.key`, 'A permission key is required (format resource:action, for example billing:read, billing:* or *:*).');
      continue;
    }
    const key = raw.key.trim().toLowerCase();
    const match = PERMISSION_KEY_PATTERN.exec(key);
    if (!match) {
      issues.add(`${path}.key`, `Permission key "${key.slice(0, 60)}" is not valid. Use resource:action with lowercase letters, numbers, dashes or underscores; "*" is the only wildcard.`);
      continue;
    }
    const resource = match[1] as string;
    const action = match[2] as string;
    if (raw.resource !== undefined && raw.resource !== null && raw.resource !== '') {
      if (typeof raw.resource !== 'string' || raw.resource.trim().toLowerCase() !== resource) {
        issues.add(`${path}.resource`, `resource must match the key prefix "${resource}".`);
      }
    }
    if (raw.action !== undefined && raw.action !== null && raw.action !== '') {
      if (typeof raw.action !== 'string' || raw.action.trim().toLowerCase() !== action) {
        issues.add(`${path}.action`, `action must match the key suffix "${action}".`);
      }
    }
    const description = optionalString(raw.description, `${path}.description`, 400, issues);
    if (id) {
      const lower = id.toLowerCase();
      const prior = seenIds.get(lower);
      if (prior) issues.add(`${path}.id`, `Duplicate permission id "${id}" (also at ${prior}).`);
      else seenIds.set(lower, path);
    }
    const priorKey = seenKeys.get(key);
    if (priorKey) issues.add(`${path}.key`, `Duplicate permission key "${key}" (also at ${priorKey}).`);
    else seenKeys.set(key, path);
    if (id) permissions.push({ externalId: id, key, resource, action, description });
  }
  return permissions;
}

function normalizeRoles(items: RawItems, issues: IssueCollector): PrivilegeRole[] {
  const roles: PrivilegeRole[] = [];
  const seenIds = new Map<string, string>();
  for (const { raw, path } of items.roles) {
    rejectUnknownKeys(raw, JSON_ROLE_KEYS, path, issues);
    const id = requireId(raw.id, `${path}.id`, issues);
    const name = optionalString(raw.name, `${path}.name`, 160, issues) ?? id ?? '';
    const description = optionalString(raw.description, `${path}.description`, 600, issues);
    const lastUsedAt =
      raw.last_used_at === undefined || raw.last_used_at === null || raw.last_used_at === ''
        ? null
        : normalizeDate(raw.last_used_at, `${path}.last_used_at`, issues);
    const permissionIds: string[] = [];
    if (raw.permissions !== undefined && raw.permissions !== null) {
      if (!Array.isArray(raw.permissions)) {
        issues.add(`${path}.permissions`, 'permissions must be an array of permission ids.');
      } else {
        if (raw.permissions.length > 200) issues.add(`${path}.permissions`, 'A role may reference at most 200 permissions.');
        const seen = new Set<string>();
        for (const [index, entry] of raw.permissions.entries()) {
          if (typeof entry !== 'string' || entry.trim().length === 0) {
            issues.add(`${path}.permissions[${index}]`, 'Permission reference must be a non-empty permission id.');
            continue;
          }
          const permId = entry.trim();
          if (seen.has(permId)) {
            issues.add(`${path}.permissions[${index}]`, `Permission "${permId}" is listed more than once in this role.`);
            continue;
          }
          seen.add(permId);
          permissionIds.push(permId);
        }
      }
    }
    if (id) {
      const lower = id.toLowerCase();
      const prior = seenIds.get(lower);
      if (prior) issues.add(`${path}.id`, `Duplicate role id "${id}" (also at ${prior}).`);
      else seenIds.set(lower, path);
    }
    if (id) roles.push({ externalId: id, name, description, permissionIds, lastUsedAt });
  }
  return roles;
}

function normalizeAssignments(items: RawItems, issues: IssueCollector): PrivilegeAssignment[] {
  const assignments: PrivilegeAssignment[] = [];
  const seenIds = new Map<string, string>();
  const seenTriples = new Map<string, string>();
  for (const { raw, path } of items.assignments) {
    rejectUnknownKeys(raw, JSON_ASSIGNMENT_KEYS, path, issues);
    const id = requireId(raw.id, `${path}.id`, issues);
    const userId = requireId(raw.user, `${path}.user`, issues);
    const roleId = requireId(raw.role, `${path}.role`, issues);
    const scope = optionalString(raw.scope, `${path}.scope`, 160, issues);
    const assignedAt =
      raw.assigned_at === undefined || raw.assigned_at === null || raw.assigned_at === ''
        ? null
        : normalizeDate(raw.assigned_at, `${path}.assigned_at`, issues);
    if (id) {
      const lower = id.toLowerCase();
      const prior = seenIds.get(lower);
      if (prior) issues.add(`${path}.id`, `Duplicate assignment id "${id}" (also at ${prior}).`);
      else seenIds.set(lower, path);
    }
    if (userId && roleId) {
      const triple = `${userId.toLowerCase()}|${roleId.toLowerCase()}|${scope ?? ''}`;
      const prior = seenTriples.get(triple);
      if (prior) issues.add(path, `Duplicate assignment: user "${userId}" already has role "${roleId}" with scope "${scope ?? ''}" (also at ${prior}).`);
      else seenTriples.set(triple, path);
    }
    if (id && userId && roleId) assignments.push({ externalId: id, userId, roleId, scope, assignedAt });
  }
  return assignments;
}

/**
 * Parse and validate an uploaded access snapshot. Throws PrivilegeImportError
 * when anything is malformed, duplicated or ambiguous.
 */
export function parsePrivilegeImport(filename: string, content: string, nowIso = new Date().toISOString()): PrivilegeDataset {
  const issues = new IssueCollector();
  const lower = filename.toLowerCase();
  const format: 'json' | 'csv' | null = lower.endsWith('.json') ? 'json' : lower.endsWith('.csv') ? 'csv' : null;
  if (!format) {
    throw new PrivilegeImportError([{ path: 'filename', message: 'PRIVILEGE accepts .json or .csv access snapshots only.' }]);
  }
  if (typeof content !== 'string' || content.trim().length === 0) {
    throw new PrivilegeImportError([{ path: '$', message: 'The uploaded file is empty.' }]);
  }
  const rawItems = format === 'json' ? readJsonBundle(content, nowIso, issues) : readCsvBundle(content, nowIso, issues);
  if (!rawItems || issues.hasIssues) {
    issues.throwIfAny();
    throw new PrivilegeImportError([{ path: '$', message: 'The uploaded file could not be read.' }]);
  }
  const items = jsonToRaw(rawItems);

  const totalRecords = items.users.length + items.roles.length + items.permissions.length + items.assignments.length;
  if (totalRecords === 0) {
    throw new PrivilegeImportError([{ path: '$', message: 'The snapshot contains no user, role, permission or assignment records.' }]);
  }

  const users = normalizeUsers(items, issues);
  const permissions = normalizePermissions(items, issues);
  const roles = normalizeRoles(items, issues);
  const assignments = normalizeAssignments(items, issues);

  // Cross-reference checks: every reference must resolve inside the snapshot.
  const userIds = new Set(users.map((u) => u.externalId));
  const roleIds = new Set(roles.map((r) => r.externalId));
  const permissionIds = new Set(permissions.map((p) => p.externalId));
  let rolePermissionLinks = 0;
  for (const [roleIndex, role] of roles.entries()) {
    const sourcePath = items.roles[roleIndex]?.path ?? `roles[${roleIndex}]`;
    const seen = new Set<string>();
    for (const permId of role.permissionIds) {
      if (!permissionIds.has(permId)) {
        issues.add(`${sourcePath}.permissions`, `Role "${role.externalId}" references unknown permission "${permId}".`);
        continue;
      }
      if (seen.has(permId)) continue;
      seen.add(permId);
      rolePermissionLinks += 1;
    }
  }
  if (rolePermissionLinks > PRIVILEGE_LIMITS.maxRolePermissionLinks) {
    issues.add('$', `Too many role-to-permission links: ${rolePermissionLinks}. The limit is ${PRIVILEGE_LIMITS.maxRolePermissionLinks} per import.`);
  }
  for (const [index, assignment] of assignments.entries()) {
    const sourcePath = items.assignments[index]?.path ?? `assignments[${index}]`;
    if (!userIds.has(assignment.userId)) issues.add(`${sourcePath}.user`, `Assignment "${assignment.externalId}" references unknown user "${assignment.userId}".`);
    if (!roleIds.has(assignment.roleId)) issues.add(`${sourcePath}.role`, `Assignment "${assignment.externalId}" references unknown role "${assignment.roleId}".`);
  }
  if (userIds.size !== new Set(users.map((u) => u.externalId.toLowerCase())).size) issues.add('$.users', 'User ids must be unique (case-insensitive).');
  if (roleIds.size !== new Set(roles.map((r) => r.externalId.toLowerCase())).size) issues.add('$.roles', 'Role ids must be unique (case-insensitive).');

  issues.throwIfAny();

  return {
    format,
    users,
    roles,
    permissions,
    assignments,
    referenceDate: items.referenceDate ?? nowIso,
    assetName: items.assetName,
    warnings: items.warnings,
  };
}
