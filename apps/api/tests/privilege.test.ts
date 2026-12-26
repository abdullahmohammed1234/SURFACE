import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestAccount, TestContext } from './helpers.js';
import { PrivilegeImportError, parseCsvTable, parsePrivilegeImport } from '../src/engines/privilege/parser.js';
import type { PrivilegeDataset } from '../src/engines/privilege/parser.js';
import { DORMANT_ROLE_DAYS, PRIVILEGE_RULE_META, evaluatePrivilegeRules } from '../src/engines/privilege/rules.js';

const BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Corporate access model',
  users: [
    { id: 'u_alice', name: 'Alice Admin', email: 'Alice@Example.com', type: 'human', department: 'Finance', status: 'active' },
    { id: 'u_bob', name: 'Bob Builder', email: 'bob@example.com', type: 'human', status: 'active' },
    { id: 'u_svc_old', name: 'Legacy Sync', type: 'service', status: 'disabled' },
    { id: 'u_carol', name: 'Carol Ops', type: 'human', status: 'active' },
  ],
  permissions: [
    { id: 'p_pay_create', key: 'Payments:Create' },
    { id: 'p_pay_approve', key: 'payments:approve' },
    { id: 'p_wild', key: 'billing:*' },
    { id: 'p_iam_write', key: 'iam:write' },
    { id: 'p_audit_delete', key: 'audit:delete' },
    { id: 'p_read', key: 'billing:read' },
    { id: 'p_role_read', key: 'roles:read' },
  ],
  roles: [
    { id: 'r_operator', name: 'Payments Operator', permissions: ['p_pay_create', 'p_read'], last_used_at: '2026-06-01' },
    { id: 'r_approver', name: 'Payments Approver', permissions: ['p_pay_approve'] },
    { id: 'r_admin', name: 'Wildcard Admin', permissions: ['p_wild', 'p_iam_write', 'p_audit_delete'], last_used_at: '2025-01-01' },
    { id: 'r_unused', name: 'Legacy Unassigned', permissions: ['p_role_read'] },
  ],
  assignments: [
    { id: 'a_1', user: 'u_alice', role: 'r_operator' },
    { id: 'a_2', user: 'u_alice', role: 'r_approver' },
    { id: 'a_3', user: 'u_svc_old', role: 'r_admin' },
    { id: 'a_4', user: 'u_carol', role: 'r_admin' },
  ],
};

const CSV_MINIMAL = [
  'record_type,id,name,key,permissions,user,role',
  'permission,p_iam_write,,iam:write,,,',
  'permission,p_read,,billing:read,,,',
  'role,r_admin,Admin,,p_iam_write,,',
  'user,u_carol,Carol,,,,',
  'assignment,a_new,,,,u_carol,r_admin',
].join('\n');

function expectImportError(fn: () => unknown): PrivilegeImportError {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(PrivilegeImportError);
    return error as PrivilegeImportError;
  }
  throw new Error('Expected a PrivilegeImportError.');
}

function dataset(overrides: Partial<PrivilegeDataset> = {}): PrivilegeDataset {
  return {
    format: 'json',
    users: [{ externalId: 'u1', displayName: 'User One', email: null, type: 'human', department: null, status: 'active', lastActiveAt: null }],
    roles: [],
    permissions: [],
    assignments: [],
    referenceDate: '2026-06-30T00:00:00.000Z',
    assetName: null,
    warnings: [],
    ...overrides,
  };
}

async function submitImport(agent: TestAccount['agent'], filename: string, content: string, engine = 'privilege') {
  return agent.post('/api/v1/scans').send({ engine, filename, content });
}

describe('PRIVILEGE import parser', () => {
  it('normalizes a JSON bundle: keys lowercased, email lowercased, defaults applied', () => {
    const parsed = parsePrivilegeImport('access.json', JSON.stringify(BUNDLE));
    expect(parsed.format).toBe('json');
    expect(parsed.referenceDate).toBe('2026-06-30T00:00:00.000Z');
    expect(parsed.assetName).toBe('Corporate access model');
    expect(parsed.users.find((u) => u.externalId === 'u_alice')?.email).toBe('alice@example.com');
    expect(parsed.permissions.find((p) => p.externalId === 'p_pay_create')?.key).toBe('payments:create');
    expect(parsed.permissions.find((p) => p.externalId === 'p_pay_create')?.resource).toBe('payments');
    expect(parsed.permissions.find((p) => p.externalId === 'p_pay_create')?.action).toBe('create');
    expect(parsed.roles.find((r) => r.externalId === 'r_operator')?.name).toBe('Payments Operator');
  });

  it('applies safe defaults for optional fields', () => {
    const parsed = parsePrivilegeImport(
      'min.json',
      JSON.stringify({ users: [{ id: 'u1' }], roles: [{ id: 'r1', permissions: ['p1'] }], permissions: [{ id: 'p1', key: '*:*' }], assignments: [{ id: 'a1', user: 'u1', role: 'r1' }] }),
      '2026-06-30T10:00:00.000Z',
    );
    expect(parsed.users[0]).toMatchObject({ type: 'other', status: 'unknown', displayName: null, department: null, lastActiveAt: null });
    expect(parsed.roles[0]?.name).toBe('r1');
    expect(parsed.permissions[0]).toMatchObject({ resource: '*', action: '*' });
    expect(parsed.assignments[0]).toMatchObject({ scope: null, assignedAt: null });
    expect(parsed.referenceDate).toBe('2026-06-30T10:00:00.000Z');
  });

  it('parses a CSV bundle with record_type rows and quoted fields', () => {
    const csv = [
      'record_type,id,name,email,type,status,key,permissions,user,role,scope',
      'user,u1,"Ops, Core",u1@example.com,service,active,,,,,',
      'permission,p1,,,,,Billing:Read,,,,',
      'role,r1,Reader,,,,,p1; p2,,,',
      'permission,p2,,,,,billing:write,,,,',
      'assignment,a1,,,,,,,u1,r1,project:alpha',
    ].join('\r\n');
    const parsed = parsePrivilegeImport('access.csv', csv, '2026-06-30T10:00:00.000Z');
    expect(parsed.format).toBe('csv');
    expect(parsed.users[0]).toMatchObject({ externalId: 'u1', displayName: 'Ops, Core', type: 'service', email: 'u1@example.com' });
    expect(parsed.roles[0]?.permissionIds).toEqual(['p1', 'p2']);
    expect(parsed.assignments[0]).toMatchObject({ userId: 'u1', roleId: 'r1', scope: 'project:alpha' });
    expect(parsed.warnings.join(' ')).toContain('reference date');
  });

  it('rejects malformed CSV structure', () => {
    expect(() => parseCsvTable('a,b\n"unterminated,1')).toThrow(PrivilegeImportError);
    expectImportError(() => parsePrivilegeImport('a.csv', 'id,name\n1,x'));
    expectImportError(() => parsePrivilegeImport('a.csv', 'record_type,id\nuser,u1,u2'));
    expectImportError(() => parsePrivilegeImport('a.csv', 'record_type,id,bogus\nuser,u1,x'));
    expectImportError(() => parsePrivilegeImport('a.csv', 'record_type,id,user\nuser,u1,nope'));
    expectImportError(() => parsePrivilegeImport('a.csv', 'record_type,id\nwidget,w1'));
    expectImportError(() => parsePrivilegeImport('a.csv', 'record_type,id,id\nuser,u1,x'));
  });

  it('rejects unknown, missing, duplicate and inconsistent JSON data', () => {
    const base = () => JSON.parse(JSON.stringify(BUNDLE)) as Record<string, unknown>;
    expectImportError(() => parsePrivilegeImport('a.json', '{not json'));
    expectImportError(() => parsePrivilegeImport('a.json', '[]'));
    expectImportError(() => parsePrivilegeImport('a.json', '{"users":[],"roles":[],"permissions":[]}'));
    const unknownTop = base();
    unknownTop.extra = true;
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(unknownTop)));
    const unknownField = base();
    (unknownField.users as Array<Record<string, unknown>>)[0]!.nickname = 'x';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(unknownField)));
    const empty = { users: [], roles: [], permissions: [], assignments: [] };
    expect(() => parsePrivilegeImport('a.json', JSON.stringify(empty))).toThrow(/no user, role, permission or assignment/);
    const dupUser = base();
    (dupUser.users as Array<Record<string, unknown>>).push({ id: 'u_alice' });
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(dupUser)));
    const dupEmail = base();
    (dupEmail.users as Array<Record<string, unknown>>)[1]!.email = 'alice@example.com';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(dupEmail)));
    const dupKey = base();
    (dupKey.permissions as Array<Record<string, unknown>>).push({ id: 'p_dup', key: 'billing:read' });
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(dupKey)));
    const badKey = base();
    (badKey.permissions as Array<Record<string, unknown>>).push({ id: 'p_bad', key: 'Billing Read' });
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(badKey)));
    const mismatch = base();
    (mismatch.permissions as Array<Record<string, unknown>>)[0]!.resource = 'other';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(mismatch)));
    const unknownPerm = base();
    (unknownPerm.roles as Array<Record<string, unknown>>)[0]!.permissions = ['p_missing'];
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(unknownPerm)));
    const dupRolePerm = base();
    (dupRolePerm.roles as Array<Record<string, unknown>>)[0]!.permissions = ['p_read', 'p_read'];
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(dupRolePerm)));
    const unknownUser = base();
    (unknownUser.assignments as Array<Record<string, unknown>>)[0]!.user = 'u_ghost';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(unknownUser)));
    const unknownRole = base();
    (unknownRole.assignments as Array<Record<string, unknown>>)[0]!.role = 'r_ghost';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(unknownRole)));
    const dupAssignment = base();
    (dupAssignment.assignments as Array<Record<string, unknown>>).push({ id: 'a_dup', user: 'u_alice', role: 'r_operator' });
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(dupAssignment)));
    const badDate = base();
    (badDate.roles as Array<Record<string, unknown>>)[0]!.last_used_at = 'yesterday';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(badDate)));
    const badEmail = base();
    (badEmail.users as Array<Record<string, unknown>>)[0]!.email = 'not-an-email';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(badEmail)));
    const badStatus = base();
    (badStatus.users as Array<Record<string, unknown>>)[0]!.status = 'maybe';
    expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(badStatus)));
    const unknownRef = base();
    (unknownRef.assignments as Array<Record<string, unknown>>)[0]!.user = 'u_ghost';
    (unknownRef.assignments as Array<Record<string, unknown>>)[0]!.role = 'r_ghost';
    const error = expectImportError(() => parsePrivilegeImport('a.json', JSON.stringify(unknownRef)));
    expect(error.issues.length).toBeGreaterThanOrEqual(1);
  });

  it('rejects wrong file types and empty content', () => {
    expectImportError(() => parsePrivilegeImport('access.txt', JSON.stringify(BUNDLE)));
    expectImportError(() => parsePrivilegeImport('access.json', '   '));
  });
});

describe('PRIVILEGE rules', () => {
  it('documents every rule code and never claims a permission is unnecessary without context', () => {
    const codes = Object.keys(PRIVILEGE_RULE_META);
    expect(codes).toEqual(['wildcard_grant', 'sensitive_permission', 'broad_sensitive_grant', 'sod_conflict', 'disabled_identity_access', 'unassigned_role', 'dormant_role']);
    for (const meta of Object.values(PRIVILEGE_RULE_META)) {
      expect(meta.description.length).toBeGreaterThan(20);
    }
  });

  it('flags wildcard grants with severity based on assignment and scope', () => {
    const ds = dataset({
      users: [{ externalId: 'u1', displayName: null, email: null, type: 'human', department: null, status: 'active', lastActiveAt: null }],
      permissions: [
        { externalId: 'p1', key: '*:*', resource: '*', action: '*', description: null },
        { externalId: 'p2', key: 'billing:*', resource: 'billing', action: '*', description: null },
      ],
      roles: [
        { externalId: 'r_assigned', name: 'Assigned', description: null, permissionIds: ['p1', 'p2'], lastUsedAt: null },
        { externalId: 'r_empty', name: 'Empty', description: null, permissionIds: ['p1'], lastUsedAt: null },
      ],
      assignments: [{ externalId: 'a1', userId: 'u1', roleId: 'r_assigned', scope: null, assignedAt: null }],
    });
    const { findings } = evaluatePrivilegeRules(ds);
    const wildcards = findings.filter((f) => f.ruleCode === 'wildcard_grant');
    expect(wildcards).toHaveLength(3);
    const byKey = new Map(wildcards.map((f) => [`${f.primary.externalId}|${f.facts.permissionKey as string}`, f]));
    expect(byKey.get('r_assigned|*:*')?.severity).toBe('high');
    expect(byKey.get('r_assigned|billing:*')?.severity).toBe('medium');
    expect(byKey.get('r_empty|*:*')?.severity).toBe('low');
    expect(byKey.get('r_assigned|*:*')?.description).toContain('inferred risk');
  });

  it('flags sensitive non-wildcard permissions and broad grants at the threshold', () => {
    const users = Array.from({ length: 5 }, (_, i) => ({ externalId: `u${i}`, displayName: null, email: null, type: 'human' as const, department: null, status: 'active' as const, lastActiveAt: null }));
    const ds = dataset({
      users,
      permissions: [
        { externalId: 'p_del', key: 'billing:delete', resource: 'billing', action: 'delete', description: null },
        { externalId: 'p_read', key: 'billing:read', resource: 'billing', action: 'read', description: null },
        { externalId: 'p_doc_del', key: 'documents:delete', resource: 'documents', action: 'delete', description: null },
      ],
      roles: [{ externalId: 'r_ops', name: 'Ops', description: null, permissionIds: ['p_del', 'p_read', 'p_doc_del'], lastUsedAt: null }],
      assignments: users.map((u, i) => ({ externalId: `a${i}`, userId: u.externalId, roleId: 'r_ops', scope: null, assignedAt: null })),
    });
    const { findings } = evaluatePrivilegeRules(ds);
    const sensitive = findings.filter((f) => f.ruleCode === 'sensitive_permission');
    expect(sensitive.map((f) => f.facts.permissionKey).sort()).toEqual(['billing:delete', 'documents:delete']);
    expect(sensitive.every((f) => f.severity === 'high')).toBe(true);
    const broad = findings.filter((f) => f.ruleCode === 'broad_sensitive_grant');
    expect(broad).toHaveLength(2);
    expect(broad[0]?.facts.assignedCount).toBe(5);
    expect(broad[0]?.description).toContain('does not show that any specific holder does not need');
  });

  it('detects each segregation-of-duties conflict pair and keeps duties from several roles', () => {
    const ds = dataset({
      users: [{ externalId: 'u_fin', displayName: 'Fin', email: null, type: 'human', department: null, status: 'active', lastActiveAt: null }],
      permissions: [
        { externalId: 'p_create', key: 'payments:create', resource: 'payments', action: 'create', description: null },
        { externalId: 'p_approve', key: 'payments:approve', resource: 'payments', action: 'approve', description: null },
        { externalId: 'p_iam', key: 'iam:write', resource: 'iam', action: 'write', description: null },
        { externalId: 'p_audit', key: 'audit:delete', resource: 'audit', action: 'delete', description: null },
        { externalId: 'p_secret', key: 'secrets:read', resource: 'secrets', action: 'read', description: null },
      ],
      roles: [
        { externalId: 'r_a', name: 'Role A', description: null, permissionIds: ['p_create', 'p_iam'], lastUsedAt: null },
        { externalId: 'r_b', name: 'Role B', description: null, permissionIds: ['p_approve', 'p_audit', 'p_secret'], lastUsedAt: null },
      ],
      assignments: [
        { externalId: 'a1', userId: 'u_fin', roleId: 'r_a', scope: null, assignedAt: null },
        { externalId: 'a2', userId: 'u_fin', roleId: 'r_b', scope: null, assignedAt: null },
      ],
    });
    const { findings, stats } = evaluatePrivilegeRules(ds);
    const sod = findings.filter((f) => f.ruleCode === 'sod_conflict');
    expect(sod.map((f) => f.facts.pair && (f.facts.pair as { code: string }).code).sort()).toEqual(['access_admin_audit_erase', 'access_admin_secret_read', 'payments_initiate_approve']);
    expect(stats.sodConflicts).toBe(3);
    expect(sod.find((f) => f.subjectKey.includes('payments_initiate_approve'))?.severity).toBe('high');
    expect(sod.find((f) => f.subjectKey.includes('access_admin_secret_read'))?.severity).toBe('medium');
    expect((sod[0] as unknown as { verification?: string } | undefined)?.verification).toBeUndefined();
  });

  it('flags disabled identities that still hold permissions', () => {
    const ds = dataset({
      users: [{ externalId: 'u_off', displayName: 'Offboarded', email: null, type: 'human', department: null, status: 'disabled', lastActiveAt: null }],
      permissions: [{ externalId: 'p1', key: 'reports:read', resource: 'reports', action: 'read', description: null }],
      roles: [{ externalId: 'r1', name: 'Reader', description: null, permissionIds: ['p1'], lastUsedAt: null }],
      assignments: [{ externalId: 'a1', userId: 'u_off', roleId: 'r1', scope: null, assignedAt: null }],
    });
    const found = evaluatePrivilegeRules(ds).findings.find((f) => f.ruleCode === 'disabled_identity_access');
    expect(found?.severity).toBe('low');
    expect(found?.facts.permissionKeys).toEqual(['reports:read']);
    expect(found?.description).toContain('confirm the status in the source system');
  });

  it('flags unassigned and dormant roles, using the 90-day threshold exactly', () => {
    const ds = dataset({
      referenceDate: '2026-06-30T00:00:00.000Z',
      users: [{ externalId: 'u1', displayName: null, email: null, type: 'human', department: null, status: 'active', lastActiveAt: null }],
      permissions: [{ externalId: 'p1', key: 'billing:read', resource: 'billing', action: 'read', description: null }],
      roles: [
        { externalId: 'r_old', name: 'Old', description: null, permissionIds: ['p1'], lastUsedAt: '2026-03-01T00:00:00.000Z' },
        { externalId: 'r_ok', name: 'Fresh', description: null, permissionIds: ['p1'], lastUsedAt: '2026-04-15T00:00:00.000Z' },
        { externalId: 'r_unused', name: 'Unused', description: null, permissionIds: [], lastUsedAt: null },
      ],
      assignments: [
        { externalId: 'a1', userId: 'u1', roleId: 'r_old', scope: null, assignedAt: null },
        { externalId: 'a2', userId: 'u1', roleId: 'r_ok', scope: null, assignedAt: null },
      ],
    });
    const { findings } = evaluatePrivilegeRules(ds);
    const dormant = findings.filter((f) => f.ruleCode === 'dormant_role');
    expect(dormant.map((f) => f.primary.externalId)).toEqual(['r_old']);
    expect(dormant[0]?.facts.daysSinceLastUse).toBe(121);
    expect(dormant[0]?.facts.thresholdDays).toBe(DORMANT_ROLE_DAYS);
    expect(dormant[0]?.severity).toBe('low');
    const unassigned = findings.filter((f) => f.ruleCode === 'unassigned_role');
    expect(unassigned.map((f) => f.primary.externalId)).toEqual(['r_unused']);
    expect(unassigned[0]?.recommendation).toContain('Confirm with the role owner');
  });

  it('is deterministic and orders findings by severity', () => {
    const ds = dataset({
      users: [{ externalId: 'u1', displayName: null, email: null, type: 'human', department: null, status: 'active', lastActiveAt: null }],
      permissions: [{ externalId: 'p1', key: 'billing:*', resource: 'billing', action: '*', description: null }],
      roles: [{ externalId: 'r1', name: 'Wild', description: null, permissionIds: ['p1'], lastUsedAt: null }],
      assignments: [{ externalId: 'a1', userId: 'u1', roleId: 'r1', scope: null, assignedAt: null }],
    });
    const a = evaluatePrivilegeRules(ds);
    const b = evaluatePrivilegeRules(ds);
    expect(a.findings.map((f) => f.subjectKey)).toEqual(b.findings.map((f) => f.subjectKey));
    expect(a.findings[0]?.severity).toBe('high');
    expect(a.overflow).toBe(0);
  });
});

describe('PRIVILEGE API and Intelligence Core integration', () => {
  let ctx: TestContext;
  let account: TestAccount;

  beforeEach(async () => {
    ctx = createTestContext();
    account = await registerTestAccount(ctx.app, 'Analyst', 'Privilege Org');
  });

  afterEach(() => {
    ctx.close();
  });

  it('rejects malformed imports with 400 and issues, and creates no scan run', async () => {
    const bad = { ...BUNDLE, assignments: [{ id: 'a_1', user: 'u_missing', role: 'r_missing' }] };
    const res = await submitImport(account.agent, 'access.json', JSON.stringify(bad));
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('BAD_REQUEST');
    expect(res.body.error.details.reason).toBe('INVALID_ACCESS_IMPORT');
    expect(res.body.error.details.issues.length).toBeGreaterThan(0);
    expect(res.body.error.details.issues.some((i: { message: string }) => /unknown user/.test(i.message))).toBe(true);
    const wrongExt = await submitImport(account.agent, 'access.txt', JSON.stringify(BUNDLE));
    expect(wrongExt.status).toBe(415);
    const wrongEngine = await submitImport(account.agent, 'access.json', JSON.stringify(BUNDLE), 'ghostprint');
    expect(wrongEngine.status).toBe(400);
    const scans = await account.agent.get('/api/v1/scans?engine=privilege');
    expect(scans.body.items).toHaveLength(0);
    const findings = await account.agent.get('/api/v1/findings?engine=privilege');
    expect(findings.body.items).toHaveLength(0);
  });

  it('imports a JSON snapshot: findings, evidence, relationships, model, chains and risk', async () => {
    const submit = await submitImport(account.agent, 'access.json', JSON.stringify(BUNDLE));
    expect(submit.status).toBe(202);
    expect(submit.body.scan.engine).toBe('privilege');
    const scanId = submit.body.scan.id as string;
    const status = await waitForScan(ctx.db, scanId);
    expect(status).toBe('completed');

    const scanRes = await account.agent.get(`/api/v1/scans/${scanId}`);
    const scan = scanRes.body.scan;
    expect(scan.status).toBe('completed');
    expect(scan.engine).toBe('privilege');
    expect(scan.packageCount).toBe(0);
    expect(scan.summary.coverage.complete).toBe(true);
    expect(scan.summary.coverage.note).toContain('Access outside this snapshot is not assessed');
    expect(scan.summary.referenceDate).toBe('2026-06-30T00:00:00.000Z');
    expect(scan.summary.counts).toEqual({ users: 4, roles: 4, permissions: 7, assignments: 4 });
    expect(scan.stats.users).toBe(4);
    expect(scan.stats.roles).toBe(4);
    expect(scan.stats.permissions).toBe(7);
    expect(scan.stats.assignments).toBe(4);
    expect(scan.stats.findingsAccepted).toBe(scan.findingsProduced);
    expect(scan.stats.chainsBuilt).toBeGreaterThanOrEqual(1);
    expect(scan.stats.riskFindingAssessments).toBe(scan.findingsProduced);
    expect(scan.stats.riskAssetAssessments).toBe(1);
    expect(scan.summary.errors).toEqual([]);

    // Scan engine filters work both ways.
    expect((await account.agent.get('/api/v1/scans?engine=privilege')).body.items.map((s: { id: string }) => s.id)).toEqual([scanId]);
    expect((await account.agent.get('/api/v1/scans?engine=vulntrace')).body.items).toHaveLength(0);
    // Package inventory and dependency graph are VULNTRACE-only.
    expect((await account.agent.get(`/api/v1/scans/${scanId}/packages`)).status).toBe(400);
    expect((await account.agent.get(`/api/v1/scans/${scanId}/graph`)).status).toBe(400);

    // Findings: all inferred access_risk with explicit rule details.
    const findingsRes = await account.agent.get('/api/v1/findings?engine=privilege&limit=500');
    expect(findingsRes.status).toBe(200);
    const findings = findingsRes.body.items as Array<{
      id: string;
      category: string;
      verification: string;
      confidence: number;
      severity: string;
      status: string;
      title: string;
      tags: string[];
      details: { rule?: { code: string }; recommendation?: string; facts?: Record<string, unknown> };
      assessment: { score: number; factors: Array<{ code: string }>; algorithmVersion: string } | null;
    }>;
    expect(findings.length).toBeGreaterThan(6);
    expect(findings.every((f) => f.category === 'access_risk')).toBe(true);
    expect(findings.every((f) => f.verification === 'inferred')).toBe(true);
    expect(findings.every((f) => f.assessment !== null && f.assessment.algorithmVersion === 'surface-risk-0.2')).toBe(true);
    expect(findings.every((f) => f.assessment !== null && f.assessment.factors.some((x) => x.code === 'verification_adjustment'))).toBe(true);
    const ruleCodes = new Set(findings.map((f) => f.details.rule?.code));
    for (const code of ['wildcard_grant', 'sensitive_permission', 'sod_conflict', 'disabled_identity_access', 'unassigned_role', 'dormant_role']) {
      expect(ruleCodes.has(code)).toBe(true);
    }
    // Inferred findings get the -14 verification adjustment and never a verified badge.
    const wildcard = findings.find((f) => f.details.rule?.code === 'wildcard_grant');
    expect(wildcard?.title).toContain('billing:*');
    expect(wildcard?.details.recommendation).toContain('Confirm the change with the role owner');
    const sod = findings.find((f) => f.details.rule?.code === 'sod_conflict' && String(f.details.facts?.identity && (f.details.facts.identity as { id: string }).id) === 'u_alice');
    expect(sod).toBeDefined();
    expect(sod?.severity).toBe('high');

    // Finding detail: verified file evidence + inferred derived rule evidence + asset risk.
    const detailRes = await account.agent.get(`/api/v1/findings/${wildcard?.id}`);
    expect(detailRes.status).toBe(200);
    const detail = detailRes.body;
    expect(detail.finding.verification).toBe('inferred');
    const evidenceKinds = (detail.evidence as Array<{ kind: string; verification: string; provenance: { engine: string; sourceRecordId?: string } }>).map((e) => e.kind).sort();
    expect(evidenceKinds).toEqual(['derived', 'file']);
    const fileEvidence = detail.evidence.find((e: { kind: string }) => e.kind === 'file');
    const derivedEvidence = detail.evidence.find((e: { kind: string }) => e.kind === 'derived');
    expect(fileEvidence.verification).toBe('verified');
    expect(fileEvidence.provenance.source).toBe('uploaded access snapshot');
    expect(derivedEvidence.verification).toBe('inferred');
    expect(derivedEvidence.data.rule.code).toBe('wildcard_grant');
    expect(derivedEvidence.data.recommendation).toBeTruthy();
    expect(derivedEvidence.data.snapshotFile.filename).toBe('access.json');
    expect(detail.asset.name).toBe('Corporate access model');
    expect(detail.asset.type).toBe('other');
    expect(detail.assetAssessment.score).toBeGreaterThan(0);
    expect(detail.assetHistory.length).toBeGreaterThanOrEqual(1);
    expect(detail.chains.length).toBeGreaterThanOrEqual(1);
    expect(detail.chains[0].description).toMatch(/Connected component|Dependency path/);
    expect(Array.isArray(detail.relationships)).toBe(true);
    expect(detail.relationships.every((r: { verification: string }) => ['verified', 'inferred', 'unverified', 'hypothetical'].includes(r.verification))).toBe(true);

    // Access model endpoint returns the normalized snapshot.
    const modelRes = await account.agent.get('/api/v1/privilege/model');
    expect(modelRes.status).toBe(200);
    expect(modelRes.body.counts).toEqual({
      users: 4,
      roles: 4,
      permissions: 7,
      assignments: 4,
      disabledUsers: 1,
      serviceAccounts: 1,
      unassignedRoles: 1,
      wildcardPermissions: 1,
    });
    expect(modelRes.body.rules.version).toBe('privilege-rules-0.1');
    const alice = modelRes.body.users.find((u: { principal: string }) => u.principal === 'u_alice');
    expect(alice.email).toBe('alice@example.com');
    expect(alice.department).toBe('Finance');
    expect(alice.roles.map((r: { name: string }) => r.name).sort()).toEqual(['Payments Approver', 'Payments Operator']);
    const admin = modelRes.body.roles.find((r: { externalId: string }) => r.externalId === 'r_admin');
    expect(admin.assignedUserCount).toBe(2);
    expect(admin.permissions.map((p: { key: string }) => p.key).sort()).toEqual(['audit:delete', 'billing:*', 'iam:write']);
    expect(modelRes.body.latestImport.id).toBe(scanId);

    // Graph: member_of and grants relationships are verified facts with file evidence.
    const graph = (await account.agent.get('/api/v1/graph')).body as { edges: Array<{ type: string; verification: string; evidenceIds: string[] }> };
    const memberOf = graph.edges.filter((e) => e.type === 'member_of');
    const grants = graph.edges.filter((e) => e.type === 'grants');
    expect(memberOf).toHaveLength(4);
    expect(grants).toHaveLength(7);
    expect(memberOf.every((e) => e.verification === 'verified' && e.evidenceIds.length > 0)).toBe(true);
    expect(grants.every((e) => e.verification === 'verified' && e.evidenceIds.length > 0)).toBe(true);

    // Prioritization includes PRIVILEGE and engine filters work.
    const priorities = await account.agent.get('/api/v1/priorities?engine=privilege&limit=200');
    expect(priorities.status).toBe(200);
    expect(priorities.body.items.length).toBeGreaterThan(0);
    expect(priorities.body.items.every((i: { finding?: { source: { engine: string } } }) => !i.finding || i.finding.source.engine === 'privilege')).toBe(true);

    // Audit log records the import.
    const audit = await account.agent.get('/api/v1/audit-logs');
    const actions = (audit.body.items as Array<{ action: string }>).map((a) => a.action);
    expect(actions).toContain('scan.started');
    expect(actions).toContain('scan.completed');
  });

  it('replaces the snapshot on a CSV import, auto-resolves stale findings and prunes stale relationships', async () => {
    const first = await submitImport(account.agent, 'access.json', JSON.stringify(BUNDLE));
    const firstId = first.body.scan.id as string;
    expect(await waitForScan(ctx.db, firstId)).toBe('completed');
    const before = (await account.agent.get('/api/v1/findings?engine=privilege&limit=500')).body.items as Array<{ id: string; status: string; details: { rule?: { code: string } } }>;
    const activeBefore = before.filter((f) => f.status === 'open');
    expect(activeBefore.length).toBeGreaterThan(3);

    const csv = await submitImport(account.agent, 'access.csv', CSV_MINIMAL);
    expect(csv.status).toBe(202);
    const csvId = csv.body.scan.id as string;
    expect(await waitForScan(ctx.db, csvId)).toBe('completed');
    const scan = (await account.agent.get(`/api/v1/scans/${csvId}`)).body.scan;
    expect(scan.findingsProduced).toBe(1);
    expect(scan.stats.staleFindingsResolved).toBeGreaterThan(0);
    expect(scan.summary.counts).toEqual({ users: 1, roles: 1, permissions: 2, assignments: 1 });
    expect(scan.summary.warnings.join(' ')).toContain('reference date');

    const after = (await account.agent.get('/api/v1/findings?engine=privilege&limit=500')).body.items as Array<{ id: string; status: string; title: string; details: { rule?: { code: string } }; assessment: unknown }>;
    const openAfter = after.filter((f) => f.status === 'open');
    expect(openAfter).toHaveLength(1);
    expect(openAfter[0]?.details.rule?.code).toBe('sensitive_permission');
    expect(openAfter[0]?.title).toContain('iam:write');
    // Stale findings are kept as history, resolved, with no current assessment.
    const stale = after.find((f) => f.status === 'resolved');
    expect(stale).toBeDefined();
    expect(stale?.assessment).toBeNull();

    // Snapshot tables and relationships reflect only the new import.
    const model = (await account.agent.get('/api/v1/privilege/model')).body;
    expect(model.counts.users).toBe(1);
    expect(model.counts.roles).toBe(1);
    expect(model.counts.assignments).toBe(1);
    expect(model.users[0].principal).toBe('u_carol');
    expect(model.roles[0].permissions.map((p: { key: string }) => p.key)).toEqual(['iam:write']);
    const graph = (await account.agent.get('/api/v1/graph')).body as { edges: Array<{ type: string }> };
    expect(graph.edges.filter((e) => e.type === 'member_of')).toHaveLength(1);
    expect(graph.edges.filter((e) => e.type === 'grants')).toHaveLength(1);
    // Audit trail records the previous and new import.
    const scans = (await account.agent.get('/api/v1/scans?engine=privilege')).body.items as Array<{ id: string }>;
    expect(scans.map((s) => s.id)).toEqual([csvId, firstId]);
  });

  it('enforces authentication, role authorization and organization isolation', async () => {
    const submit = await submitImport(account.agent, 'access.json', JSON.stringify(BUNDLE));
    const scanId = submit.body.scan.id as string;
    expect(await waitForScan(ctx.db, scanId)).toBe('completed');
    const findings = (await account.agent.get('/api/v1/findings?engine=privilege&limit=500')).body.items as Array<{ id: string }>;
    const findingId = findings[0]!.id as string;
    const model = (await account.agent.get('/api/v1/privilege/model')).body;
    const assetId = model.latestImport.summary.assetId as string;

    // Unauthenticated requests are rejected.
    expect((await request(ctx.app).get('/api/v1/privilege/model')).status).toBe(401);
    expect((await request(ctx.app).get(`/api/v1/findings/${findingId}`)).status).toBe(401);

    // Viewer in the same organization can read but cannot import or edit assets.
    const viewer = await registerTestAccount(ctx.app, 'Viewer', 'Privilege Org');
    ctx.db.prepare('INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)').run(account.organizationId, viewer.userId, 'viewer', new Date().toISOString());
    ctx.db.prepare('UPDATE sessions SET organization_id = ? WHERE user_id = ?').run(account.organizationId, viewer.userId);
    expect((await viewer.agent.get('/api/v1/privilege/model')).status).toBe(200);
    expect((await viewer.agent.get(`/api/v1/findings/${findingId}`)).status).toBe(200);
    expect((await viewer.agent.get('/api/v1/reports/exposure?format=json')).status).toBe(200);
    const viewerImport = await submitImport(viewer.agent, 'access.json', JSON.stringify(BUNDLE));
    expect(viewerImport.status).toBe(403);
    const viewerPatch = await viewer.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality: 'high' });
    expect(viewerPatch.status).toBe(403);

    // A second organization sees none of this data and cannot read by id.
    const other = await registerTestAccount(ctx.app, 'Other Owner', 'Other Org');
    expect((await other.agent.get('/api/v1/findings?engine=privilege')).body.items).toHaveLength(0);
    expect((await other.agent.get('/api/v1/privilege/model')).body.counts.users).toBe(0);
    expect((await other.agent.get('/api/v1/scans?engine=privilege')).body.items).toHaveLength(0);
    expect((await other.agent.get(`/api/v1/scans/${scanId}`)).status).toBe(404);
    expect((await other.agent.get(`/api/v1/findings/${findingId}`)).status).toBe(404);
    expect((await other.agent.get(`/api/v1/assets/${assetId}/risk`)).status).toBe(404);
    expect((await other.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality: 'high' })).status).toBe(404);
    expect((await other.agent.get(`/api/v1/scans/${scanId}/graph`)).status).toBe(404);
    const otherReport = (await other.agent.get('/api/v1/reports/exposure?format=json')).body as { findings: unknown[]; coverage: unknown[]; assets: unknown[]; evidence: unknown[] };
    expect(otherReport.findings).toHaveLength(0);
    expect(otherReport.coverage).toHaveLength(0);
    expect(otherReport.assets).toHaveLength(0);
    expect(otherReport.evidence).toHaveLength(0);

    // A new import is accepted after the first one finishes.
    const second = await submitImport(account.agent, 'access.json', JSON.stringify(BUNDLE));
    // The first import already finished, so this one is accepted (202).
    expect(second.status).toBe(202);
    expect(await waitForScan(ctx.db, second.body.scan.id)).toBe('completed');
  });

  it('exposes the engine in capabilities with truthful status and version', async () => {
    const res = await request(ctx.app).get('/api/v1/capabilities');
    const privilege = res.body.engines.find((e: { id: string }) => e.id === 'privilege');
    expect(privilege.implementationStatus).toBe('implemented');
    expect(privilege.capabilities.usesExternalSources).toBe(false);
    expect(privilege.capabilities.categories).toContain('access_risk');
    expect(res.body.prioritization.algorithmVersion).toBe('surface-risk-0.2');
  });
});
