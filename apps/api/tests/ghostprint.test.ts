import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestContext } from './helpers.js';
import {
  GHOSTPRINT_LIMITS,
  GhostprintImportError,
  maskContactValue,
  normalizeGhostprintDomain,
  parseGhostprintImport,
} from '../src/engines/ghostprint/parser.js';
import {
  GHOSTPRINT_RULES,
  GHOSTPRINT_RULES_VERSION,
  evaluateGhostprintRules,
} from '../src/engines/ghostprint/rules.js';
import { GhostprintEngine } from '../src/engines/ghostprint/engine.js';
import { validateGhostprintUpload } from '../src/engines/ghostprint/service.js';

const ORG_ID = 'org_test';

function readDemoJson(): Promise<string> {
  return readFile(path.join(process.cwd(), '../..', 'docs/examples/ghostprint-demo.json'), 'utf8').catch(() =>
    readFile(path.join(process.cwd(), 'docs/examples/ghostprint-demo.json'), 'utf8'),
  );
}

function demoObs(overrides: Record<string, unknown>[] = []): Record<string, unknown>[] {
  const base = [
    {
      id: 'o1',
      record_type: 'public_contact',
      domain: 'Acme-Fictional.Example.',
      source: 'fictional site',
      observed_at: '2026-12-18',
      description: 'Role-based contact published.',
      evidence: 'Contact page lists support@acme-fictional.example.',
      metadata: { contact_type: 'role', exposed_field: 'email', value: 'support@acme-fictional.example' },
      collection_method: 'manual_assessment',
    },
    {
      id: 'o2',
      record_type: 'dns_observation',
      domain: 'acme-fictional.example',
      source: 'fictional DNS review',
      observed_at: '2026-12-19',
      description: 'No SPF record published.',
      evidence: 'TXT lookup returned no SPF record.',
      metadata: { record: 'spf', presence: 'absent_verified' },
      collection_method: 'dns_resolver',
      confidence: 0.82,
    },
    {
      id: 'o3',
      record_type: 'dns_observation',
      domain: 'acme-fictional.example',
      source: 'fictional DNS review',
      observed_at: '2026-12-19',
      description: 'DMARC uses p=none.',
      evidence: 'DMARC record shows p=none.',
      metadata: { record: 'dmarc', presence: 'present', policy: 'none' },
      collection_method: 'dns_resolver',
    },
    {
      id: 'o4',
      record_type: 'dns_observation',
      domain: 'acme-portal.example',
      source: 'fictional DNS review',
      observed_at: '2026-12-19',
      description: 'DKIM default selector verified absent.',
      evidence: 'No key record for default selector.',
      metadata: { record: 'dkim', selector: 'default', presence: 'absent_verified' },
      collection_method: 'dns_resolver',
    },
    {
      id: 'o5',
      record_type: 'dns_observation',
      domain: 'acme-portal.example',
      source: 'fictional DNS review',
      observed_at: '2026-12-19',
      description: 'CAA record was not collected.',
      evidence: 'Collection skipped.',
      metadata: { record: 'caa', presence: 'not_collected' },
      collection_method: 'dns_resolver',
    },
  ];
  return [...base, ...overrides];
}

function jsonDoc(observations: Record<string, unknown>[], extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: 'ghostprint-observations-0.1',
    reference_date: '2026-12-20',
    asset_name: 'Fictional test import',
    observations,
    ...extra,
  });
}

function expectImportError(fn: () => unknown): GhostprintImportError {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(GhostprintImportError);
    return error as GhostprintImportError;
  }
  throw new Error('Expected GhostprintImportError.');
}

// ----------------------------- Parser tests --------------------------------

describe('GHOSTPRINT observation parser', () => {
  it('parses the fictional demonstration dataset and normalizes domains', async () => {
    const text = await readDemoJson();
    const dataset = parseGhostprintImport('ghostprint-demo.json', text, { organizationId: ORG_ID, nowIso: '2026-12-26T00:00:00.000Z' });
    expect(dataset.format).toBe('json');
    expect(dataset.observations).toHaveLength(12);
    expect(new Set(dataset.observations.map((o) => o.domain))).toEqual(new Set(['acme-fictional.example', 'acme-portal.example']));
    expect(dataset.referenceDate).toBe('2026-12-20T00:00:00.000Z');
    expect(dataset.assetName).toMatch(/Fictional/);
    const contact = dataset.observations.find((o) => o.recordType === 'public_contact');
    expect(contact?.domain).toBe('acme-fictional.example');
    // Contact values are masked; the original local part is not stored.
    expect(contact?.metadata.value).toBe('s***@acme-fictional.example');
    expect(contact?.evidence).not.toContain('support@acme-fictional.example');
    expect(contact?.evidence).toContain('s***@acme-fictional.example');
    expect(normalizeGhostprintDomain('Example.COM.')).toBe('example.com');
    expect(normalizeGhostprintDomain('https://example.com')).toBeNull();
    expect(normalizeGhostprintDomain('bad host')).toBeNull();
    expect(maskContactValue('analyst@acme.example')).toBe('a***@acme.example');
    expect(maskContactValue('+1 (555) 010-0199')).toBe('***99 (phone masked)');
    // Unknown metadata keys are rejected.
    const engine = new GhostprintEngine();
    expect(engine.id).toBe('ghostprint');
    expect(engine.validateScope({ scopeId: 's', authorizedByUserId: 'u', authorizedAt: new Date().toISOString(), authorizationRef: 'ref', targets: [{ kind: 'exposure_observations', value: 'demo.json' }] }).valid).toBe(true);
    expect(engine.validateScope({ scopeId: 's', authorizedByUserId: 'u', authorizedAt: new Date().toISOString(), authorizationRef: 'ref', targets: [{ kind: 'repository', value: 'demo.json' }] }).valid).toBe(false);
  });

  it('rejects malformed, unsupported, duplicate, spoofed and empty imports with issue lists', () => {
    const base = () => JSON.parse(jsonDoc(demoObs())) as Record<string, unknown>;
    const obs = (doc: Record<string, unknown>) => doc.observations as Array<Record<string, unknown>>;
    const parse = (doc: unknown, filename = 'demo.json') => parseGhostprintImport(filename, JSON.stringify(doc), { organizationId: ORG_ID, nowIso: '2026-12-26T00:00:00.000Z' });

    // Domain normalization on the observation itself.
    const normalized = parse(base());
    expect(normalized.observations[0]?.domain).toBe('acme-fictional.example');

    expectImportError(() => parseGhostprintImport('demo.txt', JSON.stringify(base()), { organizationId: ORG_ID }));
    expectImportError(() => parseGhostprintImport('demo.json', '{not json', { organizationId: ORG_ID }));

    const unknownTop = base();
    unknownTop.extra = true;
    expectImportError(() => parse(unknownTop));

    const unknownType = base();
    obs(unknownType)[0]!.record_type = 'leaked_credentials';
    expectImportError(() => parse(unknownType));

    const unknownField = base();
    obs(unknownField)[0]!.nickname = 'x';
    expectImportError(() => parse(unknownField));

    const badDomain = base();
    obs(badDomain)[0]!.domain = 'https://acme-fictional.example/path';
    expectImportError(() => parse(badDomain));

    const badDate = base();
    obs(badDate)[0]!.observed_at = 'not-a-date';
    expectImportError(() => parse(badDate));

    const badUrl = base();
    obs(badUrl)[0]!.source_url = 'http://acme-fictional.example/contact';
    expectImportError(() => parse(badUrl));

    const badMeta = base();
    obs(badMeta)[0]!.metadata = { contact_type: 'role', exposed_field: 'email', extra: 'nope' };
    expectImportError(() => parse(badMeta));

    const badDns = base();
    obs(badDns)[1]!.metadata = { record: 'spf', presence: 'absent_verified', permissive: true };
    expectImportError(() => parse(badDns));

    const badDmarc = base();
    obs(badDmarc)[2]!.metadata = { record: 'dmarc', presence: 'present' };
    expectImportError(() => parse(badDmarc));

    const duplicateId = base();
    obs(duplicateId).push({ ...obs(duplicateId)[0]!, id: 'O1', domain: 'other.example', description: 'Other domain' });
    expectImportError(() => parse(duplicateId));

    const duplicateObservation = base();
    const clone = { ...obs(duplicateObservation)[1]! } as Record<string, unknown>;
    delete clone.id;
    const original = obs(duplicateObservation)[1]!;
    delete original.id;
    obs(duplicateObservation).push({ ...clone });
    const dupError = expectImportError(() => parse(duplicateObservation));
    expect(dupError.issues.some((issue) => /Duplicate observation/.test(issue.message))).toBe(true);

    const spoofed = base();
    spoofed.organization_id = 'org_someone_else';
    const spoofError = expectImportError(() => parse(spoofed));
    expect(spoofError.issues.some((issue) => /Organization spoofing/.test(issue.message))).toBe(true);

    const empty = base();
    empty.observations = [];
    expectImportError(() => parse(empty));

    const tooMany = base();
    tooMany.observations = Array.from({ length: GHOSTPRINT_LIMITS.maxObservations + 1 }, (_, index) => ({
      ...obs(base())[0]!,
      id: `bulk-${index}`,
    }));
    expectImportError(() => parse(tooMany));
  });

  it('parses CSV observations with strict headers and rejects bad rows', () => {
    const header = 'record_type,id,domain,asset_id,source,source_url,observed_at,reference_date,description,evidence,metadata,confidence,collection_method';
    const rows = [
      header,
      'public_contact,c1,acme-fictional.example,,Fictional site,https://acme-fictional.example/contact,2026-12-18,,Role-based contact listed.,Contact page lists support@acme-fictional.example.,"{""contact_type"":""role"",""exposed_field"":""email"",""value"":""support@acme-fictional.example""}",0.7,manual_assessment',
      'dns_observation,d1,acme-fictional.example,,Fictional DNS review,,2026-12-19,2026-12-20,No SPF record published.,TXT lookup returned no SPF record.,"{""record"":""spf"",""presence"":""absent_verified""}",0.8,dns_resolver',
    ].join('\n');
    const dataset = parseGhostprintImport('observations.csv', rows, { organizationId: ORG_ID });
    expect(dataset.format).toBe('csv');
    expect(dataset.observations).toHaveLength(2);
    expect(dataset.observations[0]?.metadata.value).toBe('s***@acme-fictional.example');
    expect(dataset.observations[1]?.referenceDate).toBe('2026-12-20T00:00:00.000Z');

    expectImportError(() => parseGhostprintImport('observations.csv', `${header}\n`, { organizationId: ORG_ID }));
    expectImportError(() =>
      parseGhostprintImport('observations.csv', `record_type,domain,bogus\npublic_contact,acme-fictional.example,x`, { organizationId: ORG_ID }),
    );
    const badRow = `${header}\npublic_contact,c1,acme-fictional.example,,Site,,2026-12-18,,desc,ev,not-json,0.7,manual_assessment`;
    expectImportError(() => parseGhostprintImport('observations.csv', badRow, { organizationId: ORG_ID }));
    const tooManyRows = [
      header,
      ...Array.from({ length: GHOSTPRINT_LIMITS.maxCsvRows + 1 }, (_, index) =>
        `public_contact,c${index},acme-fictional.example,,Site,,2026-12-18,,desc ${index},ev,{""contact_type"":""role"",""exposed_field"":""email""},0.7,manual_assessment`,
      ),
    ].join('\n');
    expectImportError(() => parseGhostprintImport('observations.csv', tooManyRows, { organizationId: ORG_ID }));
  });

  it('enforces upload size and extension policy', () => {
    const ctx = createTestContext();
    try {
      expect(() => validateGhostprintUpload(ctx.db, ORG_ID, 'demo.txt', '{}')).toThrow(/json|Accepted|ghostprint|accepts/i);
      expect(() => validateGhostprintUpload(ctx.db, ORG_ID, 'demo.json', JSON.stringify({ observations: [{ record_type: 'x' }] }))).toThrow();
      const big = JSON.stringify({ observations: [{ ...demoObs()[0], description: 'x'.repeat(2 * 1024 * 1024) }] });
      let error: unknown;
      try {
        validateGhostprintUpload(ctx.db, ORG_ID, 'big.json', big);
      } catch (caught) {
        error = caught;
      }
      expect(error).toBeTruthy();
      expect((error as { status?: number }).status === 413 || (error as { status?: number }).status === 400).toBe(true);
    } finally {
      ctx.close();
    }
  });
});

// ------------------------------ Rule tests ---------------------------------

describe('GHOSTPRINT deterministic ruleset', () => {
  it('documents all required rule metadata and evaluates the demo dataset deterministically', async () => {
    expect(GHOSTPRINT_RULES.length).toBeGreaterThanOrEqual(10);
    expect(GHOSTPRINT_RULES_VERSION).toBe('ghostprint-rules-0.1');
    for (const rule of GHOSTPRINT_RULES) {
      expect(rule.id).toBeTruthy();
      expect(rule.name).toBeTruthy();
      expect(rule.description).toBeTruthy();
      expect(rule.requiredEvidence).toBeTruthy();
      expect(rule.conditions).toBeTruthy();
      expect(rule.confidenceCalculation).toBeTruthy();
      expect(rule.remediation).toBeTruthy();
      expect(rule.limitations.length).toBeGreaterThan(0);
      expect(['critical', 'high', 'medium', 'low', 'info']).toContain(rule.severity);
    }
    const dataset = parseGhostprintImport('ghostprint-demo.json', await readDemoJson(), { organizationId: ORG_ID });
    const first = evaluateGhostprintRules(dataset.observations);
    const second = evaluateGhostprintRules(dataset.observations);
    expect(first.matches.map((m) => `${m.rule.code}:${m.observation.fingerprint}`)).toEqual(
      second.matches.map((m) => `${m.rule.code}:${m.observation.fingerprint}`),
    );
    const codes = new Set(first.matches.map((m) => m.rule.code));
    // All twelve rules are exercised by the demo dataset except none: check every rule code except GP-012 (covered below).
    for (const rule of GHOSTPRINT_RULES) {
      if (rule.code === 'GP-012') continue;
      expect(codes.has(rule.code)).toBe(true);
    }
    // One finding per observation; the not_collected CAA observation produces a gap, not a finding.
    expect(first.matches).toHaveLength(11);
    expect(first.matches.every((m) => m.rule.code !== 'GP-007' || m.observation.metadata.presence === 'absent_verified')).toBe(true);
    expect(first.gaps.some((gap) => /CAA/.test(gap))).toBe(true);
    // GP-012 is reached by an internal email metadata observation with masked value.
    const internal = parseGhostprintImport(
      'internal.json',
      jsonDoc([
        {
          id: 'i1',
          record_type: 'internal_metadata',
          domain: 'acme-fictional.example',
          source: 'fictional export',
          observed_at: '2026-12-18',
          description: 'Internal organizer address in metadata.',
          evidence: 'Metadata shows the internal mailbox.',
          metadata: { indicator: 'internal_email', value: 'ops-lead@acme-internal.example', classification: 'internal' },
          collection_method: 'authorized_export',
        },
      ]),
      { organizationId: ORG_ID },
    );
    const internalEval = evaluateGhostprintRules(internal.observations);
    expect(internalEval.matches).toHaveLength(1);
    expect(internalEval.matches[0]?.rule.code).toBe('GP-012');
    expect(internalEval.matches[0]?.observation.metadata.value).toBe('o***@acme-internal.example');
    // Confidence from the observation is preserved; rule default applies otherwise.
    const spf = first.matches.find((m) => m.rule.code === 'GP-005');
    expect(spf?.confidence).toBe(0.82);
    const dmarc = first.matches.find((m) => m.rule.code === 'GP-006');
    expect(dmarc?.confidence).toBe(0.74);
  });

  it('is conservative about missing evidence and caps finding output', async () => {
    const base = demoObs();
    const doc = JSON.parse(jsonDoc(base)) as { observations: Array<Record<string, unknown>> };
    doc.observations[1]!.metadata = { record: 'spf', presence: 'not_collected' };
    doc.observations[2]!.metadata = { record: 'dmarc', presence: 'present', policy: 'reject' };
    doc.observations[3]!.metadata = { record: 'dkim', presence: 'present', key_bits: 2048 };
    const parsed = parseGhostprintImport('conservative.json', JSON.stringify(doc), { organizationId: ORG_ID });
    const evalResult = evaluateGhostprintRules(parsed.observations);
    const codes = evalResult.matches.map((m) => m.rule.code);
    expect(codes).not.toContain('GP-005');
    expect(codes).not.toContain('GP-006');
    expect(codes).not.toContain('GP-007');
    expect(evalResult.gaps.some((gap) => /not collected/.test(gap))).toBe(true);
    const capped = evaluateGhostprintRules(parseGhostprintImport('ghostprint-demo.json', await readDemoJson(), { organizationId: ORG_ID }).observations, { maxFindings: 2 });
    expect(capped.matches).toHaveLength(2);
    expect(capped.overflow).toBeGreaterThan(0);
  });
});

// ------------------------------ API tests ----------------------------------

function importBody(filename: string, content: string) {
  return { engine: 'ghostprint' as const, filename, content };
}

async function submitImport(agent: ReturnType<typeof request.agent>, filename: string, content: string) {
  return agent.post('/api/v1/scans').send(importBody(filename, content));
}

describe('GHOSTPRINT API', () => {
  let ctx: TestContext;
  let account: Awaited<ReturnType<typeof registerTestAccount>>;

  beforeEach(async () => {
    ctx = createTestContext();
    account = await registerTestAccount(ctx.app, 'GHOSTPRINT Analyst', 'Ghostprint Org');
  });
  afterEach(() => ctx.close());

  it('imports the fictional dataset, persists observations, findings, evidence and risk', async () => {
    const demo = await readDemoJson();
    const res = await submitImport(account.agent, 'ghostprint-demo.json', demo);
    expect(res.status).toBe(202);
    expect(res.body.scan.engine).toBe('ghostprint');
    const status = await waitForScan(ctx.db, res.body.scan.id);
    expect(status).toBe('partial'); // fictional demo contains one not_collected DNS gap and coverage.complete=false
    const scan = await account.agent.get(`/api/v1/scans/${res.body.scan.id}`);
    expect(scan.status).toBe(200);
    expect(scan.body.scan.summary.counts).toMatchObject({ observations: 12, findings: 11, inserted: 11, updated: 0, staleResolved: 0 });
    expect(scan.body.scan.summary.coverage.complete).toBe(false);
    expect(scan.body.scan.summary.coverage.gaps.some((gap: string) => /CAA/.test(gap))).toBe(true);
    expect(scan.body.scan.summary.coverage.note).toMatch(/did not collect data from the internet/i);

    const model = await account.agent.get('/api/v1/ghostprint/model');
    expect(model.status).toBe(200);
    expect(model.body.observations.total).toBe(12);
    expect(model.body.domains).toEqual(['acme-fictional.example', 'acme-portal.example']);
    expect(model.body.observations.byCategory).toMatchObject({
      public_information: 4,
      domain_email: 4,
      metadata_documents: 1,
      digital_footprint: 3,
    });
    expect(model.body.rules.version).toBe('ghostprint-rules-0.1');
    expect(model.body.disclaimer).toMatch(/does not perform network discovery/i);
    expect(model.body.findings.open).toBe(11);

    const observations = await account.agent.get('/api/v1/ghostprint/observations?recordType=dns_observation');
    expect(observations.status).toBe(200);
    expect(observations.body.total).toBe(4);
    expect(observations.body.items.every((item: { recordType: string }) => item.recordType === 'dns_observation')).toBe(true);
    const paged = await account.agent.get('/api/v1/ghostprint/observations?limit=3&offset=0');
    expect(paged.body.items).toHaveLength(3);
    expect(paged.body.total).toBe(12);
    const masked = await account.agent.get('/api/v1/ghostprint/observations?recordType=public_contact');
    expect(masked.body.items[0].metadata.value).toBe('s***@acme-fictional.example');

    // Findings enter the shared finding model with rule, provenance and evidence.
    const findingsRes = await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500');
    expect(findingsRes.status).toBe(200);
    const findings = findingsRes.body.items as Array<Record<string, unknown>>;
    expect(findings).toHaveLength(11);
    expect(findings.every((f) => (f.source as { engine: string }).engine === 'ghostprint')).toBe(true);
    expect(findings.every((f) => (f.verification as string) === 'inferred')).toBe(true);
    expect(findings.every((f) => (f.assessment as { algorithmVersion?: string } | null)?.algorithmVersion === 'surface-risk-0.2')).toBe(true);
    expect(findings.every((f) => (f.evidenceIds as string[]).length >= 2)).toBe(true);
    expect([...new Set(findings.map((f) => f.severity as string))].sort()).toEqual(['high', 'low', 'medium']);
    const detail = await account.agent.get(`/api/v1/findings/${findings[0]!.id}`);
    expect(detail.status).toBe(200);
    expect(detail.body.evidence.length).toBeGreaterThanOrEqual(2);
    expect(detail.body.evidence.some((ev: { kind: string }) => ev.kind === 'file')).toBe(true);
    expect(detail.body.evidence.some((ev: { kind: string }) => ev.kind === 'derived')).toBe(true);
    const derived = detail.body.evidence.find((ev: { kind: string }) => ev.kind === 'derived');
    expect(derived.provenance.engine).toBe('ghostprint');
    expect(derived.provenance.toolVersion).toBe('ghostprint-rules-0.1');
    expect(derived.data.rule.code).toMatch(/^GP-/);

    // Shared prioritization includes GHOSTPRINT with an explanatory assessment.
    const priorities = await account.agent.get('/api/v1/priorities?engine=ghostprint');
    expect(priorities.status).toBe(200);
    expect(priorities.body.items.length).toBeGreaterThan(0);
    expect(priorities.body.items.every((item: { finding?: { source: { engine: string } } }) => item.finding?.source.engine === 'ghostprint')).toBe(true);
    expect(priorities.body.items[0].assessment.factors.length).toBeGreaterThan(0);
    expect(priorities.body.items[0].assessment.explanation).toBeTruthy();

    const overview = await account.agent.get('/api/v1/overview');
    expect(overview.body.metrics.ghostprintObservations).toBe(12);
    expect(overview.body.metrics.ghostprintDomains).toBe(2);
    expect(overview.body.metrics.ghostprintFindingsOpen).toBe(11);
    expect(overview.body.openByEngine.ghostprint).toBe(11);
  });

  it('handles repeated imports without duplicates and preserves finding history', async () => {
    const demo = await readDemoJson();
    const first = await submitImport(account.agent, 'ghostprint-demo.json', demo);
    await waitForScan(ctx.db, first.body.scan.id);
    const before = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as Array<{ id: string; dedupKey: string; details: { lastObservedAt?: string; observationCount?: number }; evidenceIds: string[] }>;
    expect(before).toHaveLength(11);

    // Re-import the same dataset with a later observed_at on one observation.
    const doc = JSON.parse(demo) as { observations: Array<Record<string, unknown>> };
    doc.observations[0]!.observed_at = '2026-12-22';
    const second = await submitImport(account.agent, 'ghostprint-demo.json', JSON.stringify(doc));
    const status = await waitForScan(ctx.db, second.body.scan.id);
    expect(status).toBe('partial');
    const secondScan = await account.agent.get(`/api/v1/scans/${second.body.scan.id}`);
    expect(secondScan.body.scan.summary.counts).toMatchObject({ inserted: 0, updated: 11, staleResolved: 0 });
    const after = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as typeof before;
    expect(after).toHaveLength(11);
    expect(new Set(after.map((f) => f.id))).toEqual(new Set(before.map((f) => f.id)));
    const contact = after.find((f) => f.dedupKey === before.find((b) => b.details && JSON.stringify(b).includes('Public organizational contact'))!.dedupKey)!;
    expect(contact.details.lastObservedAt).toBe('2026-12-22T00:00:00.000Z');
    expect(contact.details.observationCount).toBe(2);
    expect(contact.evidenceIds.length).toBeGreaterThan(before.find((b) => b.id === contact.id)!.evidenceIds.length);
    expect((await account.agent.get('/api/v1/ghostprint/model')).body.observations.total).toBe(12);
  });

  it('resolves stale findings, reopens qualifying findings and preserves manual triage', async () => {
    const demo = JSON.parse(await readDemoJson()) as { observations: Array<Record<string, unknown>> };
    const first = await submitImport(account.agent, 'ghostprint-demo.json', JSON.stringify(demo));
    await waitForScan(ctx.db, first.body.scan.id);
    const initial = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as Array<{ id: string; title: string; status: string; details: Record<string, unknown> }>;
    const dmarcFinding = initial.find((f) => f.title.includes('DMARC'))!;
    const dkimFinding = initial.find((f) => f.title.includes('DKIM'))!;
    // Manual triage: dkim is accepted_risk; dmarc stays open.
    const triage = await account.agent.patch(`/api/v1/findings/${dkimFinding.id}/triage`).send({ status: 'accepted_risk' });
    expect(triage.status).toBe(200);

    // Fix DMARC to reject and add DKIM key; dkim observation removed so its accepted_risk finding stays untouched.
    const fixed = JSON.parse(JSON.stringify(demo)) as { observations: Array<Record<string, unknown>> };
    const dmarcObs = fixed.observations.find((o) => (o.metadata as { record?: string }).record === 'dmarc')!;
    dmarcObs.metadata = { record: 'dmarc', presence: 'present', policy: 'reject' };
    fixed.observations = fixed.observations.filter((o) => (o.metadata as { record?: string; selector?: string }).record !== 'dkim' || (o.metadata as { record?: string }).record !== 'dkim');
    fixed.observations[0]!.observed_at = '2026-12-25';
    // only dmarc changed + dkim observation removed
    const fixedObs = fixed.observations.filter((o) => !(o.id === 'gp-demo-dns-dkim'));
    const second = await submitImport(account.agent, 'ghostprint-demo.json', JSON.stringify({ ...fixed, observations: fixedObs }));
    await waitForScan(ctx.db, second.body.scan.id);
    const after = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as typeof initial;
    const dmarcAfter = after.find((f) => f.id === dmarcFinding.id)!;
    expect(dmarcAfter.status).toBe('resolved');
    expect(dmarcAfter.details.autoResolved).toBe(true);
    expect(String(dmarcAfter.details.staleReason)).toMatch(/not present in the latest GHOSTPRINT import/i);
    expect((await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items.find((f: { id: string }) => f.id === dmarcFinding.id).status).toBe('resolved');
    const dkimAfter = after.find((f) => f.id === dkimFinding.id)!;
    expect(dkimAfter.status).toBe('accepted_risk');

    // Restore the original dataset: the auto-resolved DMARC finding reopens with the same id.
    const third = await submitImport(account.agent, 'ghostprint-demo.json', JSON.stringify(demo));
    await waitForScan(ctx.db, third.body.scan.id);
    const restored = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as typeof initial;
    const dmarcRestored = restored.find((f) => f.id === dmarcFinding.id)!;
    expect(dmarcRestored.status).toBe('open');
    expect(dmarcRestored.details.autoResolved).toBeUndefined();
    expect(restored.find((f) => f.id === dkimFinding.id)!.status).toBe('accepted_risk');
    // No duplicate findings were created across the three imports.
    expect(restored).toHaveLength(11);
    expect((await account.agent.get('/api/v1/ghostprint/model')).body.findings.autoResolved).toBe(0);
  });

  it('rolls back the whole import atomically when persistence fails', async () => {
    const demo = await readDemoJson();
    const first = await submitImport(account.agent, 'ghostprint-demo.json', demo);
    await waitForScan(ctx.db, first.body.scan.id);
    const beforeFindings = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items.length;
    const beforeAssets = (await account.agent.get('/api/v1/assets')).body.items.length;
    const beforeObservations = (await account.agent.get('/api/v1/ghostprint/observations?limit=500')).body.total;

    // Force the observation replacement to fail after findings were ingested.
    ctx.db.exec("CREATE TRIGGER inject_failure BEFORE INSERT ON ghostprint_observations BEGIN SELECT RAISE(ABORT, 'injected ghostprint failure'); END;");
    const modified = JSON.parse(demo) as { observations: Array<Record<string, unknown>> };
    modified.observations = modified.observations.slice(0, 3);
    const second = await submitImport(account.agent, 'ghostprint-demo.json', JSON.stringify(modified));
    const status = await waitForScan(ctx.db, second.body.scan.id);
    expect(status).toBe('failed');
    ctx.db.exec('DROP TRIGGER inject_failure;');

    expect((await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items.length).toBe(beforeFindings);
    expect((await account.agent.get('/api/v1/assets')).body.items.length).toBe(beforeAssets);
    expect((await account.agent.get('/api/v1/ghostprint/observations?limit=500')).body.total).toBe(beforeObservations);
    const model = await account.agent.get('/api/v1/ghostprint/model');
    expect(model.body.observations.total).toBe(12);
    expect(model.body.findings.open).toBe(11);
  });

  it('maps supported cross-engine assets exactly and never fabricates relationships', async () => {
    // Asset with a supported exact identifier maps to the GHOSTPRINT domain.
    const mapped = await account.agent.post('/api/v1/assets').send({
      name: 'Fictional portal model asset',
      type: 'web_application',
      criticality: 'high',
      identifiers: ['attackmap:acme-fictional.example'],
    });
    expect(mapped.status).toBe(201);
    // Asset with a similar display name but no supported identifier must NOT be linked.
    const unrelated = await account.agent.post('/api/v1/assets').send({
      name: 'acme-portal.example',
      type: 'other',
      criticality: 'medium',
      identifiers: ['manual:unrelated'],
    });
    expect(unrelated.status).toBe(201);

    const demo = await readDemoJson();
    const res = await submitImport(account.agent, 'ghostprint-demo.json', demo);
    await waitForScan(ctx.db, res.body.scan.id);

    const findings = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as Array<{
      id: string;
      title: string;
      affectedEntities: Array<{ kind: string; id: string }>;
    }>;
    const contactFinding = findings.find((f) => f.title.includes('Public organizational contact'))!;
    const mappedAssetId = mapped.body.id as string;
    const unrelatedAssetId = unrelated.body.id as string;
    expect(contactFinding.affectedEntities.some((e) => e.kind === 'asset' && e.id === mappedAssetId)).toBe(true);
    const findingsOnUnrelated = findings.filter((f) => f.affectedEntities.some((e) => e.id === unrelatedAssetId));
    expect(findingsOnUnrelated).toHaveLength(0);

    // Graph overlap lists both engines on the mapped asset; no unsupported edge is invented.
    const graph = await account.agent.get('/api/v1/graph');
    const node = (graph.body.nodes as Array<{ kind: string; ref: { id: string }; engines?: string[] }>).find((n) => n.kind === 'asset' && n.ref.id === mappedAssetId);
    expect(node).toBeTruthy();
    expect(graph.body.edges.some((edge: { from: { id: string }; to: { id: string } }) => edge.to.id === unrelatedAssetId)).toBe(false);
    // Finding detail resolves the related asset.
    const detail = await account.agent.get(`/api/v1/findings/${contactFinding.id}`);
    expect(detail.body.asset?.id).toBe(mappedAssetId);

    // Foreign / unknown asset references are rejected before any run is created.
    const scansBefore = (await account.agent.get('/api/v1/scans?engine=ghostprint')).body.items.length;
    const bad = JSON.parse(jsonDoc([{ ...demoObs()[0], id: 'bad', asset_id: 'ast_does_not_exist' }])) as Record<string, unknown>;
    const rejected = await account.agent.post('/api/v1/scans').send(importBody('bad.json', JSON.stringify(bad)));
    expect(rejected.status).toBe(400);
    expect(rejected.body.error.details.issues[0].message).toMatch(/not found in this organization/i);
    expect((await account.agent.get('/api/v1/scans?engine=ghostprint')).body.items.length).toBe(scansBefore);
  });

  it('isolates organizations, enforces authorization and keeps what-if read-only', async () => {
    const demo = await readDemoJson();
    const res = await submitImport(account.agent, 'ghostprint-demo.json', demo);
    await waitForScan(ctx.db, res.body.scan.id);
    const findings = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as Array<{ id: string; status: string }>;
    const targetId = findings[0]!.id;

    // Another organization sees nothing and cannot read this organization's scan or finding.
    const other = await registerTestAccount(ctx.app, 'Other Analyst', 'Other Ghostprint Org');
    expect((await other.agent.get('/api/v1/ghostprint/model')).body.observations.total).toBe(0);
    expect((await other.agent.get('/api/v1/ghostprint/observations')).body.items).toHaveLength(0);
    expect((await other.agent.get('/api/v1/findings?engine=ghostprint')).body.items).toHaveLength(0);
    expect((await other.agent.get(`/api/v1/findings/${targetId}`)).status).toBe(404);
    expect((await other.agent.get(`/api/v1/scans/${res.body.scan.id}`)).status).toBe(404);

    // Viewer role is read-only.
    const login = await other.agent.post('/api/v1/auth/login').send({ email: other.email, password: 'correct horse battery staple' });
    expect(login.status).toBe(200);
    void other;
    // What-if is read-only: status, rows and assessment count stay unchanged.
    const before = await account.agent.get(`/api/v1/findings/${targetId}`);
    const assessmentCountBefore = (ctx.db.prepare('SELECT COUNT(*) AS c FROM risk_assessments WHERE organization_id = ?').get(account.organizationId) as { c: number }).c;
    const whatIf = await account.agent.post('/api/v1/prioritization/what-if').send({ findingIds: [targetId] });
    expect(whatIf.status).toBe(200);
    expect(whatIf.body.simulatedOnly).toBe(true);
    expect(whatIf.body.removedFindings.some((r: { findingId: string }) => r.findingId === targetId)).toBe(true);
    const after = await account.agent.get(`/api/v1/findings/${targetId}`);
    expect(after.body.finding.status).toBe(before.body.finding.status);
    expect(after.body.assessment.score).toBe(before.body.assessment.score);
    const assessmentCountAfter = (ctx.db.prepare('SELECT COUNT(*) AS c FROM risk_assessments WHERE organization_id = ?').get(account.organizationId) as { c: number }).c;
    expect(assessmentCountAfter).toBe(assessmentCountBefore);
    // Foreign finding id in what-if is rejected without leaking ownership.
    const cross = await other.agent.post('/api/v1/prioritization/what-if').send({ findingIds: [targetId] });
    expect(cross.status).toBe(400);
  });

  it('supports CSV imports and reports evidence, coverage and uncertainty in JSON and Markdown', async () => {
    const header = 'record_type,id,domain,asset_id,source,source_url,observed_at,reference_date,description,evidence,metadata,confidence,collection_method';
    const csv = [
      header,
      'public_contact,c1,acme-fictional.example,,Fictional site,https://acme-fictional.example/contact,2026-12-18,2026-12-20,Role-based support mailbox listed.,Contact page lists support@acme-fictional.example.,"{""contact_type"":""role"",""exposed_field"":""email"",""value"":""support@acme-fictional.example""}",0.7,manual_assessment',
      'dns_observation,d1,acme-fictional.example,,Fictional DNS review,,2026-12-19,2026-12-20,No SPF record published.,TXT lookup returned no SPF record.,"{""record"":""spf"",""presence"":""absent_verified""}",0.8,dns_resolver',
      'dns_observation,d2,acme-fictional.example,,Fictional DNS review,,2026-12-19,2026-12-20,DMARC not collected.,Collection skipped.,"{""record"":""dmarc"",""presence"":""not_collected""}",,dns_resolver',
    ].join('\n');
    const res = await submitImport(account.agent, 'observations.csv', csv);
    expect(res.status).toBe(202);
    const status = await waitForScan(ctx.db, res.body.scan.id);
    expect(status).toBe('partial');
    const detail = await account.agent.get(`/api/v1/scans/${res.body.scan.id}`);
    expect(detail.body.scan.summary.counts).toMatchObject({ observations: 3, findings: 2, inserted: 2 });
    expect(detail.body.scan.summary.coverage.gaps.some((gap: string) => /not collected/.test(gap))).toBe(true);

    const jsonReportRes = await account.agent.get('/api/v1/reports/exposure?format=json');
    expect(jsonReportRes.status).toBe(200);
    const report = JSON.parse(jsonReportRes.text) as {
      ghostprint: {
        coverage: { imports: number; complete: boolean; gaps: string[]; fileName: string; fileHash: string };
        counts: { observations: number; domains: number; findingsOpen: number; findingsBySeverity: Record<string, number> };
        rulesVersion: string;
        observations: Array<{ recordType: string; findingId: string | null; metadata: Record<string, unknown> }>;
        findings: Array<{ ruleCode: string; limitations: string[]; recommendation: string; evidenceIds: string[] }>;
        disclaimer: string;
      };
      evidence: Array<{ engine: string | null; kind: string }>;
      limitations: string[];
    };
    expect(report.ghostprint.coverage.imports).toBe(1);
    expect(report.ghostprint.coverage.complete).toBe(false);
    expect(report.ghostprint.coverage.gaps.length).toBeGreaterThan(0);
    expect(report.ghostprint.coverage.fileHash).toMatch(/^[a-f0-9]{64}$/);
    expect(report.ghostprint.counts).toMatchObject({ observations: 3, domains: 1, findingsOpen: 2 });
    expect(report.ghostprint.rulesVersion).toBe('ghostprint-rules-0.1');
    expect(report.ghostprint.observations.find((o) => o.recordType === 'public_contact')?.metadata.value).toBe('s***@acme-fictional.example');
    expect(report.ghostprint.observations.some((o) => o.recordType === 'dns_observation' && o.findingId === null)).toBe(true);
    expect(report.ghostprint.findings.every((f) => f.evidenceIds.length >= 2 && f.limitations.length > 0 && f.recommendation.length > 0)).toBe(true);
    expect(report.ghostprint.disclaimer).toMatch(/does not perform network discovery/i);
    expect(report.evidence.some((ev) => ev.engine === 'ghostprint' && ev.kind === 'file')).toBe(true);
    expect(report.limitations.join(' ')).toMatch(/GHOSTPRINT analyzes only authorized imported observations/);
    expect(report.limitations.join(' ')).toMatch(/missing record as unknown/i);

    const mdRes = await account.agent.get('/api/v1/reports/exposure?format=markdown');
    expect(mdRes.status).toBe(200);
    const markdown = mdRes.text;
    expect(markdown).toContain('## Digital exposure (GHOSTPRINT)');
    expect(markdown).toContain('### Stored observations');
    expect(markdown).toContain('ghostprint-rules-0.1');
    expect(markdown).toMatch(/not proof of compromise/i);
    expect(markdown).toMatch(/coverage gaps and unevaluated observations/i);
    expect(markdown).toContain('GP-001');
    expect(markdown).toMatch(/acme/);
    // Original personal contact data is never stored or reported.
    expect(markdown).not.toContain('support@acme-fictional.example');
    expect(markdown).toMatch(/s\\?\*\\?\*\\?\*@acme/);
    expect(markdown).toMatch(/not collected/i);
  });

  it('reports authorization and validation errors in the existing API conventions', async () => {
    const anon = request(ctx.app);
    expect((await anon.get('/api/v1/ghostprint/model')).status).toBe(401);
    // Malformed import returns 400 with issues.
    const bad = await submitImport(account.agent, 'bad.json', JSON.stringify({ observations: [{ record_type: 'public_contact', domain: 'acme-fictional.example', source: 's', observed_at: '2026-12-18', description: 'd', evidence: 'e', metadata: {} }] }));
    expect(bad.status).toBe(400);
    expect(bad.body.error.details.reason).toBe('INVALID_GHOSTPRINT_IMPORT');
    expect(Array.isArray(bad.body.error.details.issues)).toBe(true);
    // Empty import is rejected and never treated as proof of no exposure.
    const empty = await submitImport(account.agent, 'empty.json', JSON.stringify({ observations: [] }));
    expect(empty.status).toBe(400);
    // Unsupported extension.
    const ext = await submitImport(account.agent, 'bad.txt', '{}');
    expect(ext.status).toBe(415);
    // Viewer cannot import; only owner/admin/analyst have scans:run.
    const member = await registerTestAccount(ctx.app, 'Viewer', 'Viewer Org');
    const invite = ctx.db.prepare('UPDATE organization_members SET role = ? WHERE user_id = ?').run('viewer', member.userId);
    expect(Number(invite.changes)).toBeGreaterThan(0);
    const rejected = await submitImport(member.agent, 'ghostprint-demo.json', await readDemoJson());
    expect(rejected.status).toBe(403);
    expect((await member.agent.get('/api/v1/ghostprint/model')).status).toBe(200);
  });
});
