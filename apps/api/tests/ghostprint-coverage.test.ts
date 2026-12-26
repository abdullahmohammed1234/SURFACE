import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type request from 'supertest';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestContext } from './helpers.js';
import { GhostprintImportError, maskTextContactData, parseGhostprintImport } from '../src/engines/ghostprint/parser.js';

const ORG_ID = 'org_test';

function readDemoJson(): Promise<string> {
  return readFile(path.join(process.cwd(), '../..', 'docs/examples/ghostprint-demo.json'), 'utf8').catch(() =>
    readFile(path.join(process.cwd(), 'docs/examples/ghostprint-demo.json'), 'utf8'),
  );
}

function baseObservation(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'coverage-spf',
    record_type: 'dns_observation',
    domain: 'acme-fictional.example',
    source: 'fictional DNS review',
    observed_at: '2026-12-19',
    description: 'No SPF record published.',
    evidence: 'TXT lookup returned no SPF record.',
    metadata: { record: 'spf', presence: 'absent_verified' },
    collection_method: 'dns_resolver',
    ...overrides,
  };
}

function doc(observations: Record<string, unknown>[], extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: 'ghostprint-observations-0.1',
    reference_date: '2026-12-20',
    observations,
    ...extra,
  });
}

async function submitImport(agent: ReturnType<typeof request.agent>, filename: string, content: string) {
  return agent.post('/api/v1/scans').send({ engine: 'ghostprint', filename, content });
}

type FindingRow = {
  id: string;
  title: string;
  status: string;
  dedupKey: string;
  details: Record<string, unknown>;
};

describe('GHOSTPRINT coverage parser semantics', () => {
  it('derives a partial scope for CSV-like imports and for imports without coverage metadata', () => {
    const parsed = parseGhostprintImport(
      'partial.json',
      doc([baseObservation()]),
      { organizationId: ORG_ID, nowIso: '2026-12-26T00:00:00.000Z' },
    );
    expect(parsed.coverageScope).toMatchObject({
      mode: 'partial',
      categories: ['domain_email'],
      domains: ['acme-fictional.example'],
      fullOrganization: false,
      source: 'derived',
    });
  });

  it('accepts an authoritative full snapshot and explicit scoped coverage', () => {
    const full = parseGhostprintImport(
      'full.json',
      doc([baseObservation()], { coverage: { complete: true, mode: 'snapshot' } }),
      { organizationId: ORG_ID },
    );
    expect(full.coverageScope).toMatchObject({ mode: 'snapshot', fullOrganization: true, source: 'derived' });

    const scoped = parseGhostprintImport(
      'scoped.json',
      doc([baseObservation()], {
        coverage: { complete: false, mode: 'partial', categories: ['domain_email'], domains: ['ACME-FICTIONAL.EXAMPLE.'] },
      }),
      { organizationId: ORG_ID },
    );
    expect(scoped.coverageScope).toMatchObject({
      mode: 'partial',
      categories: ['domain_email'],
      domains: ['acme-fictional.example'],
      fullOrganization: false,
      source: 'declared',
    });
  });

  it('rejects observations outside declared coverage and contradictory coverage declarations', () => {
    const outside = (() => {
      try {
        parseGhostprintImport(
          'outside.json',
          doc([baseObservation()], { coverage: { complete: false, mode: 'partial', categories: ['public_information'] } }),
          { organizationId: ORG_ID },
        );
      } catch (error) {
        return error as GhostprintImportError;
      }
      throw new Error('Expected import to be rejected.');
    })();
    expect(outside.issues.some((issue) => /outside the declared coverage categories/.test(issue.message))).toBe(true);

    expect(() =>
      parseGhostprintImport(
        'conflict.json',
        doc([baseObservation()], { coverage: { complete: false, mode: 'snapshot' } }),
        { organizationId: ORG_ID },
      ),
    ).toThrow(GhostprintImportError);
  });

  it('produces deterministic fingerprints independent of metadata key order', () => {
    const first = parseGhostprintImport('a.json', doc([baseObservation({ metadata: { record: 'spf', presence: 'absent_verified' } })]), {
      organizationId: ORG_ID,
    });
    const second = parseGhostprintImport('b.json', doc([baseObservation({ metadata: { presence: 'absent_verified', record: 'spf' } })]), {
      organizationId: ORG_ID,
    });
    expect(first.observations[0]?.fingerprint).toBe(second.observations[0]?.fingerprint);
  });

  it('masks email and phone contact data in free text', () => {
    const masked = maskTextContactData('Write to Jane.Doe@acme-fictional.example or call +1 555 010 9999.');
    expect(masked).not.toContain('Jane.Doe@acme-fictional.example');
    expect(masked).not.toContain('555 010 9999');
    expect(masked).toContain('J***@acme-fictional.example');
  });
});

describe('GHOSTPRINT coverage API semantics', () => {
  let ctx: TestContext;
  let account: Awaited<ReturnType<typeof registerTestAccount>>;

  beforeEach(async () => {
    ctx = createTestContext();
    account = await registerTestAccount(ctx.app, 'Coverage Analyst', 'Coverage Org');
  });
  afterEach(() => ctx.close());

  async function importAndWait(filename: string, content: string) {
    const res = await submitImport(account.agent, filename, content);
    expect(res.status).toBe(202);
    const status = await waitForScan(ctx.db, res.body.scan.id);
    const scanRes = await account.agent.get(`/api/v1/scans/${res.body.scan.id}`);
    return { id: res.body.scan.id as string, status, scan: scanRes.body.scan };
  }

  it('a partial DNS import does not resolve out-of-scope document or contact findings', async () => {
    const demoText = await readDemoJson();
    const demo = JSON.parse(demoText) as { observations: Array<Record<string, unknown>>; reference_date?: string };
    const first = await importAndWait('ghostprint-demo.json', demoText);
    expect(first.status).toBe('partial');
    const before = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    expect(before).toHaveLength(11);
    const dmarcBefore = before.find((f) => f.title.includes('DMARC'))!;
    const dkimBefore = before.find((f) => f.title.includes('DKIM'))!;
    const contactBefore = before.find((f) => f.title.includes('Public organizational contact'))!;

    // Partial import: only domain_email records for one domain are assessed.
    const spf = demo.observations.find((o) => (o.metadata as { record?: string }).record === 'spf')!;
    const partial = await importAndWait(
      'partial-dns.json',
      doc([spf], {
        reference_date: demo.reference_date,
        coverage: { complete: false, mode: 'partial', categories: ['domain_email'], domains: ['acme-fictional.example'] },
      }),
    );
    expect(partial.status).toBe('partial');
    expect(partial.scan.summary.coverage).toMatchObject({
      mode: 'partial',
      categories: ['domain_email'],
      domains: ['acme-fictional.example'],
      fullOrganization: false,
      preservedOutOfScope: 9,
    });
    expect(partial.scan.summary.counts).toMatchObject({ staleResolved: 1, preservedOutOfScope: 9, inserted: 0, updated: 1 });

    const after = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    expect(after).toHaveLength(11);
    const dmarcAfter = after.find((f) => f.id === dmarcBefore.id)!;
    expect(dmarcAfter.status).toBe('resolved');
    expect(dmarcAfter.details.autoResolved).toBe(true);
    expect(String(dmarcAfter.details.staleReason)).toMatch(/partial import assessing categories \[domain_email\]/);
    // Out-of-scope findings are preserved and open.
    expect(after.find((f) => f.id === dkimBefore.id)!.status).toBe('open');
    expect(after.find((f) => f.id === contactBefore.id)!.status).toBe('open');

    // Only observations inside the assessed scope were replaced; the rest stay.
    const observations = await account.agent.get('/api/v1/ghostprint/observations?limit=500');
    expect(observations.body.total).toBe(11);
    expect(
      (observations.body.items as Array<{ recordType: string; domain: string }>).some(
        (o) => o.recordType === 'dns_observation' && o.domain === 'acme-portal.example',
      ),
    ).toBe(true);

    const report = JSON.parse((await account.agent.get('/api/v1/reports/exposure?format=json')).text) as {
      ghostprint: {
        coverage: { mode: string; categories: string[]; domains: string[]; fullOrganization: boolean; preservedOutOfScope: number };
        counts: { unassessedFindings: number; autoResolvedFindings: number; observations: number };
        findings: Array<{ findingId: string; autoResolved?: boolean; staleReason?: string }>;
      };
    };
    expect(report.ghostprint.coverage).toMatchObject({
      mode: 'partial',
      categories: ['domain_email'],
      domains: ['acme-fictional.example'],
      fullOrganization: false,
      preservedOutOfScope: 9,
    });
    expect(report.ghostprint.counts).toMatchObject({ unassessedFindings: 9, autoResolvedFindings: 1, observations: 11 });
    const dmarcReport = report.ghostprint.findings.find((f) => f.findingId === dmarcBefore.id)!;
    expect(dmarcReport.autoResolved).toBe(true);
    expect(String(dmarcReport.staleReason)).toMatch(/latest GHOSTPRINT import/);

    const markdown = (await account.agent.get('/api/v1/reports/exposure?format=markdown')).text;
    expect(markdown).toContain('Coverage mode: partial snapshot');
    expect(markdown).toMatch(/Unassessed findings kept from earlier imports/);
    expect(markdown).toMatch(/Auto-resolution reason:/);
  });

  it('a full authoritative snapshot resolves missing out-of-scope findings but keeps manual triage', async () => {
    const demoText = await readDemoJson();
    const demo = JSON.parse(demoText) as { observations: Array<Record<string, unknown>>; reference_date?: string };
    await importAndWait('ghostprint-demo.json', demoText);
    const before = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    const dkim = before.find((f) => f.title.includes('DKIM'))!;
    const document = before.find((f) => f.title.includes('Document metadata'))!;
    expect((await account.agent.patch(`/api/v1/findings/${dkim.id}/triage`).send({ status: 'accepted_risk' })).status).toBe(200);
    expect((await account.agent.patch(`/api/v1/findings/${document.id}/triage`).send({ status: 'triaged' })).status).toBe(200);

    const spf = demo.observations.find((o) => (o.metadata as { record?: string }).record === 'spf')!;
    const full = await importAndWait(
      'full-snapshot.json',
      doc([spf], { reference_date: demo.reference_date, coverage: { complete: true, mode: 'snapshot' } }),
    );
    expect(full.status).toBe('completed');
    expect(full.scan.summary.coverage).toMatchObject({ mode: 'snapshot', fullOrganization: true });
    expect(full.scan.summary.counts).toMatchObject({ staleResolved: 8 });

    const after = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    expect(after).toHaveLength(11);
    expect(after.find((f) => f.id === dkim.id)!.status).toBe('accepted_risk');
    expect(after.find((f) => f.id === document.id)!.status).toBe('triaged');
    const openFindings = after.filter((f) => f.status === 'open');
    expect(openFindings.map((f) => f.title)).toEqual([expect.stringMatching(/SPF/)]);
    expect((await account.agent.get('/api/v1/ghostprint/model')).body.observations.total).toBe(1);
    expect((await account.agent.get('/api/v1/ghostprint/observations?limit=500')).body.total).toBe(1);

    const report = JSON.parse((await account.agent.get('/api/v1/reports/exposure?format=json')).text) as {
      ghostprint: {
        coverage: { mode: string; fullOrganization: boolean; complete: boolean; latestStatus: string };
        counts: { unassessedFindings: number; autoResolvedFindings: number; observations: number };
      };
    };
    expect(report.ghostprint.coverage).toMatchObject({ mode: 'snapshot', fullOrganization: true, complete: true, latestStatus: 'completed' });
    expect(report.ghostprint.counts).toMatchObject({ unassessedFindings: 0, autoResolvedFindings: 8, observations: 1 });
  });

  it('incremental observations merge by fingerprint and never auto-resolve findings', async () => {
    const demoText = await readDemoJson();
    await importAndWait('ghostprint-demo.json', demoText);
    const spfDemo = baseObservation();
    // Same observation as baseObservation has a different description than the demo,
    // so add it first to test that a later incremental import updates in place.
    const extra = await importAndWait(
      'incremental-add.json',
      doc([{ ...spfDemo, id: 'gamma-spf', domain: 'gamma.example', description: 'No SPF on gamma.', evidence: 'TXT lookup returned no SPF record.' }], {
        coverage: { mode: 'incremental' },
      }),
    );
    expect(extra.scan.summary.coverage).toMatchObject({ mode: 'incremental' });
    expect(extra.scan.summary.counts).toMatchObject({ staleResolved: 0, inserted: 1 });
    // First incremental import starts from the demo's 12 observations plus the new one.
    const midObservations = (await account.agent.get('/api/v1/ghostprint/observations?limit=500')).body.total;
    // A pre-existing stored observation outside this import must remain (delta from 12 is at most +1).
    expect(midObservations).toBeGreaterThanOrEqual(12);
    expect(midObservations).toBeLessThanOrEqual(13);

    // Re-import the same incremental observation: no duplicate, still no resolution.
    const before = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    const repeat = await importAndWait(
      'incremental-repeat.json',
      doc([{ ...spfDemo, id: 'gamma-spf', domain: 'gamma.example', description: 'No SPF on gamma.', evidence: 'TXT lookup returned no SPF record.' }], {
        coverage: { mode: 'incremental' },
      }),
    );
    expect(repeat.scan.summary.counts).toMatchObject({ staleResolved: 0, inserted: 0, updated: 1 });
    const after = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    expect(after).toHaveLength(before.length);
    expect(after.every((f) => f.status === 'open')).toBe(true);
    expect((await account.agent.get('/api/v1/ghostprint/observations?limit=500')).body.total).toBe(midObservations);
  });

  it('keeps first/last observed history correct for out-of-order timestamps', async () => {
    const demoText = await readDemoJson();
    const demo = JSON.parse(demoText) as { observations: Array<Record<string, unknown>>; reference_date?: string };
    const contactIndex = demo.observations.findIndex((o) => o.record_type === 'public_contact');
    expect(contactIndex).toBeGreaterThanOrEqual(0);
    await importAndWait('ghostprint-demo.json', demoText);
    const firstList = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[];
    const firstContact = firstList.find((f) => f.title.includes('Public organizational contact'))!;
    const originalLast = String(firstContact.details.lastObservedAt);

    // Older observation arrives later: firstObservedAt must move back, last stays.
    const older = JSON.parse(demoText) as typeof demo;
    older.observations[contactIndex]!.observed_at = '2026-12-01';
    await importAndWait('ghostprint-demo.json', JSON.stringify(older));
    let contact = ((await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[]).find(
      (f) => f.id === firstContact.id,
    )!;
    expect(contact.details.firstObservedAt).toBe('2026-12-01T00:00:00.000Z');
    expect(contact.details.lastObservedAt).toBe(originalLast);
    expect(contact.details.observationCount).toBe(2);

    // A newer observation later advances lastObservedAt and keeps the earliest first.
    const newer = JSON.parse(demoText) as typeof demo;
    newer.observations[contactIndex]!.observed_at = '2026-12-28';
    await importAndWait('ghostprint-demo.json', JSON.stringify(newer));
    contact = ((await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as FindingRow[]).find(
      (f) => f.id === firstContact.id,
    )!;
    expect(contact.details.firstObservedAt).toBe('2026-12-01T00:00:00.000Z');
    expect(contact.details.lastObservedAt).toBe('2026-12-28T00:00:00.000Z');
    expect(contact.details.observationCount).toBe(3);
  });

  it('masks PII before storage and never leaks raw contact data into evidence, audit, findings, errors, logs or reports', async () => {
    const rawEmail = 'Jane.Doe@acme-fictional.example';
    const rawPhone = '+1 555 010 9999';
    const content = doc([
      {
        id: 'pii-contact',
        record_type: 'public_contact',
        domain: 'acme-fictional.example',
        source: 'Contact page for Jane.Doe@acme-fictional.example',
        observed_at: '2026-12-18',
        description: `Reach ${rawEmail} or call ${rawPhone}.`,
        evidence: `The page lists ${rawEmail} and ${rawPhone}.`,
        metadata: { contact_type: 'personal', exposed_field: 'email', value: rawEmail },
        collection_method: 'manual_assessment',
      },
      {
        id: 'pii-internal',
        record_type: 'internal_metadata',
        domain: 'acme-fictional.example',
        source: 'authorized export',
        observed_at: '2026-12-18',
        description: 'Internal technical metadata references a mailbox.',
        evidence: `Metadata value mentions ${rawEmail}.`,
        metadata: { indicator: 'technology', value: `Relay for ${rawEmail}`, classification: 'internal' },
        collection_method: 'authorized_export',
      },
      {
        id: 'pii-document',
        record_type: 'information_disclosure',
        domain: 'acme-fictional.example',
        source: 'document review',
        observed_at: '2026-12-18',
        description: 'Document summary states an internal contact.',
        evidence: 'See document summary.',
        metadata: { summary: `Escalation contact ${rawEmail}`, disclosed: 'contact' },
        collection_method: 'document_review',
      },
    ]);
    const result = await importAndWait('pii.json', content);
    expect(result.status).toBe('partial');

    // Masked before persistence in observations and findings/evidence.
    const observations = (await account.agent.get('/api/v1/ghostprint/observations?limit=500')).body.items as Array<{
      recordType: string;
      metadata: { value?: string };
      description: string;
      evidence: string;
    }>;
    const contactObs = observations.find((o) => o.recordType === 'public_contact')!;
    expect(contactObs.metadata.value).toBe('J***@acme-fictional.example');
    expect(JSON.stringify(observations)).not.toContain(rawEmail);
    expect(JSON.stringify(observations)).not.toContain('555 010 9999');

    for (const table of ['ghostprint_observations', 'evidence', 'findings', 'finding_evidence', 'audit_logs', 'scan_runs', 'assets']) {
      const rows = ctx.db.prepare(`SELECT * FROM ${table}`).all();
      const text = JSON.stringify(rows);
      expect(text, `raw email leaked into ${table}`).not.toContain(rawEmail);
      expect(text.toLowerCase(), `lowercase raw email leaked into ${table}`).not.toContain(rawEmail.toLowerCase());
      expect(text, `raw phone leaked into ${table}`).not.toContain('555 010 9999');
    }

    const reportJson = (await account.agent.get('/api/v1/reports/exposure?format=json')).text;
    const reportMarkdown = (await account.agent.get('/api/v1/reports/exposure?format=markdown')).text;
    for (const body of [reportJson, reportMarkdown]) {
      expect(body).not.toContain(rawEmail);
      expect(body).not.toContain(rawEmail.toLowerCase());
      expect(body).not.toContain('555 010 9999');
    }
    expect(reportJson).toContain('J***@acme-fictional.example');

    // Validation errors must not echo raw contact data from rejected fields.
    const rejected = await submitImport(
      account.agent,
      'bad.json',
      doc([baseObservation()], { coverage: { complete: false, mode: 'partial', domains: [rawEmail] } }),
    );
    expect(rejected.status).toBe(400);
    expect(JSON.stringify(rejected.body)).not.toContain(rawEmail);
    expect(JSON.stringify(rejected.body).toLowerCase()).not.toContain(rawEmail.toLowerCase());
  });

  it('treats imported URLs as inert evidence and never calls fetch', async () => {
    const fetchSpy = vi.fn(() => {
      throw new Error('Network access must not happen during a GHOSTPRINT import.');
    });
    const originalFetch = globalThis.fetch;
    globalThis.fetch = fetchSpy as unknown as typeof fetch;
    try {
      const content = doc([
        {
          id: 'doc-1',
          record_type: 'public_document',
          domain: 'acme-fictional.example',
          source: 'document review',
          source_url: 'https://acme-fictional.example/reports/annual.pdf',
          observed_at: '2026-12-18',
          description: 'Confidential document observed publicly.',
          evidence: 'Document review found a confidential classification.',
          metadata: {
            title: 'Annual report',
            classification: 'confidential',
            contains_organizational_info: true,
            url: 'https://acme-fictional.example/reports/annual.pdf',
          },
          collection_method: 'document_review',
        },
      ]);
      const result = await importAndWait('url.json', content);
      expect(result.status).toBe('partial');
      expect(fetchSpy).not.toHaveBeenCalled();
      const findings = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as Array<{
        source: { sourceUrl?: string };
      }>;
      expect(findings[0]?.source.sourceUrl).toBe('https://acme-fictional.example/reports/annual.pdf');
    } finally {
      globalThis.fetch = originalFetch;
    }
    // Non-https schemes are rejected outright.
    const http = await submitImport(
      account.agent,
      'http.json',
      doc([baseObservation({ id: 'http-doc', record_type: 'public_document', source_url: 'http://acme-fictional.example/x', metadata: { title: 'T', classification: 'public', contains_organizational_info: false } })]),
    );
    expect(http.status).toBe(400);
  });

  it('rejects foreign organization asset references and keeps same-domain assets isolated per organization', async () => {
    const other = await registerTestAccount(ctx.app, 'Other Org', 'Foreign Org');
    const foreignAsset = await other.agent.post('/api/v1/assets').send({
      name: 'Foreign portal',
      type: 'web_application',
      criticality: 'high',
      identifiers: ['domain:acme-fictional.example'],
    });
    expect(foreignAsset.status).toBe(201);
    const rejected = await submitImport(
      account.agent,
      'foreign.json',
      doc([baseObservation({ id: 'foreign-ref', asset_id: foreignAsset.body.id })]),
    );
    expect(rejected.status).toBe(400);
    expect(rejected.body.error.details.issues[0].message).toMatch(/not found in this organization/i);
    expect((await account.agent.get('/api/v1/scans?engine=ghostprint')).body.items).toHaveLength(0);

    // Both organizations can import the same normalized domain. Assets and findings stay separate.
    await importAndWait('ghostprint-demo.json', await readDemoJson());
    const otherRun = await submitImport(other.agent, 'ghostprint-demo.json', await readDemoJson());
    expect(otherRun.status).toBe(202);
    await waitForScan(ctx.db, otherRun.body.scan.id);
    const accountAssets = (await account.agent.get('/api/v1/assets')).body.items as Array<{ id: string; organizationId?: string }>;
    const otherAssets = (await other.agent.get('/api/v1/assets')).body.items as Array<{ id: string }>;
    const accountIds = new Set(accountAssets.map((a) => a.id));
    expect(otherAssets.some((a) => accountIds.has(a.id))).toBe(false);
    const findings = (await account.agent.get('/api/v1/findings?engine=ghostprint&limit=500')).body.items as Array<{
      affectedEntities: Array<{ id: string }>;
    }>;
    const foreignAssetId = foreignAsset.body.id as string;
    expect(findings.some((f) => f.affectedEntities.some((e) => e.id === foreignAssetId))).toBe(false);
    expect((await other.agent.get(`/api/v1/findings/${findings[0]!.affectedEntities[0]!.id}`)).status).toBe(404);
  });
});
