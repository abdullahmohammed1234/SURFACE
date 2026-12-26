import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { GhostprintPage } from './ghostprint';
import type {
  FindingWithAssessment,
  GhostprintModelResponse,
  GhostprintObservationRecord,
  GhostprintRule,
  GhostprintRulesResponse,
  ScanRunRecord,
} from '@/lib/api-types';

const T0 = '2026-12-20T09:00:00.000Z';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function makeRules(): GhostprintRulesResponse {
  const rules: GhostprintRule[] = Array.from({ length: 12 }, (_, index) => {
    const n = String(index + 1).padStart(3, '0');
    return {
      id: `GP-${n}`,
      code: `GP-${n}`,
      name: `Deterministic rule ${n}`,
      description: `Rule ${n} description for authorized observations.`,
      requiredEvidence: 'Explicit observation evidence',
      conditions: `Condition ${n}`,
      severity: index === 0 ? 'medium' : index < 4 ? 'high' : 'low',
      severityNote: 'Severity is explained and not a probability.',
      confidenceCalculation: 'Rule default or supplied observation confidence.',
      remediation: `Recommended action for rule ${n}.`,
      limitations: [`Rule ${n} limitation: missing evidence is not proof of absence.`],
    };
  });
  return {
    version: 'ghostprint-rules-0.1',
    rules,
    recordTypes: ['public_contact', 'dns_observation'],
    categories: { public_contact: 'public_information', dns_observation: 'domain_email' },
    collectionMethods: ['manual_assessment', 'dns_resolver'],
  };
}

function makeFinding(overrides: Partial<FindingWithAssessment> & { id: string; title: string }): FindingWithAssessment {
  const id = overrides.id;
  return {
    organizationId: 'org_1',
    category: 'identity_exposure',
    description: 'Rule matched an authorized observation.\n\nRecommendation: Review the exposure with the domain owner.',
    severity: 'medium',
    confidence: 0.7,
    verification: 'inferred',
    knowledge: 'inference',
    source: {
      engine: 'ghostprint',
      source: 'fictional site',
      engineVersion: '0.1.0',
      sourceRecordId: `GP-001:fp-${id}`,
      sourceUrl: 'https://acme-fictional.example/contact',
      collectedAt: '2026-12-18T00:00:00.000Z',
    },
    affectedEntities: [{ kind: 'asset', id: 'ast_1', label: 'acme-fictional.example' }],
    evidenceIds: ['ev_1', 'ev_2'],
    remediationId: null,
    riskAssessmentId: null,
    exposureChainIds: [],
    scanRunId: null,
    dedupKey: `dedup-${id}`,
    correlationKey: `corr-${id}`,
    tags: ['ghostprint', 'GP-001', 'public_contact', 'public_information'],
    details: {
      rule: { code: 'GP-001', name: 'Public organizational contact', description: 'Contact exposed.' },
      rulesVersion: 'ghostprint-rules-0.1',
      recommendation: 'Review the public contact route and replace it with a monitored role mailbox.',
      limitations: ['Authorized observations only; public exposure is not proof of compromise.'],
      facts: ['Masked value: s***@acme-fictional.example'],
      observationStatus: 'inferred_exposure',
      observation: {
        fingerprint: `fp-${id}`,
        recordType: 'public_contact',
        category: 'public_information',
        domain: 'acme-fictional.example',
        source: 'fictional site',
        sourceUrl: 'https://acme-fictional.example/contact',
        collectionMethod: 'manual_assessment',
        observedAt: '2026-12-18T00:00:00.000Z',
        referenceDate: '2026-12-20T00:00:00.000Z',
        description: 'Role-based contact published.',
        evidence: 'Contact page lists s***@acme-fictional.example.',
        metadata: { contact_type: 'role', exposed_field: 'email', value: 's***@acme-fictional.example' },
      },
      firstObservedAt: '2026-12-18T00:00:00.000Z',
      lastObservedAt: '2026-12-19T00:00:00.000Z',
      observationCount: 2,
    },
    status: 'open',
    detectedAt: T0,
    createdAt: T0,
    updatedAt: T0,
    assessment: null,
    ...overrides,
  };
}

function makeFindings(): FindingWithAssessment[] {
  return [
    makeFinding({ id: 'fnd_open_contact', title: 'Public organizational contact exposed on acme-fictional.example' }),
    makeFinding({
      id: 'fnd_open_dmarc',
      title: 'DMARC record verified absent for acme-fictional.example',
      severity: 'high',
      confidence: 0.82,
      tags: ['ghostprint', 'GP-006', 'dns_observation', 'domain_email'],
      details: {
        rule: { code: 'GP-006', name: 'Missing DMARC record' },
        rulesVersion: 'ghostprint-rules-0.1',
        recommendation: 'Publish a DMARC record.',
        limitations: ['Missing evidence is not proof that no exposure exists.'],
        facts: ['record: dmarc'],
        observationStatus: 'missing_evidence',
        observation: {
          fingerprint: 'fp-dmarc',
          recordType: 'dns_observation',
          category: 'domain_email',
          domain: 'acme-fictional.example',
          source: 'fictional DNS review',
          collectionMethod: 'dns_resolver',
          observedAt: '2026-12-19T00:00:00.000Z',
          referenceDate: '2026-12-20T00:00:00.000Z',
          description: 'DMARC verified absent.',
          evidence: 'No DMARC TXT record returned.',
          metadata: { record: 'dmarc', presence: 'absent_verified' },
        },
        firstObservedAt: '2026-12-19T00:00:00.000Z',
        lastObservedAt: '2026-12-19T00:00:00.000Z',
        observationCount: 1,
      },
    }),
    makeFinding({
      id: 'fnd_closed',
      title: 'Resolved historical finding on acme-fictional.example',
      status: 'resolved',
      severity: 'low',
      details: {
        rule: { code: 'GP-011', name: 'Sensitive public document' },
        rulesVersion: 'ghostprint-rules-0.1',
        recommendation: 'Remove the public document.',
        limitations: ['Historical record.'],
        facts: [],
        observationStatus: 'observed',
        observation: {
          fingerprint: 'fp-closed',
          recordType: 'public_document',
          category: 'public_information',
          domain: 'acme-fictional.example',
          source: 'document review',
          collectionMethod: 'document_review',
          observedAt: '2026-12-15T00:00:00.000Z',
          referenceDate: '2026-12-20T00:00:00.000Z',
          description: 'Historical document observation.',
          evidence: 'Document was public.',
          metadata: {},
        },
        autoResolved: true,
        staleReason: 'The exposure was not present in the latest GHOSTPRINT import.',
      },
    }),
  ];
}

function makeObservations(): GhostprintObservationRecord[] {
  return [
    {
      id: 'obs_1',
      fingerprint: 'fp-1',
      externalId: 'gp-1',
      recordType: 'public_contact',
      category: 'public_information',
      domain: 'acme-fictional.example',
      assetId: 'ast_1',
      relatedAssetIds: [],
      source: 'fictional site',
      sourceUrl: 'https://acme-fictional.example/contact',
      observedAt: '2026-12-18T00:00:00.000Z',
      referenceDate: '2026-12-20T00:00:00.000Z',
      description: 'Role-based contact published.',
      evidence: 'Contact page lists s***@acme-fictional.example.',
      metadata: { contact_type: 'role', exposed_field: 'email', value: 's***@acme-fictional.example' },
      confidence: 0.7,
      collectionMethod: 'manual_assessment',
      findingId: 'fnd_open_contact',
      scanRunId: 'scn_partial',
      createdAt: T0,
      updatedAt: T0,
    },
    {
      id: 'obs_2',
      fingerprint: 'fp-2',
      externalId: 'gp-2',
      recordType: 'dns_observation',
      category: 'domain_email',
      domain: 'acme-fictional.example',
      assetId: 'ast_1',
      relatedAssetIds: [],
      source: 'fictional DNS review',
      sourceUrl: null,
      observedAt: '2026-12-19T00:00:00.000Z',
      referenceDate: '2026-12-20T00:00:00.000Z',
      description: 'CAA record was not collected.',
      evidence: 'Collection skipped.',
      metadata: { record: 'caa', presence: 'not_collected' },
      confidence: null,
      collectionMethod: 'dns_resolver',
      findingId: null,
      scanRunId: 'scn_partial',
      createdAt: T0,
      updatedAt: T0,
    },
  ];
}

let scanIdCounter = 0;

function makeScan(status: ScanRunRecord['status'], overrides: Record<string, unknown> = {}): ScanRunRecord {
  scanIdCounter += 1;
  return {
    id: `scn_${status}_${scanIdCounter}`,
    organizationId: 'org_1',
    engine: 'ghostprint',
    status,
    scope: { scopeId: 'scope_1', authorizedByUserId: 'usr_1', authorizedAt: T0, authorizationRef: 'user-upload:test', targets: [] },
    startedAt: T0,
    finishedAt: status === 'queued' || status === 'running' ? null : T0,
    findingsProduced: 2,
    error: null,
    stats: {},
    createdAt: T0,
    sourceFile: 'partial-dns.json',
    sourceHash: 'a'.repeat(64),
    packageCount: 0,
    durationMs: 120,
    summary: {
      format: 'json',
      fileName: 'partial-dns.json',
      referenceDate: '2026-12-20T00:00:00.000Z',
      counts: {
        observations: 2,
        domains: 1,
        findings: 2,
        inserted: 0,
        updated: 1,
        reopened: 0,
        staleResolved: 1,
        preservedOutOfScope: 4,
      },
      coverage: {
        complete: false,
        note: 'The import was stored, but some observations could not be evaluated.',
        gaps: ['DNS observation for CAA on acme-fictional.example was not collected.'],
        mode: 'partial',
        categories: ['domain_email'],
        domains: ['acme-fictional.example'],
        fullOrganization: false,
        scopeSource: 'declared',
        preservedOutOfScope: 4,
      },
      warnings: [],
      errors: [],
      partial: true,
      ...overrides,
    } as unknown as ScanRunRecord['summary'],
    ...(overrides.scanFields as Record<string, unknown> | undefined),
  };
}

interface BackendState {
  role: string;
  auth401: boolean;
  failModel: number;
  model: GhostprintModelResponse;
  rules: GhostprintRulesResponse;
  scans: ScanRunRecord[];
  findings: FindingWithAssessment[];
  observations: GhostprintObservationRecord[];
  postStatus: number;
  postBody: Record<string, unknown> | null;
  posted: boolean;
  scanGetsAfterPost: number;
  queuedScan: ScanRunRecord | null;
  completedScan: ScanRunRecord | null;
  lastPostPayload: Record<string, unknown> | null;
  deferModel: { promise: Promise<void>; resolve: () => void } | null;
}

function makeModel(overrides: Partial<GhostprintModelResponse> = {}): GhostprintModelResponse {
  return {
    organizationId: 'org_1',
    simulation: false,
    domains: ['acme-fictional.example'],
    observations: {
      total: 2,
      byCategory: { public_information: 1, domain_email: 1 },
      byRecordType: { public_contact: 1, dns_observation: 1 },
      byDomain: [{ domain: 'acme-fictional.example', observations: 2, openFindings: 2 }],
      latestObservedAt: '2026-12-19T00:00:00.000Z',
      confidenceDistribution: { high: 0, medium: 1, low: 0, unspecified: 1 },
    },
    findings: {
      total: 3,
      open: 2,
      resolved: 1,
      autoResolved: 1,
      bySeverity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
      byRule: { 'GP-001': 1, 'GP-006': 1, 'GP-011': 1 },
    },
    latestImport: null,
    rules: { version: 'ghostprint-rules-0.1', count: 12 },
    limits: { maxObservations: 2000 },
    disclaimer:
      'GHOSTPRINT analyzes only authorized organizational exposure observations supplied by this workspace. It does not perform network discovery.',
    ...overrides,
  };
}

function createBackend(overrides: Partial<BackendState> = {}): BackendState {
  return {
    role: 'owner',
    auth401: false,
    failModel: 0,
    model: makeModel(),
    rules: makeRules(),
    scans: [makeScan('partial')],
    findings: makeFindings(),
    observations: makeObservations(),
    postStatus: 202,
    postBody: null,
    posted: false,
    scanGetsAfterPost: 0,
    queuedScan: null,
    completedScan: null,
    lastPostPayload: null,
    deferModel: null,
    ...overrides,
  };
}

function installBackend(state: BackendState) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    const pathname = url.pathname.replace(/^\/api\/v1/, '');
    const method = (init?.method ?? 'GET').toUpperCase();

    if (pathname === '/auth/me') {
      if (state.auth401) return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'Authentication required.' } }, 401);
      return jsonResponse({
        user: { id: 'usr_1', email: 'analyst@example.com', displayName: 'Analyst' },
        organization: { id: 'org_1', name: 'Fictional Org', slug: 'fictional-org', createdAt: T0, updatedAt: T0 },
        role: state.role,
      });
    }
    if (pathname === '/ghostprint/model') {
      if (state.deferModel) await state.deferModel.promise;
      if (state.failModel > 0) {
        state.failModel -= 1;
        return jsonResponse({ error: { code: 'INTERNAL', message: 'The workspace data could not be loaded.' } }, 500);
      }
      return jsonResponse({ ...state.model, latestImport: state.scans[0] ?? null });
    }
    if (pathname === '/ghostprint/rules') return jsonResponse(state.rules);
    if (pathname === '/ghostprint/observations') {
      const category = url.searchParams.get('category');
      const domain = url.searchParams.get('domain');
      const q = (url.searchParams.get('q') ?? '').toLowerCase();
      const items = state.observations.filter((obs) => {
        if (category && obs.category !== category) return false;
        if (domain && obs.domain !== domain) return false;
        if (q && !`${obs.description} ${obs.evidence} ${obs.domain} ${obs.source}`.toLowerCase().includes(q)) return false;
        return true;
      });
      return jsonResponse({ items, total: items.length, limit: 200, offset: 0 });
    }
    if (pathname === '/scans' && method === 'GET') {
      if (state.posted) {
        state.scanGetsAfterPost += 1;
        if (state.scanGetsAfterPost === 1 && state.queuedScan) {
          return jsonResponse({ items: [state.queuedScan, ...state.scans] });
        }
        if (state.completedScan) {
          state.scans = [state.completedScan, ...state.scans];
          state.posted = false;
          return jsonResponse({ items: state.scans });
        }
        state.posted = false;
      }
      return jsonResponse({ items: state.scans });
    }
    if (pathname === '/scans' && method === 'POST') {
      state.lastPostPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      if (state.postStatus !== 202) {
        const message =
          state.postStatus === 403
            ? 'You do not have permission to run imports in this workspace.'
            : 'The exposure observations are not valid. Nothing was imported.';
        return jsonResponse(
          {
            error: {
              code: state.postStatus === 403 ? 'FORBIDDEN' : 'BAD_REQUEST',
              message,
              details:
                state.postStatus === 403
                  ? { reason: 'MISSING_PERMISSION', permission: 'scans:run' }
                  : {
                      reason: 'INVALID_GHOSTPRINT_IMPORT',
                      issues: [{ path: '$.observations[0].metadata', message: 'metadata is invalid.' }],
                    },
            },
          },
          state.postStatus,
        );
      }
      state.posted = true;
      state.scanGetsAfterPost = 0;
      return jsonResponse({ scan: state.queuedScan ?? makeScan('queued') }, 202);
    }
    if (pathname.startsWith('/findings/') && method === 'PATCH') {
      return jsonResponse({ finding: state.findings[0], assessment: null });
    }
    if (pathname.startsWith('/findings/') && method === 'GET') {
      const id = decodeURIComponent(pathname.slice('/findings/'.length));
      const finding = state.findings.find((f) => f.id === id);
      if (!finding) return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Finding not found.' } }, 404);
      return jsonResponse({
        finding,
        evidence: [],
        assessment: null,
        vulnerability: null,
        relationships: [],
        asset: null,
        assetAssessment: null,
        assetHistory: [],
        chains: [],
      });
    }
    if (pathname === '/findings' && method === 'GET') return jsonResponse({ items: state.findings });
    return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function makeFile(name: string, content: string, type = 'application/json'): File {
  const file = new File([content], name, { type });
  if (typeof file.text !== 'function') {
    Object.defineProperty(file, 'text', { value: async () => content });
  }
  return file;
}

function validJsonObservation(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'obs-1',
    record_type: 'public_contact',
    domain: 'acme-fictional.example',
    source: 'fictional site',
    observed_at: '2026-12-18',
    description: 'Role-based contact published.',
    evidence: 'Contact page lists s***@acme-fictional.example.',
    metadata: { contact_type: 'role', exposed_field: 'email', value: 's***@acme-fictional.example' },
    collection_method: 'manual_assessment',
    ...overrides,
  };
}

const validJson = JSON.stringify({
  schema_version: 'ghostprint-observations-0.1',
  reference_date: '2026-12-20',
  observations: [
    validJsonObservation(),
    validJsonObservation({
      id: 'obs-2',
      record_type: 'dns_observation',
      source: 'fictional DNS review',
      description: 'No SPF record published.',
      evidence: 'TXT lookup returned no SPF record.',
      metadata: { record: 'spf', presence: 'absent_verified' },
      collection_method: 'dns_resolver',
    }),
  ],
});

const validCsv = [
  'record_type,id,domain,asset_id,source,source_url,observed_at,reference_date,description,evidence,metadata,confidence,collection_method',
  'public_contact,c1,acme-fictional.example,,Fictional site,,2026-12-18,2026-12-20,Role-based contact published.,Contact page lists s***@acme.,"{""contact_type"":""role"",""exposed_field"":""email"",""value"":""s***@acme-fictional.example""}",0.7,manual_assessment',
  'dns_observation,d1,acme-fictional.example,,Fictional DNS review,,2026-12-19,2026-12-20,No SPF record published.,TXT lookup returned no SPF record.,"{""record"":""spf"",""presence"":""absent_verified""}",,dns_resolver',
].join('\n');

let onSessionChange: (signedIn: boolean) => void;

beforeEach(() => {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  onSessionChange = vi.fn();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('GHOSTPRINT page import workflow', () => {
  it('shows the empty initial state, explains the empty workspace and renders all 12 documented rules with limitations', async () => {
    const state = createBackend({
      model: makeModel({
        domains: [],
        observations: {
          total: 0,
          byCategory: {},
          byRecordType: {},
          byDomain: [],
          latestObservedAt: null,
          confidenceDistribution: { high: 0, medium: 0, low: 0, unspecified: 0 },
        },
        findings: { total: 0, open: 0, resolved: 0, autoResolved: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, byRule: {} },
      }),
      scans: [],
      findings: [],
      observations: [],
    });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    expect(await screen.findByTestId('ghostprint-page')).toBeInTheDocument();
    expect(await screen.findByText('No exposure observations imported yet')).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-findings')).not.toBeInTheDocument();
    // Empty state is not proof of no exposure.
    expect(screen.getByText(/an empty workspace is not proof that no exposure exists/i)).toBeInTheDocument();

    // Rules browser: all 12 rules and their descriptions, severities and limitations render.
    for (let i = 1; i <= 12; i += 1) {
      const code = `GP-${String(i).padStart(3, '0')}`;
      expect(screen.getByText(code)).toBeInTheDocument();
      expect(screen.getByText(`Deterministic rule ${code.slice(3)}`)).toBeInTheDocument();
      expect(screen.getByText(`Rule ${code.slice(3)} description for authorized observations.`)).toBeInTheDocument();
      expect(screen.getByText(`Rule ${code.slice(3)} limitation: missing evidence is not proof of absence.`)).toBeInTheDocument();
    }
    expect(screen.getAllByText('Known limitations:')).toHaveLength(12);
    expect(screen.getByText(/12 documented deterministic rules/i)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Detection ruleset/i })).toBeInTheDocument();
  });

  it('hides all import controls for a read-only viewer and explains why', async () => {
    const state = createBackend({ role: 'viewer' });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    expect(await screen.findByText('Read-only access')).toBeInTheDocument();
    expect(screen.getByText(/cannot import observations/i)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-dropzone')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('GHOSTPRINT observation file')).not.toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();
    // Viewer can still read findings and rules.
    expect(await screen.findByText('Public organizational contact exposed on acme-fictional.example')).toBeInTheDocument();
    expect(screen.getByText('GP-012')).toBeInTheDocument();
  });

  it('previews a JSON file with count, categories and sample records, submits the exact payload and shows processing then partial coverage', async () => {
    const state = createBackend({
      queuedScan: makeScan('queued'),
      completedScan: makeScan('partial'),
    });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    await screen.findByTestId('ghostprint-page');

    const input = await screen.findByLabelText('GHOSTPRINT observation file');
    expect(input).toHaveAttribute('type', 'file');
    expect(input).toHaveAttribute('accept', '.json,.csv,application/json,text/csv');
    expect(screen.getByRole('button', { name: /Choose file/i })).toBeInTheDocument();
    fireEvent.change(input, { target: { files: [makeFile('partial-dns.json', validJson)] } });

    const preview = await screen.findByTestId('ghostprint-preview');
    expect(within(preview).getByText(/partial-dns\.json/)).toBeInTheDocument();
    expect(within(preview).getByText('2')).toBeInTheDocument();
    expect(within(preview).getByText('observation(s) detected locally', { exact: false })).toBeInTheDocument();
    expect(within(preview).getByText('Categories')).toBeInTheDocument();
    expect(within(preview).getByText('Public Information')).toBeInTheDocument();
    expect(within(preview).getByText('Domain Email')).toBeInTheDocument();
    expect(within(preview).getByText('Record types')).toBeInTheDocument();
    expect(within(preview).getByText('public_contact')).toBeInTheDocument();
    expect(within(preview).getByText(/Sample records \(first 2\).*contact data masked in preview/)).toBeInTheDocument();
    expect(within(preview).getByText(/"record_type": "public_contact"/)).toBeInTheDocument();

    const confirm = within(preview).getByTestId('ghostprint-confirm-import');
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(state.lastPostPayload).not.toBeNull());
    expect(state.lastPostPayload).toEqual({
      engine: 'ghostprint',
      filename: 'partial-dns.json',
      content: validJson,
    });

    // Processing state renders while the scan is queued/running.
    expect(await screen.findByText(/Import is being validated, stored and evaluated/)).toBeInTheDocument();

    // Completion state after polling: partial coverage and scope are disclosed.
    expect(await screen.findByText(/Partial coverage/, {}, { timeout: 3000 })).toBeInTheDocument();
    expect(await screen.findByText(/Coverage mode:/)).toBeInTheDocument();
    expect(screen.getByText('Partial · 1 gap(s) reported')).toBeInTheDocument();
    expect(screen.getByText(/assessed categories: domain_email/)).toBeInTheDocument();
    expect(screen.getByText(/assessed domains: acme-fictional\.example/)).toBeInTheDocument();
    expect(screen.getByText(/4 finding\(s\) outside the assessed coverage were preserved as unassessed/)).toBeInTheDocument();
    expect(screen.getByText(/Coverage gaps and unevaluated observations \(1\)/)).toBeInTheDocument();
    expect(screen.getByText(/DNS observation for CAA on acme-fictional\.example was not collected/)).toBeInTheDocument();
  });

  it('masks raw email and phone contact data in local preview samples without changing the submitted content', async () => {
    const state = createBackend();
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const input = await screen.findByLabelText('GHOSTPRINT observation file');
    const rawEmail = 'Jane.Doe@acme-fictional.example';
    const rawPhone = '+1 555 010 9999';
    const content = JSON.stringify({
      observations: [
        validJsonObservation({
          description: `Reach ${rawEmail} or ${rawPhone}.`,
          evidence: `Contact page lists ${rawEmail}.`,
          metadata: { contact_type: 'personal', exposed_field: 'email', value: rawEmail },
        }),
      ],
    });
    fireEvent.change(input, { target: { files: [makeFile('pii-preview.json', content)] } });
    const preview = await screen.findByTestId('ghostprint-preview');
    expect(preview.textContent).not.toContain(rawEmail);
    expect(preview.textContent).not.toContain(rawEmail.toLowerCase());
    expect(preview.textContent).not.toContain('555 010 9999');
    expect(preview.textContent).toContain('J***@acme-fictional.example');
    expect(preview.textContent).toContain('(phone masked)');
    // The original uploaded content is still what gets submitted; the server masks before storage.
    fireEvent.click(within(preview).getByTestId('ghostprint-confirm-import'));
    await waitFor(() => expect(state.lastPostPayload).not.toBeNull());
    expect(state.lastPostPayload?.content).toBe(content);
  });

  it('previews a CSV file with count and categories and blocks confirmation for invalid files', async () => {
    const state = createBackend();
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const input = await screen.findByLabelText('GHOSTPRINT observation file');

    // Valid CSV.
    fireEvent.change(input, { target: { files: [makeFile('observations.csv', validCsv, 'text/csv')] } });
    const preview = await screen.findByTestId('ghostprint-preview');
    expect(within(preview).getByText(/observations\.csv/)).toBeInTheDocument();
    expect(within(preview).getByText('2')).toBeInTheDocument();
    expect(within(preview).getByText('Domain Email')).toBeInTheDocument();
    expect(within(preview).getByTestId('ghostprint-confirm-import')).toBeEnabled();

    // Invalid extension.
    fireEvent.change(input, { target: { files: [makeFile('notes.txt', 'hello', 'text/plain')] } });
    expect(await screen.findByText(/Unsupported file type/)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();

    // Empty file.
    fireEvent.change(input, { target: { files: [makeFile('empty.json', '')] } });
    expect(await screen.findByText(/selected file is empty/)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();

    // Malformed JSON.
    fireEvent.change(input, { target: { files: [makeFile('broken.json', '{"observations": [')] } });
    expect(await screen.findByText(/The JSON could not be parsed/)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();

    // Empty observations array.
    fireEvent.change(input, { target: { files: [makeFile('none.json', '{"observations":[]}')] } });
    expect(await screen.findByText(/The file contains no observations/)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();

    // Invalid observation schema: missing required fields blocks confirmation.
    fireEvent.change(input, { target: { files: [makeFile('bad-schema.json', '{"observations":[{"record_type":"public_contact"}]}')] } });
    expect(await screen.findByText(/The JSON observations are not valid/)).toBeInTheDocument();
    expect(screen.getByText(/missing or has an invalid domain, source, observed_at, description, evidence, metadata field/)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();
    // Validation message is announced as an alert.
    expect(screen.getAllByRole('alert').some((el) => /The JSON observations are not valid/.test(el.textContent ?? ''))).toBe(true);

    // CSV with missing required columns blocks confirmation.
    fireEvent.change(input, { target: { files: [makeFile('bad.csv', 'record_type,domain\npublic_contact,acme-fictional.example', 'text/csv')] } });
    expect(await screen.findByText(/The CSV header is missing required column\(s\): source, observed_at, description, evidence, collection_method/)).toBeInTheDocument();
    expect(screen.queryByTestId('ghostprint-confirm-import')).not.toBeInTheDocument();
    expect(state.findings).toHaveLength(3);
  });

  it('shows a server validation rejection without replacing existing observations or findings', async () => {
    const state = createBackend({ postStatus: 400 });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const input = await screen.findByLabelText('GHOSTPRINT observation file');
    fireEvent.change(input, { target: { files: [makeFile('rejected.json', validJson)] } });
    await screen.findByTestId('ghostprint-preview');
    fireEvent.click(screen.getByTestId('ghostprint-confirm-import'));

    const alert = await screen.findByText('Import rejected');
    expect(alert.closest('[role="alert"]')).toHaveTextContent(/The exposure observations are not valid/);
    expect(await screen.findByText(/\$\.observations\[0\]\.metadata: metadata is invalid\./)).toBeInTheDocument();
    // Previous state remains visible and is not presented as newly imported data.
    expect(screen.getByText('Public organizational contact exposed on acme-fictional.example')).toBeInTheDocument();
    expect(screen.getByTestId('ghostprint-observation-list')).toHaveTextContent(/s\*\*\*@acme-fictional\.example/);
    expect(screen.getByText(/Latest import ·/)).toBeInTheDocument();
  });

  it('shows a useful authorization error when an import is forbidden', async () => {
    const state = createBackend({ postStatus: 403 });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const input = await screen.findByLabelText('GHOSTPRINT observation file');
    fireEvent.change(input, { target: { files: [makeFile('forbidden.json', validJson)] } });
    await screen.findByTestId('ghostprint-preview');
    fireEvent.click(screen.getByTestId('ghostprint-confirm-import'));
    expect(await screen.findByText('Import rejected')).toBeInTheDocument();
    expect(screen.getByText(/You do not have permission to run imports in this workspace/)).toBeInTheDocument();
  });

  it('shows a failed import alert and keeps the prior snapshot state instead of presenting stale data as fresh', async () => {
    const failed = makeScan('failed', {
      scanFields: {
        findingsProduced: 0,
        error: 'The import failed while storing results. No partial results were kept; the previous observation set and findings were kept unchanged.',
      },
      errors: ['Persistence failure'],
    });
    const state = createBackend({
      queuedScan: makeScan('queued'),
      completedScan: failed,
    });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const input = await screen.findByLabelText('GHOSTPRINT observation file');
    fireEvent.change(input, { target: { files: [makeFile('will-fail.json', validJson)] } });
    await screen.findByTestId('ghostprint-preview');
    fireEvent.click(screen.getByTestId('ghostprint-confirm-import'));

    expect(await screen.findByText('Import failed', {}, { timeout: 3000 })).toBeInTheDocument();
    expect(screen.getByText(/The previous observation set and findings were kept unchanged/)).toBeInTheDocument();
    expect(screen.getByText('Previous snapshot kept')).toBeInTheDocument();
    // Prior findings/observations remain visible and are not merged with the failed upload.
    expect(screen.getByText('Public organizational contact exposed on acme-fictional.example')).toBeInTheDocument();
    expect(screen.getByTestId('ghostprint-observation-list')).toHaveTextContent(/s\*\*\*@acme-fictional\.example/);
  });
});

describe('GHOSTPRINT page findings and drawer', () => {
  it('filters findings by search, severity and status, explains empty results and opens the correct detail with masked evidence', async () => {
    const state = createBackend();
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    await screen.findByTestId('ghostprint-page');

    // Default view: open findings only (resolved hidden).
    expect(await screen.findByText('Public organizational contact exposed on acme-fictional.example')).toBeInTheDocument();
    expect(screen.getByText('DMARC record verified absent for acme-fictional.example')).toBeInTheDocument();
    expect(screen.queryByText('Resolved historical finding on acme-fictional.example')).not.toBeInTheDocument();
    expect(screen.getByText('2 of 3 GHOSTPRINT finding(s) shown')).toBeInTheDocument();

    // Search.
    const search = screen.getByLabelText('Search GHOSTPRINT findings');
    fireEvent.change(search, { target: { value: 'DMARC' } });
    expect(screen.getByText('DMARC record verified absent for acme-fictional.example')).toBeInTheDocument();
    expect(screen.queryByText('Public organizational contact exposed on acme-fictional.example')).not.toBeInTheDocument();
    expect(screen.getByText('1 of 3 GHOSTPRINT finding(s) shown')).toBeInTheDocument();
    fireEvent.change(search, { target: { value: '' } });

    // Severity filter.
    const severity = screen.getByLabelText('Filter findings by severity');
    fireEvent.change(severity, { target: { value: 'high' } });
    expect(screen.getByText('DMARC record verified absent for acme-fictional.example')).toBeInTheDocument();
    expect(screen.queryByText('Public organizational contact exposed on acme-fictional.example')).not.toBeInTheDocument();
    fireEvent.change(severity, { target: { value: 'all' } });

    // Status filter: closed shows the resolved historical finding.
    const status = screen.getByLabelText('Filter findings by triage');
    fireEvent.change(status, { target: { value: 'closed' } });
    expect(screen.getByText('Resolved historical finding on acme-fictional.example')).toBeInTheDocument();
    expect(screen.queryByText('DMARC record verified absent for acme-fictional.example')).not.toBeInTheDocument();
    fireEvent.change(status, { target: { value: 'open' } });

    // Empty filter result is explained.
    fireEvent.change(search, { target: { value: 'no-such-finding-xyz' } });
    expect(screen.getByText('No findings match these filters.')).toBeInTheDocument();
    fireEvent.change(search, { target: { value: '' } });

    // Open the first finding drawer.
    const findingButton = await screen.findByTestId('ghostprint-finding-fnd_open_contact');
    expect(findingButton.tagName).toBe('BUTTON');
    fireEvent.click(findingButton);
    const drawer = await screen.findByTestId('finding-drawer');
    await waitFor(() => expect(drawer).toHaveTextContent(/GHOSTPRINT inferred this exposure from an authorized imported observation/));
    expect(screen.getByRole('dialog')).toBe(drawer);
    expect(within(drawer).getByText('Public organizational contact exposed on acme-fictional.example')).toBeInTheDocument();
    expect(within(drawer).getAllByText('GP-001').length).toBeGreaterThanOrEqual(1);
    expect(within(drawer).getByText('Observation status')).toBeInTheDocument();
    expect(within(drawer).getAllByText('Inferred exposure').length).toBeGreaterThanOrEqual(1);
    expect(within(drawer).getByText(/confidence 70%/)).toBeInTheDocument();
    expect(drawer).toHaveTextContent(/Evidence:\s*Contact page lists s\*\*\*@acme-fictional\.example\./);
    expect(drawer.textContent).not.toContain('support@acme-fictional.example');
    // Remediation guidance and limitations appear.
    expect(within(drawer).getByText('Recommended remediation')).toBeInTheDocument();
    expect(within(drawer).getByText('Review the public contact route and replace it with a monitored role mailbox.')).toBeInTheDocument();
    expect(within(drawer).getByText('Authorized observations only; public exposure is not proof of compromise.')).toBeInTheDocument();
    // Focus moves into the dialog.
    await waitFor(() => expect(drawer.contains(document.activeElement)).toBe(true));

    // Close the drawer and open a different finding to confirm the correct detail loads.
    fireEvent.click(within(drawer).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByTestId('finding-drawer')).not.toBeInTheDocument());
    fireEvent.click(await screen.findByTestId('ghostprint-finding-fnd_open_dmarc'));
    const secondDrawer = await screen.findByTestId('finding-drawer');
    await waitFor(() => expect(within(secondDrawer).getByText('DMARC record verified absent for acme-fictional.example')).toBeInTheDocument());
    expect(within(secondDrawer).getAllByText('GP-006').length).toBeGreaterThanOrEqual(1);
    // Missing evidence status is visibly distinct from inferred exposure.
    expect(within(secondDrawer).getAllByText('Missing evidence').length).toBeGreaterThanOrEqual(1);
    expect(within(secondDrawer).queryByText('Inferred exposure')).not.toBeInTheDocument();
  });

  it('renders stored observations with masked evidence and safe external URL attributes', async () => {
    const state = createBackend();
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const list = await screen.findByTestId('ghostprint-observation-list');
    expect(within(list).getByText(/Contact page lists s\*\*\*@acme-fictional\.example/)).toBeInTheDocument();
    expect(within(list).getByText(/contact_type/)).toBeInTheDocument();
    expect(list.textContent).not.toContain('support@acme-fictional.example');
    const link = within(list).getByRole('link', { name: /provided URL/i });
    expect(link).toHaveAttribute('href', 'https://acme-fictional.example/contact');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link.getAttribute('rel')).toContain('noopener');
    expect(link.getAttribute('rel')).toContain('noreferrer');
  });
});

describe('GHOSTPRINT page resilience and accessibility', () => {
  it('shows a loading state while requests are pending', async () => {
    let resolveModel: () => void = () => undefined;
    const promise = new Promise<void>((resolve) => {
      resolveModel = resolve;
    });
    const state = createBackend();
    state.deferModel = { promise, resolve: resolveModel };
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    expect(await screen.findByText('Loading GHOSTPRINT workspace')).toBeInTheDocument();
    resolveModel();
    expect(await screen.findByTestId('ghostprint-overview')).toBeInTheDocument();
  });

  it('shows an error state for a failed load and retries successfully', async () => {
    const state = createBackend({ failModel: 1 });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    expect(await screen.findByText('GHOSTPRINT data could not be loaded')).toBeInTheDocument();
    expect(screen.getByText('The workspace data could not be loaded.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Try again/i }));
    expect(await screen.findByTestId('ghostprint-overview')).toBeInTheDocument();
    expect(screen.getByText('Public organizational contact exposed on acme-fictional.example')).toBeInTheDocument();
    expect(screen.queryByText('GHOSTPRINT data could not be loaded')).not.toBeInTheDocument();
  });

  it('shows the sign-in panel on 401 and reports the session change', async () => {
    const state = createBackend({ auth401: true });
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    expect(await screen.findByText('Sign in to your workspace')).toBeInTheDocument();
    expect(screen.getByLabelText('Email')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Sign in$/ })).toBeInTheDocument();
    expect(onSessionChange).toHaveBeenCalledWith(false);
  });

  it('provides accessible labels and keyboard-focusable native controls for import, filters and rules', async () => {
    const state = createBackend();
    installBackend(state);
    render(<GhostprintPage onSessionChange={onSessionChange} />);
    const input = await screen.findByLabelText('GHOSTPRINT observation file');
    expect(input).toHaveAttribute('type', 'file');
    const choose = screen.getByRole('button', { name: /Choose file/i });
    expect(choose).toBeEnabled();
    // Native buttons for confirm (after preview) can be focused.
    fireEvent.change(input, { target: { files: [makeFile('keyboard.json', validJson)] } });
    const confirm = await screen.findByTestId('ghostprint-confirm-import');
    expect(confirm.tagName).toBe('BUTTON');
    confirm.focus();
    expect(document.activeElement).toBe(confirm);
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/i }));
    // Section headings and labelled filters.
    expect(screen.getByRole('heading', { name: 'Exposure overview' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Findings' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Exposure details/ })).toBeInTheDocument();
    expect(screen.getByLabelText('Filter findings by severity')).toBeInTheDocument();
    expect(screen.getByLabelText('Filter findings by triage')).toBeInTheDocument();
    expect(screen.getByLabelText('Search observations')).toBeInTheDocument();
    expect(screen.getByLabelText('Filter observations by domain')).toBeInTheDocument();
    expect(screen.getByLabelText('Filter observations by category')).toBeInTheDocument();
    // Tables are horizontally scrollable containers for narrow mobile widths.
    const history = screen.getByTestId('ghostprint-history');
    expect(history.parentElement?.className).toMatch(/overflow-x-auto/);
  });
});
