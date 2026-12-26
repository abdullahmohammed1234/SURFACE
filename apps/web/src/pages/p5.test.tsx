import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { CommandCenterPage } from './command-center';
import { NarrativesPage } from './narratives';
import { RemediationPage } from './remediation';
import { WhatIfPage } from './whatif';
import { LandingPage } from './landing';
import { PrivacyPolicyPage, TermsOfServicePage } from './legal';
import { AuthPanel } from '@/components/domain/auth-panel';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function mockFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  const fn = vi.fn((input: RequestInfo | URL, init?: RequestInit) => Promise.resolve(handler(String(input), init)));
  vi.stubGlobal('fetch', fn);
  return fn;
}

const COMMAND_CENTER = {
  organizationId: 'org_1',
  generatedAt: '2026-12-26T10:00:00.000Z',
  algorithmVersion: 'surface-risk-0.2',
  overview: {
    assets: 3, activeFindings: 2, totalFindings: 3, criticalHigh: 1, findingsByEngine: { vulntrace: 1, privilege: 1, attackmap: 0, ghostprint: 0 },
    verified: 1, inferred: 1, otherVerification: 0, potentialAttackPaths: 0, openChains: 1, totalChains: 1,
    remediationRequired: 2, ghostprintObservations: 0, unassessedEngines: ['attackmap', 'ghostprint'],
  },
  engines: [
    { id: 'vulntrace', name: 'VULNTRACE', purpose: 'Supply-chain vulnerabilities.', route: 'vulntrace', limitation: 'Exact versions only.', totalFindings: 1, openFindings: 1, highestConcern: { findingId: 'fnd_1', title: 'Vulnerable lodash', score: 72, severity: 'high', verification: 'verified' }, latestAssessment: { id: 'scan_1', status: 'completed', completedAt: '2026-12-26T09:00:00.000Z', findingsProduced: 1, sourceFile: 'package-lock.json' }, latestAttempt: null, coverage: 'No coverage gaps recorded.', assessed: true },
    { id: 'privilege', name: 'PRIVILEGE', purpose: 'Access risk.', route: 'privilege', limitation: 'Snapshot only.', totalFindings: 1, openFindings: 1, highestConcern: { findingId: 'fnd_2', title: 'Wildcard grant', score: 66, severity: 'high', verification: 'inferred' }, latestAssessment: null, latestAttempt: null, coverage: 'Not assessed yet.', assessed: false },
    { id: 'attackmap', name: 'ATTACKMAP', purpose: 'Potential paths.', route: 'attackmap', limitation: 'Potential only.', totalFindings: 0, openFindings: 0, highestConcern: null, latestAssessment: null, latestAttempt: null, coverage: 'Not assessed yet.', assessed: false },
    { id: 'ghostprint', name: 'GHOSTPRINT', purpose: 'Digital exposure.', route: 'ghostprint', limitation: 'Authorized observations only.', totalFindings: 0, openFindings: 0, highestConcern: null, latestAssessment: null, latestAttempt: null, coverage: 'Not assessed yet.', assessed: false },
  ],
  priorityFeed: [
    { findingId: 'fnd_1', title: 'Vulnerable lodash 4.17.20', engine: 'vulntrace', category: 'vulnerability', severity: 'high', status: 'open', verification: 'verified', confidence: 0.92, score: 72, riskBand: 'high', rank: 1, explanation: 'Severity base 70; verified; internet-exposed asset.', factors: [], asset: { id: 'ast_1', name: 'checkout-api', criticality: 'high' }, nextAction: 'Upgrade lodash to 4.17.21.', evidenceCount: 2 },
    { findingId: 'fnd_2', title: 'Wildcard billing grant', engine: 'privilege', category: 'access_risk', severity: 'high', status: 'open', verification: 'inferred', confidence: 0.6, score: 66, riskBand: 'high', rank: 2, explanation: 'Rule-derived access risk.', factors: [], asset: { id: 'ast_1', name: 'checkout-api', criticality: 'high' }, nextAction: 'Confirm least-privilege change.', evidenceCount: 1 },
  ],
  activity: [{ id: 'scan:scan_1', kind: 'assessment', summary: 'VULNTRACE assessment completed; 1 finding produced.', engine: 'vulntrace', createdAt: '2026-12-26T09:00:00.000Z' }],
  coverageLimitations: [{ engine: 'attackmap', name: 'ATTACKMAP', assessed: false, note: 'Not assessed yet.' }],
  definitions: { activeFindings: 'Active findings definition' },
  limitations: ['Risk scores are heuristic priorities.'],
};

const NARRATIVE = {
  id: 'narrative:asset:ast_1', kind: 'shared_asset' as const, title: 'checkout-api: VULNTRACE + PRIVILEGE share one asset',
  summary: 'VULNTRACE and PRIVILEGE independently report active findings that reference the same stored asset.', engines: ['privilege', 'vulntrace'],
  assets: [{ id: 'ast_1', name: 'checkout-api', criticality: 'high', route: 'exposure' }],
  findings: [
    { id: 'fnd_1', title: 'Vulnerable lodash', engine: 'vulntrace', severity: 'high', verification: 'verified', confidence: 0.92, status: 'open', score: 72, riskBand: 'high' },
    { id: 'fnd_2', title: 'Wildcard billing grant', engine: 'privilege', severity: 'high', verification: 'inferred', confidence: 0.6, status: 'open', score: 66, riskBand: 'high' },
  ],
  evidence: [{ id: 'ev_1', title: 'OSV advisory', kind: 'source_record', engine: 'vulntrace', verification: 'verified' }],
  relationships: [{ id: 'rel_1', type: 'depends_on', fromLabel: 'api', toLabel: 'checkout-api', verification: 'verified', evidenceIds: ['ev_1'] }],
  steps: [{ title: 'VULNTRACE finding', detail: 'Vulnerable lodash in checkout-api.', engine: 'vulntrace', evidenceIds: ['ev_1'], verification: 'verified' }],
  confidence: 0.76, verification: 'inferred', known: ['Both findings reference checkout-api.'], unknown: ['No proof of exploitation.'],
  whyItMatters: 'Weaknesses from different domains converge on one asset.', actions: ['Upgrade lodash.', 'Confirm least-privilege change.'],
  score: 72, rank: 1, drillDown: { findingIds: ['fnd_1', 'fnd_2'], assetIds: ['ast_1'], evidenceIds: ['ev_1'], relationshipIds: ['rel_1'] },
  disclaimer: 'Deterministic correlation. It does not assert compromise.',
};

afterEach(() => vi.unstubAllGlobals());

describe('P5 public pages', () => {
  it('landing page has required hero, CTAs, four engines, fictional demo and legal links', () => {
    render(<LandingPage />);
    expect(screen.getByRole('heading', { name: 'SURFACE' })).toBeInTheDocument();
    expect(screen.getAllByText('See your exposure. Understand your risk. Take control.').length).toBeGreaterThan(0);
    expect(screen.getAllByRole('link', { name: 'Get Started' })[0]).toHaveAttribute('href', '#/signin?mode=register');
    expect(screen.getByRole('link', { name: 'Explore the Platform' })).toHaveAttribute('href', '#demo');
    for (const engine of ['VULNTRACE', 'PRIVILEGE', 'ATTACKMAP', 'GHOSTPRINT']) expect(screen.getAllByText(engine).length).toBeGreaterThan(0);
    expect(screen.getByText('Fictional sample data')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'What-if remediation' }));
    expect(screen.getByText(/Persisted changes/)).toBeInTheDocument();
    expect(screen.getByText(/None/)).toBeInTheDocument();
    const hrefs = screen.getAllByRole('link').map((a) => a.getAttribute('href'));
    expect(hrefs).toEqual(expect.arrayContaining(['#/privacy', '#/terms', '#/signin', '#/signin?mode=register']));
  });

  it('privacy and terms pages are public drafts with accurate limitations', () => {
    const { unmount } = render(<PrivacyPolicyPage />);
    expect(screen.getByRole('heading', { name: 'Privacy Policy' })).toBeInTheDocument();
    expect(screen.getByText(/requires legal review/i)).toBeInTheDocument();
    expect(screen.getByText(/Self-service account deletion/i)).toBeInTheDocument();
    unmount();
    render(<TermsOfServicePage />);
    expect(screen.getByRole('heading', { name: 'Terms of Service' })).toBeInTheDocument();
    expect(screen.getByText(/not probabilities of compromise/i)).toBeInTheDocument();
    expect(screen.getByText(/Read-only|read-only/i)).toBeInTheDocument();
  });

  it('auth panel uses one combined flow with visibility and inline validation, no fake OAuth', async () => {
    const fetchMock = mockFetch(() => jsonResponse({ error: { code: 'UNAUTHENTICATED', message: 'Invalid email or password.' } }, 401));
    render(<AuthPanel onAuthenticated={() => undefined} />);
    expect(screen.getByText('Sign in to your workspace')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Google|Apple/i })).not.toBeInTheDocument();
    const pw = screen.getByLabelText('Password');
    expect(pw).toHaveAttribute('type', 'password');
    fireEvent.click(screen.getByRole('button', { name: 'Reveal characters' }));
    expect(pw).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: 'Create a workspace' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create workspace' }));
    expect((await screen.findAllByText('Enter a valid email address.')).length).toBeGreaterThan(0);
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText('Your name'), { target: { value: 'Analyst' } });
    fireEvent.change(screen.getByLabelText('Organization name'), { target: { value: 'Org' } });
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'a@example.com' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'short' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create workspace' }));
    expect(await screen.findByText('Use a password with at least 12 characters.')).toBeInTheDocument();
  });
});

describe('P5 Command Center', () => {
  it('renders real aggregation, engine status, priority filtering and activity', async () => {
    mockFetch((url) => {
      if (url.includes('/command-center')) {
        if (url.includes('engine=privilege')) return jsonResponse({ ...COMMAND_CENTER, priorityFeed: COMMAND_CENTER.priorityFeed.filter((i) => i.engine === 'privilege') });
        return jsonResponse(COMMAND_CENTER);
      }
      return jsonResponse({});
    });
    render(<CommandCenterPage onNavigate={() => undefined} />);
    expect(await screen.findByTestId('command-center')).toBeInTheDocument();
    expect(screen.getByTestId('cc-metrics')).toHaveTextContent('Active findings');
    expect(screen.getAllByText('Wildcard billing grant').length).toBeGreaterThan(0);
    expect(screen.getByText(/VULNTRACE assessment completed/)).toBeInTheDocument();
    expect(screen.getByText(/Not assessed yet: ATTACKMAP, GHOSTPRINT/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Engine'), { target: { value: 'privilege' } });
    await waitFor(() => expect(screen.queryByText('Vulnerable lodash 4.17.20')).not.toBeInTheDocument());
    expect(screen.getByText('Wildcard billing grant')).toBeInTheDocument();
  });

  it('shows an honest empty state with no assessments', async () => {
    mockFetch(() => jsonResponse({
      ...COMMAND_CENTER,
      overview: { ...COMMAND_CENTER.overview, assets: 0, activeFindings: 0, totalFindings: 0, criticalHigh: 0, potentialAttackPaths: 0, ghostprintObservations: 0, openChains: 0, totalChains: 0, remediationRequired: 0 },
      priorityFeed: [], activity: [], coverageLimitations: [],
    }));
    render(<CommandCenterPage onNavigate={() => undefined} />);
    expect(await screen.findByText('This workspace has no assessment data yet')).toBeInTheDocument();
  });
});

describe('P5 Narratives', () => {
  it('shows evidence-backed narrative detail and drill-down actions', async () => {
    mockFetch(() => jsonResponse({ generatedAt: '2026-12-26T10:00:00.000Z', total: 1, items: [NARRATIVE], methodology: 'Deterministic from stored evidence.' }));
    render(<NarrativesPage onNavigate={() => undefined} />);
    expect(await screen.findByTestId('narrative-detail')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: NARRATIVE.title })).toBeInTheDocument();
    expect(screen.getByText('No proof of exploitation.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Supporting evidence and relationships' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Open first finding/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open engine workspace' })).toBeInTheDocument();
    expect(screen.getAllByText(/Inferred/).length).toBeGreaterThan(0);
  });

  it('empty state explains when no cross-engine correlation exists', async () => {
    mockFetch(() => jsonResponse({ generatedAt: '2026-12-26T10:00:00.000Z', total: 0, items: [], methodology: 'Deterministic.' }));
    render(<NarrativesPage onNavigate={() => undefined} />);
    expect(await screen.findByText('No cross-engine narratives yet')).toBeInTheDocument();
  });
});

describe('P5 Remediation', () => {
  it('lists the queue, records a status change with a note and refreshes history', async () => {
    let status = 'open';
    let history: Array<Record<string, unknown>> = [];
    const fetchMock = mockFetch((url, init) => {
      if (url.includes('/remediation/queue')) {
        return jsonResponse({
          generatedAt: '2026-12-26T10:00:00.000Z', algorithmVersion: 'surface-risk-0.2', canTriage: true, statuses: ['open', 'triaged', 'in_remediation', 'resolved', 'accepted_risk', 'false_positive'],
          summary: { active: 1, open: status === 'open' ? 1 : 0, triaged: status === 'triaged' ? 1 : 0, inRemediation: 0, resolved: 0, acceptedRisk: 0, falsePositive: 0, withoutOwner: 0 },
          items: [{
            findingId: 'fnd_1', title: 'Vulnerable lodash', engine: 'vulntrace', category: 'vulnerability', severity: 'high', status, verification: 'verified', confidence: 0.9,
            detectedAt: '2026-12-26T09:00:00.000Z', updatedAt: '2026-12-26T09:00:00.000Z', score: 72, riskBand: 'high', rank: 1, explanation: 'Verified supply-chain risk.', factors: [],
            asset: { id: 'ast_1', name: 'checkout-api', criticality: 'high', owner: 'platform', environment: 'production' }, recommendation: 'Upgrade lodash to 4.17.21.', evidenceIds: ['ev_1'], historyCount: 0, noteCount: 0,
          }],
          definitions: {},
        });
      }
      if (url.includes('/findings/fnd_1/remediation') && (!init?.method || init.method === 'GET')) {
        return jsonResponse({
          finding: { id: 'fnd_1', organizationId: 'org_1', category: 'vulnerability', title: 'Vulnerable lodash', description: 'Prototype pollution in lodash.', severity: 'high', confidence: 0.9, verification: 'verified', knowledge: 'fact', source: { engine: 'vulntrace', source: 'OSV', engineVersion: '1', collectedAt: '2026-12-26T09:00:00Z' }, affectedEntities: [{ kind: 'asset', id: 'ast_1', label: 'checkout-api' }], evidenceIds: ['ev_1'], detectedAt: '2026-12-26T09:00:00Z', status, remediationId: null, dedupKey: 'd', correlationKey: null, scanRunId: null, tags: [], riskAssessmentId: null, exposureChainIds: [], details: {}, createdAt: '2026-12-26T09:00:00Z', updatedAt: '2026-12-26T09:00:00Z' },
          evidence: [], assessment: { id: 'ra_1', organizationId: 'org_1', subject: { type: 'finding', id: 'fnd_1' }, algorithmVersion: 'surface-risk-0.2', score: 72, severity: 'high', confidence: 0.9, verification: 'verified', explanation: 'Verified supply-chain risk.', factors: [], inputHash: 'h', calculatedAt: '2026-12-26T09:00:00Z', previousScore: null, sourceFindingIds: ['fnd_1'] },
          queueItem: { recommendation: 'Upgrade lodash to 4.17.21.', asset: { id: 'ast_1', name: 'checkout-api', owner: 'platform', criticality: 'high', environment: 'production' } },
          notes: [], history, related: [], canTriage: true,
        });
      }
      if (url.includes('/findings/fnd_1/triage') && init?.method === 'PATCH') {
        const body = JSON.parse(String(init.body)) as { status: string; note?: string };
        status = body.status;
        history = [
          ...(body.note ? [{ id: 'a2', action: 'finding.note_added', actorName: 'P5 Analyst', metadata: {}, createdAt: '2026-12-26T10:01:00Z' }] : []),
          { id: 'a1', action: 'finding.triage_changed', actorName: 'P5 Analyst', metadata: { from: 'open', to: status }, createdAt: '2026-12-26T10:00:30Z' },
        ];
        return jsonResponse({ finding: { id: 'fnd_1', status }, assessment: null });
      }
      return jsonResponse({});
    });
    render(<RemediationPage />);
    expect(await screen.findByTestId('remediation-page')).toBeInTheDocument();
    expect(await screen.findByTestId('remediation-detail')).toBeInTheDocument();
    expect(screen.getAllByText('Upgrade lodash to 4.17.21.').length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText('Remediation status'), { target: { value: 'triaged' } });
    fireEvent.change(screen.getByLabelText('Remediation note'), { target: { value: 'Assigned to platform team.' } });
    fireEvent.click(screen.getByRole('button', { name: /Save remediation update/ }));
    expect(await screen.findByText(/Status updated to Triaged with a note/)).toBeInTheDocument();
    expect(await screen.findByText('Remediation note added')).toBeInTheDocument();
    await waitFor(() => expect(fetchMock.mock.calls.some(([u, i]) => String(u).includes('/findings/fnd_1/triage') && (i as RequestInit | undefined)?.method === 'PATCH')).toBe(true));
  });
});

describe('P5 What-If Studio', () => {
  it('builds a multi-action scenario, runs a read-only simulation and resets it', async () => {
    const fetchMock = mockFetch((url, init) => {
      if (url.includes('/findings?')) return jsonResponse({ items: [
        { id: 'fnd_1', title: 'Vulnerable lodash', status: 'open', severity: 'high', source: { engine: 'vulntrace' } },
        { id: 'fnd_2', title: 'Wildcard grant', status: 'open', severity: 'high', source: { engine: 'privilege' } },
      ] });
      if (url.includes('/assets?')) return jsonResponse({ items: [{ id: 'ast_1', name: 'edge-gateway', type: 'web_application', context: { internetExposed: true } }] });
      if (url.includes('/attackmap/paths')) return jsonResponse({ paths: [] });
      if (url.includes('/what-if/studio') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { actions: Array<{ action: string; targetId: string }> };
        return jsonResponse({
          simulatedOnly: true, generatedAt: '2026-12-26T10:05:00.000Z',
          actions: body.actions.map((a) => ({ ...a, label: `Simulated ${a.targetId}`, description: 'Read-only.' })),
          risk: {
            algorithmVersion: 'surface-risk-0.2',
            before: { items: [{ subjectType: 'finding' }, { subjectType: 'finding' }, { subjectType: 'finding' }], maxScore: 72, totalScore: 190 },
            after: { items: [{ subjectType: 'finding' }], maxScore: 66, totalScore: 66 },
            removedFindings: [{ findingId: 'fnd_1', title: 'Vulnerable lodash', score: 72 }, { findingId: 'fnd_2', title: 'Wildcard grant', score: 66 }],
            resolvedChains: [], remainingChains: [], changed: [],
            assetImpact: [{ assetId: 'ast_1', name: 'edge-gateway', beforeScore: 80, afterScore: 30, delta: -50 }],
            remainingExposure: { openFindings: 1, remainingChains: 0 }, maxScoreDelta: -6, totalScoreDelta: -124, notes: ['Read-only.'],
          },
          paths: { before: { paths: [] }, after: { paths: [] }, eliminated: [], addedCount: 0, scoreChanges: [], unresolvedFindings: [{ findingId: 'fnd_1', title: 'Vulnerable lodash', engine: 'vulntrace', severity: 'high', reason: 'Finding remains open.' }], note: 'No stored data was changed.' },
          explanations: ['2 finding(s) would be removed from open risk priority.'], notes: ['Findings, assets and assessments are not changed.'],
        });
      }
      return jsonResponse({});
    });
    render(<WhatIfPage />);
    expect(await screen.findByTestId('whatif-page')).toBeInTheDocument();
    const select = screen.getByLabelText('Add remediation action');
    expect(select).toHaveTextContent('Vulnerable lodash');
    fireEvent.click(screen.getByRole('button', { name: 'Add action' }));
    fireEvent.change(select, { target: { value: 'remediate_finding|fnd_2' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add action' }));
    expect(screen.getByText('2 / 20 action(s) · session-scoped only', { exact: false })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Run simulation' }));
    expect(await screen.findByTestId('whatif-results')).toBeInTheDocument();
    expect(screen.getByText('Simulated result')).toBeInTheDocument();
    expect(screen.getByText(/2 finding\(s\) would be removed/)).toBeInTheDocument();
    expect(screen.getByText(/No stored data was changed/)).toBeInTheDocument();
    expect(screen.getByText(/3 → 1/)).toBeInTheDocument();
    const call = fetchMock.mock.calls.find(([u]) => String(u).includes('/what-if/studio'));
    expect(JSON.parse(String((call?.[1] as RequestInit).body))).toEqual({ actions: [{ action: 'remediate_finding', targetId: 'fnd_1' }, { action: 'remediate_finding', targetId: 'fnd_2' }] });
    fireEvent.click(screen.getByRole('button', { name: 'Reset scenario' }));
    expect(screen.queryByTestId('whatif-results')).not.toBeInTheDocument();
    expect(screen.getByText('No simulation run yet')).toBeInTheDocument();
  });

  it('explains when no simulatable actions are available', async () => {
    mockFetch((url) => {
      if (url.includes('/findings?')) return jsonResponse({ items: [{ id: 'f1', title: 'Resolved item', status: 'resolved', severity: 'low', source: { engine: 'vulntrace' } }] });
      if (url.includes('/assets?')) return jsonResponse({ items: [] });
      if (url.includes('/attackmap/paths')) return jsonResponse({ paths: [] });
      return jsonResponse({});
    });
    render(<WhatIfPage />);
    expect(await screen.findByText('No simulatable actions available')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run simulation' })).toBeDisabled();
  });
});
