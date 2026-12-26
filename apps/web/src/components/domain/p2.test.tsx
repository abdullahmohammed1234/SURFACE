import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SEVERITY_ORDER } from '@surface/shared';
import type { Evidence, Finding } from '@surface/shared';
import { AssetContextDialog } from './asset-context-dialog';
import { EvidencePanel } from './evidence-panel';
import { FindingCard } from './finding-card';
import { RiskPanel } from './risk-panel';
import { simulatedAssessment, simulatedEvidence, simulatedFinding } from '@/fixtures/simulated';
import type { AssetRiskResponse, AssetUpdateResponse, StoredAssessment } from '@/lib/api-types';
import { safeExternalUrl } from '@/lib/url';

const T0 = '2026-12-26T09:00:00.000Z';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('RiskPanel transparency (P2)', () => {
  it('shows the step-by-step calculation breakdown and the heuristic disclaimer', () => {
    const assessment = { ...simulatedAssessment, subject: { type: 'finding' as const, id: 'fnd_simulated_0001' } };
    render(<RiskPanel assessment={assessment} />);
    expect(screen.getByText('Calculation breakdown')).toBeInTheDocument();
    expect(screen.getByText(/not a measured probability of compromise/)).toBeInTheDocument();
    expect(screen.getAllByText(/Confidence 0\.\d+ is reported separately/).length).toBeGreaterThanOrEqual(1);
    // Additive and multiplicative steps appear with their symbols.
    expect(screen.getAllByText('Severity base').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText(/^×1\.\d+$/).length).toBeGreaterThanOrEqual(1);
  });

  it('compares the current score with the previous stored assessment', () => {
    render(<RiskPanel assessment={simulatedAssessment} previousScore={simulatedAssessment.score - 16} />);
    expect(screen.getByText(`previous ${simulatedAssessment.score - 16} · +16`)).toBeInTheDocument();
  });

  it('still renders factors for a simulated assessment without a subject', () => {
    render(<RiskPanel assessment={simulatedAssessment} />);
    expect(screen.getByText('Severity base')).toBeInTheDocument();
    expect(screen.queryByText('Calculation breakdown')).not.toBeInTheDocument();
  });
});

describe('external URL safety', () => {
  it('accepts only http and https URLs', () => {
    expect(safeExternalUrl('https://osv.dev/vulnerability/GHSA-1')).toBe('https://osv.dev/vulnerability/GHSA-1');
    expect(safeExternalUrl('http://example.com/a')).toBe('http://example.com/a');
    expect(safeExternalUrl('javascript:alert(1)')).toBeNull();
    expect(safeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(safeExternalUrl('/relative/path')).toBeNull();
    expect(safeExternalUrl(null)).toBeNull();
  });

  it('does not render an unsafe evidence source URL as a link', () => {
    const unsafe: Evidence = {
      ...simulatedEvidence[0]!,
      provenance: { ...simulatedEvidence[0]!.provenance, sourceUrl: 'javascript:alert(1)' },
    };
    const { container } = render(<EvidencePanel evidence={[unsafe]} />);
    expect(container.querySelector('a')).toBeNull();
    expect(screen.getByText(/link omitted/)).toBeInTheDocument();
  });

  it('renders a safe evidence source URL as a link with safe rel attributes', () => {
    const safe: Evidence = {
      ...simulatedEvidence[0]!,
      provenance: { ...simulatedEvidence[0]!.provenance, sourceUrl: 'https://osv.dev/vulnerability/GHSA-test' },
    };
    render(<EvidencePanel evidence={[safe]} />);
    const link = screen.getByRole('link');
    expect(link).toHaveAttribute('href', 'https://osv.dev/vulnerability/GHSA-test');
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });
});

describe('PRIVILEGE finding presentation', () => {
  it('labels the engine, category, verification and inferred risk on the card', () => {
    const finding: Finding = {
      ...simulatedFinding,
      id: 'fnd_privilege_1',
      title: 'Role "Wildcard Admin" grants wildcard permission "billing:*"',
      category: 'access_risk',
      severity: 'medium',
      confidence: 0.78,
      verification: 'inferred',
      knowledge: 'inference',
      source: {
        engine: 'privilege',
        source: 'uploaded access snapshot',
        engineVersion: '0.1.0',
        sourceRecordId: 'wildcard_grant:role:rol_1',
        collectedAt: T0,
      },
      affectedEntities: [{ kind: 'role', id: 'rol_1', label: 'Wildcard Admin' }],
    };
    render(<FindingCard finding={finding} score={54} onSelect={() => undefined} />);
    expect(screen.getByText(finding.title)).toBeInTheDocument();
    expect(screen.getByText('Inferred')).toBeInTheDocument();
    expect(screen.getByText('Access Risk')).toBeInTheDocument();
    expect(screen.getByText(/privilege/i)).toBeInTheDocument();
    expect(screen.getByText('Risk')).toBeInTheDocument();
    expect(screen.queryByText('Simulated')).not.toBeInTheDocument();
  });
});

describe('AssetContextDialog', () => {
  function jsonResponse(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  }

  it('loads an asset risk view, saves criticality and shows the recalculated score with history', async () => {
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
    const asset = {
      id: 'ast_1',
      organizationId: 'org_1',
      name: 'Corporate access model',
      type: 'other' as const,
      criticality: 'low' as const,
      environment: null,
      owner: null,
      identifiers: [],
      source: 'privilege-import',
      context: { internetExposed: false, privileged: false, businessImpact: null, notes: null },
      createdAt: T0,
      updatedAt: T0,
    };
    const before: StoredAssessment = {
      ...simulatedAssessment,
      id: 'rsk_asset_before',
      organizationId: 'org_1',
      subject: { type: 'asset', id: 'ast_1' },
      score: 60,
      severity: 'medium',
      calculatedAt: T0,
      sourceFindingIds: [],
      previousScore: null,
    };
    const after: StoredAssessment = {
      ...before,
      id: 'rsk_asset_after',
      score: 85,
      severity: 'critical',
      calculatedAt: '2026-12-26T10:00:00.000Z',
      previousScore: 60,
    };
    const riskView: AssetRiskResponse = { asset, assessment: before, history: [before], findings: [], openFindings: 0 };
    const updateResponse: AssetUpdateResponse = {
      asset: { ...asset, criticality: 'critical' },
      changed: ['criticality'],
      riskRecalculated: true,
      assessment: after,
      previousAssessment: before,
      history: [after, before],
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/assets/ast_1/risk')) return jsonResponse(riskView);
      if (url.endsWith('/assets/ast_1') && init?.method === 'PATCH') return jsonResponse(updateResponse);
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const onChanged = vi.fn();
    render(<AssetContextDialog open assetId="ast_1" onClose={() => undefined} onChanged={onChanged} />);

    const criticality = await screen.findByLabelText('Criticality');
    expect(criticality).toHaveValue('low');
    expect(screen.getAllByText('60').length).toBeGreaterThanOrEqual(1); // current score

    fireEvent.change(criticality, { target: { value: 'critical' } });
    fireEvent.click(screen.getByRole('button', { name: /Save asset context/ }));

    await waitFor(() => expect(screen.getByText('Asset context saved')).toBeInTheDocument());
    expect(screen.getByText(/Risk recalculated: 60 → 85/)).toBeInTheDocument();
    expect(screen.getByText(/previous 60 · \+25/)).toBeInTheDocument();
    expect(screen.getByText(/Assessment history \(2\)/)).toBeInTheDocument();
    expect(onChanged).toHaveBeenCalledWith('ast_1', true);

    const patchCall = fetchMock.mock.calls.find(([, init]) => init?.method === 'PATCH');
    expect(patchCall).toBeTruthy();
    const body = JSON.parse(String(patchCall?.[1]?.body)) as { criticality: string; context: Record<string, unknown> };
    expect(body.criticality).toBe('critical');
    expect(body.context.internetExposed).toBe(false);
  });
});

describe('severity ordering remains the shared contract', () => {
  it('keeps critical above high', () => {
    expect(SEVERITY_ORDER.critical).toBeGreaterThan(SEVERITY_ORDER.high);
  });
});
