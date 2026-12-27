import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  Download,
  FileJson,
  FileText,
  GitBranch,
  Printer,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import type { ReportDocument } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { ErrorState } from '@/components/ui/states';
import { AuthPanel } from '@/components/domain/auth-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { VerificationBadge } from '@/components/domain/status-indicator';
import { apiDownload, apiFetch, ApiError } from '@/lib/api';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
const RISK_BANDS = ['critical', 'high', 'medium', 'low', 'info'] as const;
const BAND_BAR: Record<string, string> = {
  critical: 'bg-[#ff5d63]',
  high: 'bg-[#ff8a5c]',
  medium: 'bg-[#f0b545]',
  low: 'bg-[#5aa9e6]',
  info: 'bg-[#7d8899]',
};
const ENGINE_LABEL: Record<string, string> = {
  vulntrace: 'VULNTRACE',
  privilege: 'PRIVILEGE',
  ghostprint: 'GHOSTPRINT',
  attackmap: 'ATTACKMAP',
};

type LoadState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready'; report: ReportDocument };

function bandBadgeVariant(band: string): 'danger' | 'warning' | 'info' | 'success' | 'outline' {
  if (band === 'critical') return 'danger';
  if (band === 'high') return 'warning';
  if (band === 'medium') return 'info';
  if (band === 'low') return 'success';
  return 'outline';
}

function coverageComplete(value: Record<string, unknown> | null): boolean | null {
  if (!value || typeof value !== 'object') return null;
  return typeof value.complete === 'boolean' ? value.complete : null;
}

function coverageNote(value: Record<string, unknown> | null): string | null {
  if (!value || typeof value !== 'object') return null;
  return typeof value.note === 'string' ? value.note : null;
}

/**
 * Executive exposure report rendered from GET /reports/exposure?format=json.
 * The same server-side document produces the JSON and Markdown exports; the
 * page never hides incomplete coverage, failed runs or limitations.
 */
export function ReportsPage() {
  const [state, setState] = useState<LoadState>({ phase: 'loading' });
  const [reloadKey, setReloadKey] = useState(0);
  const [exporting, setExporting] = useState<'json' | 'markdown' | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [simAction, setSimAction] = useState('');
  const [simBusy, setSimBusy] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simRequested, setSimRequested] = useState(false);
  const [narratives, setNarratives] = useState<Array<{ id: string; title: string; summary: string; engines: string[]; verification: string; confidence: number; score: number; rank: number; whyItMatters: string }>>([]);

  const load = useCallback(async () => {
    setState((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    try {
      const [report, narrativeData] = await Promise.all([
        apiFetch<ReportDocument>('/reports/exposure?format=json'),
        apiFetch<{ items: Array<{ id: string; title: string; summary: string; engines: string[]; verification: string; confidence: number; score: number; rank: number; whyItMatters: string }> }>('/narratives').catch(() => ({ items: [] })),
      ]);
      setNarratives(narrativeData.items);
      setState({ phase: 'ready', report });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setState({ phase: 'unauthenticated' });
        return;
      }
      setState({ phase: 'error', message: error instanceof ApiError ? error.message : 'The report could not be generated.' });
    }
  }, []);

  useEffect(() => {
    // Fetch the report on mount and whenever the user refreshes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setSimRequested(false);
    void load();
  }, [load, reloadKey]);

  const simActionName = simAction.split('|')[0] ?? '';
  const simTargetId = simAction.split('|').slice(1).join('|');
  const simulationQuery = simRequested && simAction ? `&simulateAction=${encodeURIComponent(simActionName)}&targetId=${encodeURIComponent(simTargetId)}` : '';

  const exportReport = useCallback(async (format: 'json' | 'markdown') => {
    setExporting(format);
    setExportError(null);
    try {
      const suffix = simulationQuery;
      await apiDownload(`/reports/exposure?format=${format}${suffix}`, format === 'json' ? 'surface-exposure-report.json' : 'surface-exposure-report.md');
    } catch (error) {
      setExportError(error instanceof ApiError ? error.message : 'The report could not be exported.');
    } finally {
      setExporting(null);
    }
  }, [simulationQuery]);

  const runSimulation = useCallback(async () => {
    if (!simAction) return;
    const action = simAction.split('|')[0] ?? '';
    const targetId = simAction.split('|').slice(1).join('|');
    setSimBusy(true);
    setSimError(null);
    try {
      const report = await apiFetch<ReportDocument>(
        `/reports/exposure?format=json&simulateAction=${encodeURIComponent(action)}&targetId=${encodeURIComponent(targetId)}`,
      );
      setState({ phase: 'ready', report });
      setSimRequested(true);
    } catch (error) {
      setSimError(error instanceof ApiError ? error.message : 'The simulation could not be generated.');
    } finally {
      setSimBusy(false);
    }
  }, [simAction]);

  if (state.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Generating exposure report" rows={6} />
      </Card>
    );
  }
  if (state.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => setReloadKey((key) => key + 1)} />;
  }
  if (state.phase === 'error') {
    return <ErrorState title="Report is not available" message={state.message} onRetry={() => setReloadKey((key) => key + 1)} />;
  }

  const { report } = state;
  const summary = report.executiveSummary;
  const coverage = report.coverage ?? [];
  const priorities = report.exposurePriorities ?? [];
  const assets = report.assets ?? [];
  const evidence = report.evidence ?? [];
  const remediation = report.remediation ?? [];
  const methodology = report.methodology;
  const incompleteRuns = coverage.filter((entry) => {
    const complete = coverageComplete(entry.coverage);
    return entry.status === 'failed' || entry.status === 'cancelled' || entry.status === 'partial' || complete === false || entry.errors.length > 0;
  });
  const severityTotal = summary ? SEVERITIES.reduce((sum, severity) => sum + (summary.openBySeverity[severity] ?? 0), 0) : 0;
  const riskTotal = summary ? RISK_BANDS.reduce((sum, band) => sum + (summary.riskDistribution[band] ?? 0), 0) : 0;
  const infrastructure = report.infrastructure;
  const ghostprint = report.ghostprint;
  const attackPaths = report.attackPaths ?? [];
  const simulation = report.simulation;
  const simOptions = Array.from(
    new Map(
      [...attackPaths, ...(simulation?.remaining ?? [])]
        .flatMap((path) => path.remediation)
        .map((action) => [`${action.action}|${action.targetId}`, action.label] as const),
    ).entries(),
  );

  return (
    <div className="flex flex-col gap-6 [&_[id^='report-']]:scroll-mt-24" data-testid="report-page">
      <Card className="surface-gradient border-border-strong">
        <div className="flex flex-col gap-4 p-5 sm:p-7">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex min-w-0 flex-col gap-2">
              <span className="section-overline">Reporting · board-ready record</span>
              <h2 className="max-w-3xl text-balance font-display text-2xl font-medium leading-tight text-foreground sm:text-[32px]">{report.title}</h2>
              <p className="text-[12px] text-muted-foreground">
                Generated {formatDateTime(report.generatedAt)} · model <span className="font-mono">{report.algorithmVersion ?? 'unknown'}</span> ·
                workspace <span className="font-mono">{report.organizationId}</span>
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 no-print">
              <Button variant="secondary" size="sm" onClick={() => window.print()}>
                <Printer aria-hidden="true" />
                Print / Save PDF
              </Button>
              <Button variant="secondary" size="sm" onClick={() => setReloadKey((key) => key + 1)}>
                <RefreshCw aria-hidden="true" />
                Refresh
              </Button>
              <Button variant="outline" size="sm" onClick={() => void exportReport('json')} disabled={exporting !== null}>
                <FileJson aria-hidden="true" />
                {exporting === 'json' ? 'Exporting…' : 'Download JSON'}
              </Button>
              <Button variant="outline" size="sm" onClick={() => void exportReport('markdown')} disabled={exporting !== null}>
                <FileText aria-hidden="true" />
                {exporting === 'markdown' ? 'Exporting…' : 'Download Markdown'}
              </Button>
            </div>
          </div>
          {exportError ? <Alert variant="danger" title="Export failed">{exportError}</Alert> : null}
          {simulation ? (
            <Alert variant="warning" title="This report includes a remediation simulation">
              The remediation simulation section is explicitly requested and labeled as a simulation. The stored model, findings, relationships and
              assessments are not modified.
            </Alert>
          ) : report.containsSimulatedData ? (
            <Alert variant="warning" title="This report contains simulated demo data">
              At least one item in this report is labeled demo data and is not derived from a real scan or import.
            </Alert>
          ) : (
            <p className="text-[12px] text-subtle">
              Built from persisted workspace data: scans, imports, findings, evidence and risk assessments. No simulated data is included.
            </p>
          )}
        </div>
      </Card>

      <nav aria-label="Report sections" className="no-print flex flex-wrap items-center gap-x-4 gap-y-1.5 border-y border-rule py-3 text-[11px]">
        <span className="section-overline section-overline-quiet">Jump to</span>
        {[
          ['report-exec', 'Summary'],
          ['report-dist', 'Distribution'],
          ['report-coverage', 'Coverage'],
          ['report-infrastructure', 'Infrastructure'],
          ['report-ghostprint-heading', 'Digital exposure'],
          ['report-priorities', 'Priorities'],
          ['report-paths', 'Potential paths'],
          ['report-simulation', 'Simulation'],
          ['report-cross-engine', 'Cross-engine'],
          ['report-evidence', 'Evidence'],
          ['report-remediation', 'Remediation'],
          ['report-methodology', 'Methodology'],
          ['report-limitations', 'Limitations'],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => document.getElementById(id ?? '')?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
            className="link-rule text-muted-foreground transition-colors hover:text-foreground"
          >
            {label}
          </button>
        ))}
      </nav>

      {incompleteRuns.length > 0 ? (
        <Alert variant="warning" title={`${incompleteRuns.length} run(s) have incomplete coverage or errors`}>
          Coverage gaps are listed in the Scan and import coverage section below. Missing results are never treated as clean.
        </Alert>
      ) : null}

      {/* Executive summary */}
      <section aria-labelledby="report-exec" className="flex flex-col gap-3">
        <h3 id="report-exec" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Executive summary</h3>
        {summary ? (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6" data-testid="report-summary">
            <ReportStat label="Findings (all)" value={summary.totalFindings} hint={`${summary.openFindings} open · ${summary.closedFindings} closed`} />
            <ReportStat label="Open findings" value={summary.openFindings} hint="Excluded when closed" tone={summary.openFindings > 0 ? 'warning' : 'success'} />
            <ReportStat label="Verified" value={summary.verifiedFindings} hint="Directly observed facts" tone="success" />
            <ReportStat label="Inferred" value={summary.inferredFindings} hint="Rule-derived risk" tone="info" />
            <ReportStat label="Highest risk score" value={summary.highestScore ?? '—'} hint="Heuristic priority, not probability" />
            <ReportStat label="Assets affected" value={summary.assetsAffected} hint={`${summary.openChainCount} of ${summary.chainCount} chains open`} />
          </div>
        ) : (
          <p className="text-[13px] text-muted-foreground">This report has no executive summary.</p>
        )}
        {summary ? (
          <Card>
            <CardContent className="flex flex-wrap items-center gap-x-5 gap-y-2 p-3 text-[12px] text-muted-foreground">
              <span>
                Other verification states: <span className="tabular font-mono text-foreground">{summary.otherVerificationFindings}</span>
              </span>
              {Object.entries(summary.engineCounts).length > 0 ? (
                <span className="flex flex-wrap items-center gap-1.5">
                  Findings by engine:
                  {Object.entries(summary.engineCounts).map(([engine, count]) => (
                    <Badge key={engine} variant="outline">
                      {ENGINE_LABEL[engine] ?? engine} <span className="tabular font-mono">{count}</span>
                    </Badge>
                  ))}
                </span>
              ) : (
                <span>No engine findings stored yet.</span>
              )}
            </CardContent>
          </Card>
        ) : null}
      </section>

      {/* Distribution */}
      <section aria-labelledby="report-dist" className="flex flex-col gap-3">
        <h3 id="report-dist" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Severity and risk distribution</h3>
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">Open findings by severity</CardTitle>
              <CardDescription>Advisory severity of open findings. Severity is separate from risk priority and confidence.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2.5">
              {severityTotal === 0 ? (
                <p className="text-[13px] text-muted-foreground">No open findings.</p>
              ) : (
                SEVERITIES.map((severity) => {
                  const count = summary?.openBySeverity[severity] ?? 0;
                  const pct = severityTotal > 0 ? Math.round((count / severityTotal) * 100) : 0;
                  return (
                    <div key={severity} className="flex items-center gap-3 text-[12px]">
                      <span className="w-20 shrink-0"><SeverityBadge severity={severity} /></span>
                      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                        <div className={cn('h-full rounded-full', BAND_BAR[severity])} style={{ width: `${pct}%` }} />
                      </div>
                      <span className="tabular w-16 shrink-0 text-right font-mono text-muted-foreground">
                        {count} <span className="text-subtle">({pct}%)</span>
                      </span>
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">Risk priority bands</CardTitle>
              <CardDescription>Open findings and chains grouped by heuristic risk score band.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2.5">
              {riskTotal === 0 ? (
                <p className="text-[13px] text-muted-foreground">No current risk assessments.</p>
              ) : (
                RISK_BANDS.map((band) => {
                  const count = summary?.riskDistribution[band] ?? 0;
                  const pct = riskTotal > 0 ? Math.round((count / riskTotal) * 100) : 0;
                  return (
                    <div key={band} className="flex items-center gap-3 text-[12px]">
                      <span className="w-20 shrink-0">
                        <Badge variant={bandBadgeVariant(band)}>{titleCase(band)}</Badge>
                      </span>
                      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                        <div className={cn('h-full rounded-full', BAND_BAR[band])} style={{ width: `${pct}%` }} />
                      </div>
                      <span className="tabular w-16 shrink-0 text-right font-mono text-muted-foreground">
                        {count} <span className="text-subtle">({pct}%)</span>
                      </span>
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>
        </div>
      </section>

      {/* Coverage */}
      <section aria-labelledby="report-coverage" className="flex flex-col gap-3">
        <h3 id="report-coverage" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Scan and import coverage</h3>
        <Card>
          {coverage.length === 0 ? (
            <CardContent className="text-[13px] text-muted-foreground">No scan or import runs are stored for this workspace.</CardContent>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-coverage">
                <thead>
                  <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                    <th scope="col" className="border-b border-border px-4 py-2.5 font-medium">Engine</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Source file</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Status</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Coverage</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 text-right font-medium">Findings</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Started</th>
                  </tr>
                </thead>
                <tbody>
                  {coverage.map((entry) => {
                    const complete = coverageComplete(entry.coverage);
                    const note = coverageNote(entry.coverage);
                    const hasProblems = entry.warnings.length > 0 || entry.errors.length > 0;
                    return (
                      <tr key={entry.scanId} className="align-top hover:bg-surface-2/40">
                        <td className="border-b border-border/70 px-4 py-2.5">
                          <Badge variant="outline">{ENGINE_LABEL[entry.engine] ?? entry.engine}</Badge>
                        </td>
                        <td className="border-b border-border/70 px-2 py-2.5">
                          <span className="block font-mono text-[11px] text-foreground">{entry.sourceFile ?? '—'}</span>
                          {entry.assetName ? <span className="block text-[11px] text-subtle">{entry.assetName}</span> : null}
                        </td>
                        <td className="border-b border-border/70 px-2 py-2.5">
                          <Badge
                            variant={
                              entry.status === 'completed' ? 'success' : entry.status === 'failed' ? 'danger' : entry.status === 'running' || entry.status === 'queued' ? 'info' : 'warning'
                            }
                          >
                            {titleCase(entry.status)}
                          </Badge>
                        </td>
                        <td className="max-w-[320px] border-b border-border/70 px-2 py-2.5">
                          <span
                            className={cn(
                              'font-medium',
                              complete === false || entry.status === 'failed' || entry.status === 'partial' || entry.status === 'cancelled'
                                ? 'text-[#ffc56b]'
                                : 'text-[#6fe3ab]',
                            )}
                          >
                            {complete === false || (complete === null && entry.status !== 'completed') ? 'Incomplete or not proven' : complete ? 'Complete' : 'Not reported'}
                          </span>
                          {note ? <span className="mt-0.5 block text-[11px] text-muted-foreground">{note}</span> : null}
                          {entry.errors.length > 0 ? (
                            <span className="mt-1 block text-[11px] text-[#ff9a9d]">Errors: {entry.errors.join('; ')}</span>
                          ) : null}
                          {entry.warnings.length > 0 ? (
                            <span className="mt-1 block text-[11px] text-[#ffc56b]">Warnings: {entry.warnings.join('; ')}</span>
                          ) : null}
                          {!hasProblems && !note && complete === null ? (
                            <span className="mt-0.5 block text-[11px] text-subtle">The engine did not report coverage details.</span>
                          ) : null}
                        </td>
                        <td className="tabular border-b border-border/70 px-2 py-2.5 text-right font-mono text-foreground">{entry.findingsProduced}</td>
                        <td className="border-b border-border/70 px-2 py-2.5 text-[11px] text-muted-foreground">{formatDateTime(entry.createdAt)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </section>

      {/* ATTACKMAP infrastructure model */}
      {infrastructure ? (
        <section aria-labelledby="report-infrastructure" className="flex flex-col gap-3">
          <h3 id="report-infrastructure" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
            <GitBranch className="size-3.5" aria-hidden="true" /> Infrastructure model (ATTACKMAP)
          </h3>
          <Card>
            <CardContent className="flex flex-col gap-4 p-4 text-[12px]" data-testid="report-infrastructure">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                <ReportStat label="Assets" value={infrastructure.counts.assets} hint={`${infrastructure.counts.internetExposedAssets} internet-exposed`} />
                <ReportStat label="Services" value={infrastructure.counts.services} hint={`${infrastructure.counts.internetExposedServices} internet-exposed`} />
                <ReportStat label="Relationships" value={infrastructure.counts.relationships} hint="Explicit modeled edges" />
                <ReportStat label="Imports" value={infrastructure.coverage.imports} hint={infrastructure.coverage.latestStatus ? `Latest: ${infrastructure.coverage.latestStatus}` : 'No import yet'} />
                <ReportStat label="Potential paths" value={infrastructure.pathSummary.total} hint={`${infrastructure.pathRulesVersion}`} />
                <ReportStat label="Highest path score" value={infrastructure.pathSummary.highestScore ?? '—'} hint="Heuristic priority, not probability" />
              </div>
              <p className="leading-relaxed text-muted-foreground">{infrastructure.disclaimer}</p>
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="rounded-md border border-border p-3">
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Latest import coverage</p>
                  {infrastructure.coverage.imports === 0 ? (
                    <p className="text-muted-foreground">No infrastructure model has been imported.</p>
                  ) : (
                    <ul className="flex flex-col gap-1 text-muted-foreground">
                      <li>Status: <span className="text-foreground">{titleCase(infrastructure.coverage.latestStatus ?? 'unknown')}</span> · {infrastructure.coverage.complete === true ? 'complete' : infrastructure.coverage.complete === false ? 'partial or incomplete' : 'coverage not reported'}</li>
                      <li>File: <span className="break-all font-mono text-[11px] text-foreground">{infrastructure.coverage.fileName ?? '—'}</span></li>
                      {infrastructure.coverage.fileHash ? <li>SHA-256: <span className="break-all font-mono text-[10px] text-foreground">{infrastructure.coverage.fileHash}</span></li> : null}
                      <li>Imported: {formatDateTime(infrastructure.coverage.latestImportAt)}</li>
                      <li>Skipped relationships: {infrastructure.coverage.skippedRelationships} · unresolved references: {infrastructure.coverage.unresolvedReferences.length} · paths truncated: {infrastructure.coverage.pathsTruncated ? 'yes' : 'no'}</li>
                      {infrastructure.coverage.unresolvedReferences.length > 0 ? (
                        <li className="text-[#ffc56b]">Unresolved: <span className="break-all font-mono text-[11px]">{infrastructure.coverage.unresolvedReferences.join(', ')}</span></li>
                      ) : null}
                      {infrastructure.coverage.note ? <li className="text-[#ffc56b]">{infrastructure.coverage.note}</li> : null}
                    </ul>
                  )}
                </div>
                <div className="rounded-md border border-border p-3">
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Relationships by type</p>
                  {Object.keys(infrastructure.counts.relationshipsByType).length === 0 ? (
                    <p className="text-muted-foreground">No relationships are stored.</p>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {Object.entries(infrastructure.counts.relationshipsByType).map(([type, count]) => (
                        <Badge key={type} variant="outline"><span className="font-mono">{type}</span> <span className="tabular">{count}</span></Badge>
                      ))}
                    </div>
                  )}
                  {infrastructure.pathSummary.truncated ? <p className="mt-2 text-[11px] text-[#ffc56b]">Path enumeration hit a bounded search limit; the path list is not exhaustive.</p> : null}
                </div>
              </div>
              {infrastructure.assets.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[720px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-infra-assets">
                    <thead>
                      <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                        <th scope="col" className="border-b border-border px-3 py-2 font-medium">External id</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Name</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Type</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Environment</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Criticality</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Internet exposed</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Source</th>
                      </tr>
                    </thead>
                    <tbody>
                      {infrastructure.assets.slice(0, 25).map((asset) => (
                        <tr key={asset.assetId} className="hover:bg-surface-2/40">
                          <td className="border-b border-border/70 px-3 py-2 font-mono text-[11px]">{asset.externalId}</td>
                          <td className="border-b border-border/70 px-2 py-2 text-foreground">{asset.name}</td>
                          <td className="border-b border-border/70 px-2 py-2">{asset.type}</td>
                          <td className="border-b border-border/70 px-2 py-2">{asset.environment ?? '—'}</td>
                          <td className="border-b border-border/70 px-2 py-2">{asset.criticality}</td>
                          <td className="border-b border-border/70 px-2 py-2">{asset.effectiveInternetExposed ? 'Yes' : asset.internetExposed === false ? 'No' : 'Not supplied'}</td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[10px] text-subtle">{asset.sourceFile ?? '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {infrastructure.assets.length > 25 ? <p className="mt-2 text-[11px] text-subtle">Showing 25 of {infrastructure.assets.length} assets. The exports contain every entry.</p> : null}
                </div>
              ) : null}
              {infrastructure.services.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[640px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-infra-services">
                    <thead>
                      <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                        <th scope="col" className="border-b border-border px-3 py-2 font-medium">Service</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Type</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Host</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Port / protocol</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Exposure</th>
                      </tr>
                    </thead>
                    <tbody>
                      {infrastructure.services.slice(0, 25).map((service) => (
                        <tr key={service.id} className="hover:bg-surface-2/40">
                          <td className="border-b border-border/70 px-3 py-2"><span className="block text-foreground">{service.name}</span><span className="block font-mono text-[10px] text-subtle">{service.externalId}</span></td>
                          <td className="border-b border-border/70 px-2 py-2">{service.serviceType}</td>
                          <td className="border-b border-border/70 px-2 py-2">{service.hostAssetName ?? service.hostAssetId}</td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px]">{service.port ?? '—'}{service.protocol ? `/${service.protocol}` : ''}</td>
                          <td className="border-b border-border/70 px-2 py-2">{service.exposure ?? 'Not supplied'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {infrastructure.services.length > 25 ? <p className="mt-2 text-[11px] text-subtle">Showing 25 of {infrastructure.services.length} services. The exports contain every entry.</p> : null}
                </div>
              ) : null}
            </CardContent>
          </Card>
        </section>
      ) : null}

      {/* GHOSTPRINT digital exposure */}
      {ghostprint ? (
        <section aria-labelledby="report-ghostprint-heading" className="flex flex-col gap-3">
          <h3 id="report-ghostprint-heading" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
            <FileText className="size-3.5" aria-hidden="true" /> Digital exposure (GHOSTPRINT)
          </h3>
          <Card>
            <CardContent className="flex flex-col gap-4 p-4 text-[12px]" data-testid="report-ghostprint">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                <ReportStat label="Observations" value={ghostprint.counts.observations} hint={`${ghostprint.counts.domains} domain(s)`} />
                <ReportStat label="Open findings" value={ghostprint.counts.findingsOpen} hint={`Ruleset ${ghostprint.rulesVersion}`} />
                <ReportStat label="Imports" value={ghostprint.coverage.imports} hint={ghostprint.coverage.latestStatus ? `Latest: ${ghostprint.coverage.latestStatus}` : 'No import yet'} />
                <ReportStat label="Auto-resolved" value={ghostprint.counts.autoResolvedFindings} hint="Stale findings kept as history" />
                <ReportStat label="Coverage" value={ghostprint.coverage.complete === true ? 'Complete' : ghostprint.coverage.complete === false ? 'Partial' : 'Not reported'} hint={ghostprint.coverage.complete === false ? `${ghostprint.coverage.gaps.length} gap(s)` : 'Supplied observations only'} />
                <ReportStat label="Reference date" value={ghostprint.coverage.referenceDate ? formatDateTime(ghostprint.coverage.referenceDate).split(',')[0] ?? '—' : '—'} hint={ghostprint.coverage.fileName ?? 'No file'} />
              </div>
              <p className="leading-relaxed text-muted-foreground">{ghostprint.disclaimer}</p>
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="rounded-md border border-border p-3">
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Import coverage and uncertainty</p>
                  {ghostprint.coverage.imports === 0 ? (
                    <p className="text-muted-foreground">No exposure observations have been imported.</p>
                  ) : (
                    <ul className="flex flex-col gap-1 text-muted-foreground">
                      <li>Status: <span className="text-foreground">{titleCase(ghostprint.coverage.latestStatus ?? 'unknown')}</span> · {ghostprint.coverage.complete === true ? 'complete' : ghostprint.coverage.complete === false ? 'partial or incomplete' : 'coverage not reported'}</li>
                      {ghostprint.coverage.mode ? (
                        <li>
                          Coverage mode:{' '}
                          <span className="text-foreground">
                            {ghostprint.coverage.mode === 'snapshot' ? 'authoritative snapshot' : ghostprint.coverage.mode === 'partial' ? 'partial snapshot' : 'incremental observations'}
                          </span>
                          {ghostprint.coverage.fullOrganization
                            ? ' (whole organization)'
                            : ` · assessed categories [${(ghostprint.coverage.categories ?? []).join(', ') || 'none'}] · assessed domains [${(ghostprint.coverage.domains ?? []).join(', ') || 'none'}]`}
                        </li>
                      ) : null}
                      {typeof ghostprint.counts.unassessedFindings === 'number' && ghostprint.counts.unassessedFindings > 0 ? (
                        <li className="text-[#ffc56b]">
                          Unassessed findings kept from earlier imports (outside the latest assessed coverage): {ghostprint.counts.unassessedFindings}
                        </li>
                      ) : null}
                      <li>File: <span className="break-all font-mono text-[11px] text-foreground">{ghostprint.coverage.fileName ?? '—'}</span></li>
                      {ghostprint.coverage.fileHash ? <li>SHA-256: <span className="break-all font-mono text-[10px] text-foreground">{ghostprint.coverage.fileHash}</span></li> : null}
                      <li>Latest import: {formatDateTime(ghostprint.coverage.latestImportAt)}</li>
                      <li>Reference date: {ghostprint.coverage.referenceDate ? formatDateTime(ghostprint.coverage.referenceDate) : 'not supplied'}</li>
                      {ghostprint.coverage.note ? <li className={ghostprint.coverage.complete === false ? 'text-[#ffc56b]' : ''}>{ghostprint.coverage.note}</li> : null}
                      {ghostprint.coverage.gaps.length > 0 ? (
                        <li className="text-[#ffc56b]">
                          Gaps (not proof of absence): {ghostprint.coverage.gaps.slice(0, 8).join('; ')}
                          {ghostprint.coverage.gaps.length > 8 ? ` (+${ghostprint.coverage.gaps.length - 8} more)` : ''}
                        </li>
                      ) : null}
                    </ul>
                  )}
                </div>
                <div className="rounded-md border border-border p-3">
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Findings by rule and severity</p>
                  {ghostprint.findings.length === 0 ? (
                    <p className="text-muted-foreground">No GHOSTPRINT findings are stored.</p>
                  ) : (
                    <div className="flex flex-col gap-2 text-muted-foreground">
                      <div className="flex flex-wrap gap-1.5">
                        {Object.entries(ghostprint.counts.findingsBySeverity).map(([severity, count]) => (
                          <Badge key={severity} variant="outline">{titleCase(severity)} <span className="tabular font-mono">{count}</span></Badge>
                        ))}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {ghostprint.domains.map((entry) => (
                          <Badge key={entry.domain} variant="secondary">
                            <span className="font-mono text-[10px]">{entry.domain}</span> <span className="tabular">{entry.observations} obs · {entry.openFindings} open</span>
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
              {ghostprint.findings.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[820px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-ghostprint-findings">
                    <thead>
                      <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                        <th scope="col" className="border-b border-border px-3 py-2 font-medium">Rule</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Finding</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Domain</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Severity</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Verification</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Observation status</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">First / last observed</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Limitations</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ghostprint.findings.slice(0, 40).map((entry) => (
                        <tr key={entry.findingId} className="align-top hover:bg-surface-2/40">
                          <td className="border-b border-border/70 px-3 py-2 font-mono text-[11px] text-foreground">{entry.ruleCode}</td>
                          <td className="max-w-[280px] border-b border-border/70 px-2 py-2">
                            <span className="block text-foreground">{entry.title}</span>
                            <span className="block text-[11px] text-subtle">
                              {titleCase(entry.status)} · confidence {Math.round(entry.confidence * 100)}%{entry.autoResolved ? ' · auto-resolved historical record' : ''}
                            </span>
                            {entry.autoResolved && entry.staleReason ? <span className="mt-1 block text-[11px] text-muted-foreground">{entry.staleReason}</span> : null}
                            {entry.recommendation ? <span className="mt-1 block text-[11px] text-muted-foreground">Action: {entry.recommendation}</span> : null}
                          </td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px]">{entry.domain}</td>
                          <td className="border-b border-border/70 px-2 py-2"><SeverityBadge severity={entry.severity as never} /></td>
                          <td className="border-b border-border/70 px-2 py-2"><VerificationBadge status={entry.verification as never} /></td>
                          <td className="border-b border-border/70 px-2 py-2">{titleCase(entry.observationStatus)}</td>
                          <td className="border-b border-border/70 px-2 py-2 text-[11px] text-muted-foreground">
                            {entry.firstObservedAt ? formatDateTime(entry.firstObservedAt) : '—'}
                            <br />
                            {entry.lastObservedAt ? formatDateTime(entry.lastObservedAt) : '—'}
                          </td>
                          <td className="max-w-[260px] border-b border-border/70 px-2 py-2 text-[11px] text-muted-foreground">{entry.limitations[0] ?? '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {ghostprint.findings.length > 40 ? <p className="mt-2 text-[11px] text-subtle">Showing 40 of {ghostprint.findings.length} findings. The exports contain every entry.</p> : null}
                </div>
              ) : null}
              {ghostprint.observations.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[820px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-ghostprint-observations">
                    <thead>
                      <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                        <th scope="col" className="border-b border-border px-3 py-2 font-medium">Record type</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Domain</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Observed evidence (masked)</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Source</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Method</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Observed at</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Confidence</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Finding</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ghostprint.observations.slice(0, 25).map((obs, index) => (
                        <tr key={`${obs.recordType}-${obs.domain}-${index}`} className="align-top hover:bg-surface-2/40">
                          <td className="border-b border-border/70 px-3 py-2"><span className="block text-foreground">{titleCase(obs.recordType)}</span><span className="block text-[10px] text-subtle">{titleCase(obs.category)}</span></td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px]">{obs.domain}</td>
                          <td className="max-w-[360px] border-b border-border/70 px-2 py-2 text-muted-foreground">
                            <span className="block text-foreground">{obs.description}</span>
                            <span className="block text-[11px]">{obs.evidence}</span>
                          </td>
                          <td className="border-b border-border/70 px-2 py-2 text-[11px] text-muted-foreground">{obs.source}</td>
                          <td className="border-b border-border/70 px-2 py-2 text-[11px]">{titleCase(obs.collectionMethod)}</td>
                          <td className="border-b border-border/70 px-2 py-2 text-[11px] text-muted-foreground">{formatDateTime(obs.observedAt)}</td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px]">{obs.confidence === null ? '—' : `${Math.round(obs.confidence * 100)}%`}</td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[10px] text-subtle">{obs.findingId ? 'linked' : 'no finding (gap)'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {ghostprint.observations.length > 25 ? <p className="mt-2 text-[11px] text-subtle">Showing 25 of {ghostprint.observations.length} stored observations. The exports contain every entry.</p> : null}
                </div>
              ) : null}
            </CardContent>
          </Card>
        </section>
      ) : null}

      {/* Top exposures */}
      <section aria-labelledby="report-priorities" className="flex flex-col gap-3">
        <h3 id="report-priorities" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Highest-priority exposures</h3>
        <Card>
          {priorities.length === 0 ? (
            <CardContent className="text-[13px] text-muted-foreground">No open exposures are stored.</CardContent>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-priorities">
                <thead>
                  <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                    <th scope="col" className="border-b border-border px-4 py-2.5 font-medium">#</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Exposure</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Engine</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Type</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Verification</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 text-right font-medium">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {priorities.map((entry) => (
                    <tr key={`${entry.subjectType}-${entry.subjectId}`} className="align-top hover:bg-surface-2/40">
                      <td className="tabular border-b border-border/70 px-4 py-2.5 font-mono text-subtle">{entry.rank}</td>
                      <td className="max-w-[360px] border-b border-border/70 px-2 py-2.5">
                        <span className="block font-medium text-foreground">{entry.title}</span>
                        <span className="block font-mono text-[10px] text-subtle">{entry.subjectId}</span>
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5">
                        {entry.engine ? <Badge variant="outline">{ENGINE_LABEL[entry.engine] ?? entry.engine}</Badge> : <span className="text-subtle">—</span>}
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5">
                        <Badge variant="secondary">{entry.subjectType === 'finding' ? 'Finding' : 'Chain'}</Badge>
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <VerificationBadge status={entry.verification as never} />
                          {entry.status ? <Badge variant="outline">{titleCase(entry.status)}</Badge> : null}
                        </span>
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5 text-right">
                        <span className="tabular font-mono text-base font-semibold text-foreground">{entry.score}</span>
                        <Badge variant={bandBadgeVariant(entry.riskBand)} className="ml-2">
                          {titleCase(entry.riskBand)}
                        </Badge>
                        <span className="mt-0.5 block text-[10px] text-subtle">confidence {Math.round(entry.confidence * 100)}%</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </section>

      {/* Potential attack paths */}
      {attackPaths.length > 0 || infrastructure ? (
        <section aria-labelledby="report-paths" className="flex flex-col gap-3">
          <h3 id="report-paths" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
            <GitBranch className="size-3.5" aria-hidden="true" /> Potential attack paths (modeled, not incidents)
          </h3>
          <Card>
            <CardContent className="flex flex-col gap-4 p-4 text-[12px]" data-testid="report-attack-paths">
              {attackPaths.length === 0 ? (
                <p className="text-muted-foreground">No potential attack paths are stored. A missing path is not proof that no attack path exists.</p>
              ) : (
                <ul className="flex flex-col gap-3">
                  {attackPaths.map((path) => (
                    <li key={path.pathId} className="rounded-md border border-border p-3">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <span className="block font-medium text-foreground">{path.title}</span>
                          <span className="block font-mono text-[10px] text-subtle">{path.pathId} · {titleCase(path.pathType)}</span>
                        </div>
                        <span className="flex flex-wrap items-center gap-1.5">
                          <Badge variant={path.status === 'potential' ? 'info' : 'warning'}>{path.status === 'potential' ? 'Potential' : 'Incomplete'}</Badge>
                          <VerificationBadge status={path.verification as never} />
                          <Badge variant={bandBadgeVariant(path.riskBand)}>risk {path.riskScore} · {titleCase(path.riskBand)}</Badge>
                        </span>
                      </div>
                      <p className="mt-1.5 text-muted-foreground">
                        Entry <span className="text-foreground">{path.entry.label}</span> → destination <span className="text-foreground">{path.destination.label}</span> · {path.pathLength} step(s) · confidence {Math.round(path.confidence * 100)}%
                      </p>
                      <ol className="mt-2 flex flex-col gap-1 text-muted-foreground">
                        {path.edges.map((edge, index) => (
                          <li key={`${path.pathId}-${index}`} className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[10px] text-subtle">{index + 1}.</span>
                            <span className="text-foreground">{edge.fromLabel}</span>
                            <span className="font-mono text-[11px] text-info">{edge.type}</span>
                            <span className="text-foreground">{edge.toLabel}</span>
                            <span className="text-[10px] text-subtle">· {titleCase(edge.verification)} · {edge.provenance}</span>
                          </li>
                        ))}
                      </ol>
                      {path.supportingFindings.length > 0 ? (
                        <p className="mt-2 text-muted-foreground">
                          Supporting findings:{' '}
                          {path.supportingFindings.map((support) => `${support.engine.toUpperCase()} [${support.severity}] ${support.title}`).join('; ')}
                        </p>
                      ) : null}
                      {path.missingConditions.length > 0 ? <p className="mt-1.5 text-[#ffc56b]">Missing conditions: {path.missingConditions.join('; ')}</p> : null}
                      {path.assumptions.length > 0 ? <p className="mt-1.5 text-muted-foreground">Assumptions: {path.assumptions.join('; ')}</p> : null}
                      <p className="mt-1.5 text-muted-foreground">Why it ranks here: {path.riskExplanation}</p>
                      {path.remediation.length > 0 ? (
                        <p className="mt-1.5 text-muted-foreground">Defensive options: {path.remediation.map((action) => `${action.label}`).join('; ')}</p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
              {simOptions.length > 0 ? (
                <div className="flex flex-col gap-2 rounded-md border border-dashed border-border-strong bg-surface-2/40 p-3">
                  <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Optional remediation simulation</p>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <select
                      aria-label="Simulation action"
                      value={simAction}
                      onChange={(event) => setSimAction(event.target.value)}
                      className="h-8 min-w-0 flex-1 rounded-md border border-border bg-card px-2 text-[12px] text-foreground"
                    >
                      <option value="">Select a defensive action…</option>
                      {simOptions.map(([value, label]) => (
                        <option key={value} value={value}>{label}</option>
                      ))}
                    </select>
                    <Button size="sm" variant="secondary" onClick={() => void runSimulation()} disabled={!simAction || simBusy}>
                      <Sparkles aria-hidden="true" />
                      {simBusy ? 'Simulating…' : 'Run read-only simulation'}
                    </Button>
                  </div>
                  <p className="text-[11px] text-muted-foreground">Simulation only: stored findings, model relationships and assessments are not modified. The result is added to this report and labeled.</p>
                  {simError ? <Alert variant="danger" title="Simulation failed">{simError}</Alert> : null}
                </div>
              ) : null}
            </CardContent>
          </Card>
        </section>
      ) : null}

      {/* Simulation */}
      {simulation ? (
        <section aria-labelledby="report-simulation" className="flex flex-col gap-3">
          <h3 id="report-simulation" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
            <Sparkles className="size-3.5" aria-hidden="true" /> Remediation simulation (what-if, simulated)
          </h3>
          <Card>
            <CardContent className="flex flex-col gap-3 p-4 text-[12px]" data-testid="report-simulation">
              <Alert variant="warning" title="Simulation only — stored data is unchanged">
                {simulation.note}
              </Alert>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <ReportStat label="Action" value={simulation.action.label} hint={simulation.action.action} />
                <ReportStat label="Paths before" value={simulation.beforeCount} hint="In the stored model" />
                <ReportStat label="Paths after" value={simulation.afterCount} hint={`${simulation.eliminated.length} eliminated`} />
                <ReportStat label="Newly added paths" value={simulation.addedCount} hint="Actions never add paths" />
              </div>
              {simulation.scoreChanges.length > 0 ? (
                <div>
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Risk score changes for remaining paths</p>
                  <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
                    {simulation.scoreChanges.map((change) => (
                      <li key={change.pathId} className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5">
                        <span className="min-w-0 text-muted-foreground">{change.title}</span>
                        <span className="tabular font-mono text-foreground">{change.beforeScore} → {change.afterScore} <span className={change.delta < 0 ? 'text-[#6fe3ab]' : 'text-muted-foreground'}>({change.delta > 0 ? '+' : ''}{change.delta})</span></span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {simulation.eliminated.length > 0 ? (
                <div>
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Paths eliminated by this action ({simulation.eliminated.length})</p>
                  <ul className="flex list-disc flex-col gap-1 pl-5 text-muted-foreground">
                    {simulation.eliminated.map((path) => (
                      <li key={path.pathId}>{path.title}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className="text-muted-foreground">No path would be eliminated by this action.</p>
              )}
              {simulation.unresolvedFindings.length > 0 ? (
                <div>
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Findings that remain unresolved ({simulation.unresolvedFindings.length})</p>
                  <ul className="flex list-disc flex-col gap-1 pl-5 text-muted-foreground">
                    {simulation.unresolvedFindings.slice(0, 10).map((item) => (
                      <li key={item.findingId}><span className="text-foreground">[{item.engine.toUpperCase()} · {item.severity}] {item.title}</span> — {item.reason}</li>
                    ))}
                  </ul>
                  {simulation.unresolvedFindings.length > 10 ? <p className="mt-1 text-[11px] text-subtle">Showing 10 of {simulation.unresolvedFindings.length}; exports contain every entry.</p> : null}
                </div>
              ) : null}
              {simulation.assumptions.length > 0 ? (
                <div>
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Simulation assumptions</p>
                  <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
                    {simulation.assumptions.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </CardContent>
          </Card>
        </section>
      ) : null}

      {/* Affected assets */}
      <section aria-labelledby="report-assets" className="flex flex-col gap-3">
        <h3 id="report-assets" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Affected assets</h3>
        <Card>
          {assets.length === 0 ? (
            <CardContent className="flex items-center gap-2 text-[13px] text-muted-foreground">
              <Building2 className="size-4 text-subtle" aria-hidden="true" />
              No assets are tracked in this workspace.
            </CardContent>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-assets">
                <thead>
                  <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                    <th scope="col" className="border-b border-border px-4 py-2.5 font-medium">Asset</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Criticality</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Context</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 text-right font-medium">Risk score</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 text-right font-medium">Open findings</th>
                    <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Engines</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((asset) => (
                    <tr key={asset.assetId} className="align-top hover:bg-surface-2/40">
                      <td className="border-b border-border/70 px-4 py-2.5">
                        <span className="block font-medium text-foreground">{asset.name}</span>
                        <span className="block font-mono text-[10px] text-subtle">{asset.assetId}</span>
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5">
                        <span className="block text-foreground">{titleCase(asset.criticality)}</span>
                        <span className="block text-[11px] text-subtle">{titleCase(asset.type)}</span>
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5">
                        <span className="flex flex-wrap gap-1">
                          {asset.context?.internetExposed ? <Badge variant="warning">Internet exposed</Badge> : null}
                          {asset.context?.privileged ? <Badge variant="danger">Privileged</Badge> : null}
                          {!asset.context?.internetExposed && !asset.context?.privileged ? <span className="text-subtle">No context flags</span> : null}
                        </span>
                        {asset.context?.businessImpact ? <span className="mt-1 block text-[11px] text-muted-foreground">{asset.context.businessImpact}</span> : null}
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5 text-right">
                        <span className="tabular font-mono text-base font-semibold text-foreground">{asset.score ?? '—'}</span>
                        {asset.riskBand ? <Badge variant={bandBadgeVariant(asset.riskBand)} className="ml-2">{titleCase(asset.riskBand)}</Badge> : null}
                        {asset.previousScore !== null ? (
                          <span className="tabular mt-0.5 block text-[10px] text-subtle">
                            previous {asset.previousScore} ({asset.score !== null ? `${asset.score - asset.previousScore > 0 ? '+' : ''}${asset.score - asset.previousScore}` : '—'})
                          </span>
                        ) : null}
                      </td>
                      <td className="tabular border-b border-border/70 px-2 py-2.5 text-right font-mono text-foreground">
                        {asset.openFindings}
                        <span className="block text-[10px] font-sans text-subtle">{asset.findings.length} total</span>
                      </td>
                      <td className="border-b border-border/70 px-2 py-2.5">
                        {asset.engines.length === 0 ? (
                          <span className="text-subtle">None</span>
                        ) : (
                          <span className="flex flex-wrap gap-1">
                            {asset.engines.map((engine) => (
                              <Badge key={engine} variant="outline">
                                {ENGINE_LABEL[engine] ?? engine}
                              </Badge>
                            ))}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </section>

      {/* Evidence provenance */}
      <section aria-labelledby="report-evidence" className="flex flex-col gap-3">
        <h3 id="report-evidence" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
          Evidence provenance ({evidence.length})
        </h3>
        <Card>
          {evidence.length === 0 ? (
            <CardContent className="text-[13px] text-muted-foreground">No evidence records are stored.</CardContent>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[860px] border-separate border-spacing-0 text-left text-[12px]" data-testid="report-evidence">
                  <thead>
                    <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                      <th scope="col" className="border-b border-border px-4 py-2.5 font-medium">Evidence</th>
                      <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Kind</th>
                      <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Verification</th>
                      <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Provenance</th>
                      <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">SHA-256</th>
                      <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Collected</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evidence.slice(0, 25).map((item) => (
                      <tr key={item.id} className="align-top hover:bg-surface-2/40">
                        <td className="max-w-[300px] border-b border-border/70 px-4 py-2.5">
                          <span className="block font-medium text-foreground">{item.title}</span>
                          <span className="block font-mono text-[10px] text-subtle">{item.id}</span>
                        </td>
                        <td className="border-b border-border/70 px-2 py-2.5">
                          <span className="flex flex-wrap gap-1">
                            <Badge variant="secondary">{titleCase(item.kind)}</Badge>
                            {item.engine ? <Badge variant="outline">{ENGINE_LABEL[item.engine] ?? item.engine}</Badge> : null}
                          </span>
                        </td>
                        <td className="border-b border-border/70 px-2 py-2.5">
                          <VerificationBadge status={item.verification as never} />
                        </td>
                        <td className="max-w-[260px] border-b border-border/70 px-2 py-2.5">
                          <span className="block break-words text-foreground [overflow-wrap:anywhere]">{item.source}</span>
                          {item.sourceRecordId ? <span className="block font-mono text-[10px] text-subtle">{item.sourceRecordId}</span> : null}
                        </td>
                        <td className="border-b border-border/70 px-2 py-2.5 font-mono text-[11px] text-muted-foreground" title={item.contentHash}>
                          {item.contentHash.slice(0, 16)}…
                        </td>
                        <td className="border-b border-border/70 px-2 py-2.5 text-[11px] text-muted-foreground">{formatDateTime(item.collectedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {evidence.length > 25 ? (
                <p className="border-t border-border px-4 py-2.5 text-[11px] text-subtle">
                  Showing 25 of {evidence.length} evidence records. The JSON and Markdown exports contain every record.
                </p>
              ) : null}
            </>
          )}
        </Card>
      </section>

      {/* Remediation */}
      <section aria-labelledby="report-remediation" className="flex flex-col gap-3">
        <h3 id="report-remediation" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
          <Wrench className="size-3.5" aria-hidden="true" /> Remediation recommendations ({remediation.length})
        </h3>
        <Card>
          {remediation.length === 0 ? (
            <CardContent className="text-[13px] text-muted-foreground">No remediation recommendations are stored for open exposures.</CardContent>
          ) : (
            <>
              <ul className="flex flex-col divide-y divide-border">
                {remediation.slice(0, 20).map((item) => (
                  <li key={`${item.subjectType}-${item.subjectId}`} className="flex flex-col gap-1 px-4 py-2.5 text-[12px] sm:flex-row sm:items-start sm:justify-between sm:gap-4">
                    <span className="min-w-0">
                      <span className="block font-medium text-foreground">{item.title}</span>
                      <span className="mt-0.5 block leading-relaxed text-muted-foreground">{item.recommendation}</span>
                    </span>
                    <span className="flex shrink-0 flex-col items-start gap-1 sm:items-end">
                      <Badge variant="secondary">{item.subjectType === 'finding' ? 'Finding' : 'Chain'}</Badge>
                      {item.fixedVersion ? (
                        <span className="font-mono text-[11px] text-[#6fe3ab]">fixed in {item.fixedVersion}</span>
                      ) : null}
                    </span>
                  </li>
                ))}
              </ul>
              {remediation.length > 20 ? (
                <p className="border-t border-border px-4 py-2.5 text-[11px] text-subtle">
                  Showing 20 of {remediation.length} recommendations. The exports contain every entry.
                </p>
              ) : null}
            </>
          )}
        </Card>
      </section>

      {/* Cross-engine intelligence */}
      <section aria-labelledby="report-cross-engine" className="flex flex-col gap-3 print-break-avoid">
        <h3 id="report-cross-engine" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Cross-engine intelligence and exposure narratives</h3>
        <Card>
          <CardContent className="flex flex-col gap-3 p-4 text-[12px]" data-testid="report-narratives">
            <p className="leading-relaxed text-muted-foreground">
              Narratives are generated deterministically from stored findings, shared asset references, exposure chains and live potential ATTACKMAP paths. A
              correlation appears only when stored evidence connects at least two engines. Individual findings keep their own confidence and verification.
            </p>
            {narratives.length === 0 ? (
              <p className="text-muted-foreground">No cross-engine narrative is currently supported by stored evidence. This is not proof that no cross-engine relationship exists.</p>
            ) : (
              <ol className="flex flex-col divide-y divide-border rounded-md border border-border">
                {narratives.slice(0, 6).map((n) => (
                  <li key={n.id} className="flex flex-col gap-1 px-3 py-2.5">
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[10px] text-subtle">#{n.rank}</span>
                      {n.engines.map((engine) => <Badge key={engine} variant="secondary">{titleCase(engine)}</Badge>)}
                      <Badge variant="outline">{titleCase(n.verification)}</Badge>
                      <span className="ml-auto font-mono text-[10px] text-subtle">priority {n.score} · confidence {Math.round(n.confidence * 100)}%</span>
                    </span>
                    <span className="font-medium text-foreground">{n.title}</span>
                    <span className="leading-relaxed text-muted-foreground">{n.summary}</span>
                  </li>
                ))}
              </ol>
            )}
            <p className="text-[11px] leading-relaxed text-subtle">
              Potential paths and chains are not confirmed attacks. Inferred correlations are not verified relationships and do not assert compromise or attacker control.
            </p>
          </CardContent>
        </Card>
      </section>

      {/* Methodology */}
      <section aria-labelledby="report-methodology" className="flex flex-col gap-3">
        <h3 id="report-methodology" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
          <ShieldAlert className="size-3.5" aria-hidden="true" /> Risk scoring methodology and algorithm version
        </h3>
        <Card>
          {methodology ? (
            <CardContent className="flex flex-col gap-4 text-[12px]">
              <div className="flex flex-col gap-1">
                <p className="text-foreground">
                  Algorithm version: <span className="font-mono font-semibold">{methodology.algorithmVersion ?? 'unknown'}</span>
                </p>
                <p className="leading-relaxed text-muted-foreground">{methodology.summary}</p>
              </div>
              <div className="grid gap-4 lg:grid-cols-2">
                <div>
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Risk bands</p>
                  <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
                    {methodology.riskBands.map((band) => (
                      <li key={band.band} className="flex items-center justify-between gap-2 px-3 py-1.5">
                        <Badge variant={bandBadgeVariant(band.band)}>{titleCase(band.band)}</Badge>
                        <span className="tabular font-mono text-muted-foreground">score ≥ {band.min}</span>
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Weights and multipliers</p>
                  <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
                    {methodology.weights.map((weight) => (
                      <li key={weight.code} className="flex items-start justify-between gap-3 px-3 py-1.5">
                        <span className="min-w-0">
                          <span className="block text-foreground">{weight.label}</span>
                          <span className="block font-mono text-[10px] text-subtle">{weight.code}</span>
                        </span>
                        <span className="tabular shrink-0 font-mono text-muted-foreground">{weight.value}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
              {methodology.notes.length > 0 ? (
                <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
                  {methodology.notes.map((note) => (
                    <li key={note}>{note}</li>
                  ))}
                </ul>
              ) : null}
            </CardContent>
          ) : (
            <CardContent className="text-[13px] text-muted-foreground">No methodology block is stored in this report.</CardContent>
          )}
        </Card>
      </section>

      {/* Limitations */}
      <section aria-labelledby="report-limitations" className="flex flex-col gap-3">
        <h3 id="report-limitations" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
          <AlertTriangle className="size-3.5" aria-hidden="true" /> Known limitations
        </h3>
        <Card>
          <CardContent>
            {report.limitations.length === 0 ? (
              <p className="text-[13px] text-muted-foreground">No limitations were recorded for this report.</p>
            ) : (
              <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted-foreground" data-testid="report-limitations">
                {report.limitations.map((limitation) => (
                  <li key={limitation}>{limitation}</li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </section>

      <div className="flex flex-wrap items-center justify-center gap-2">
        <Button size="sm" variant="ghost" onClick={() => void exportReport('json')} disabled={exporting !== null}>
          <Download aria-hidden="true" />
          Export JSON
        </Button>
        <Button size="sm" variant="ghost" onClick={() => void exportReport('markdown')} disabled={exporting !== null}>
          <Download aria-hidden="true" />
          Export Markdown
        </Button>
        {exporting ? (
          <span className="inline-flex items-center gap-1.5 text-[11px] text-subtle">
            <Spinner /> Preparing export…
          </span>
        ) : null}
      </div>
    </div>
  );
}

function ReportStat({
  label,
  value,
  hint,
  tone = 'neutral',
}: {
  label: string;
  value: number | string;
  hint: string;
  tone?: 'neutral' | 'warning' | 'success' | 'info';
}) {
  return (
    <Card className="h-full">
      <CardContent className="flex flex-col gap-1.5 p-4">
        <span className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</span>
        <span
          className={cn(
            'tabular font-mono text-2xl font-semibold leading-none',
            tone === 'warning' ? 'text-[#ffc56b]' : tone === 'success' ? 'text-[#6fe3ab]' : tone === 'info' ? 'text-[#7fdcf0]' : 'text-foreground',
          )}
        >
          {value}
        </span>
        <p className="text-[11px] leading-relaxed text-muted-foreground">{hint}</p>
      </CardContent>
    </Card>
  );
}

