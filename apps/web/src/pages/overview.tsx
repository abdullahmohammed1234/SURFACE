import { useCallback, useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  BrainCircuit,
  Database,
  FileUp,
  GitBranch,
  KeyRound,
  Layers,
  PackageSearch,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { EngineDescriptor, EngineId, Severity } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { ScanStatusBadge, ToneIndicator } from '@/components/domain/status-indicator';
import type { Tone } from '@/components/domain/status-indicator';
import { SeverityBadge } from '@/components/domain/severity-badge';
import type { PageId } from '@/components/domain/app-shell';
import { apiFetch, ApiError } from '@/lib/api';
import type { MeResponse, OverviewResponse } from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

interface HealthResponse {
  status: 'ok' | 'degraded';
  service: string;
  version: string;
  environment: string;
  startedAt: string;
  time: string;
  database: { connected: boolean };
}

interface CapabilitiesResponse {
  engines: EngineDescriptor[];
  prioritization: { algorithmVersion: string };
  ai: { provider: string; configured: boolean; explanationMode: string };
}

interface OverviewData {
  health: HealthResponse | null;
  capabilities: CapabilitiesResponse | null;
  me: MeResponse | null;
  overview: OverviewResponse | null;
  latencyMs: number | null;
  healthError: string | null;
  capabilitiesError: string | null;
  overviewError: string | null;
}

const ENGINE_ICON: Record<EngineId, typeof Layers> = {
  vulntrace: Layers,
  ghostprint: ScanSearch,
  privilege: ShieldCheck,
  attackmap: GitBranch,
};

const ENGINE_LABEL: Record<string, string> = { vulntrace: 'VULNTRACE', privilege: 'PRIVILEGE', ghostprint: 'GHOSTPRINT', attackmap: 'ATTACKMAP' };
const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_BAR: Record<Severity, string> = {
  critical: 'bg-[#ff5d63]',
  high: 'bg-[#ff8a5c]',
  medium: 'bg-[#f0b545]',
  low: 'bg-[#5aa9e6]',
  info: 'bg-[#7d8899]',
};

export function OverviewPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async (background = false) => {
    if (!background) setLoading(true);
    const started = performance.now();
    let health: HealthResponse | null = null;
    let healthError: string | null = null;
    try {
      health = await apiFetch<HealthResponse>('/health');
    } catch (error) {
      healthError = error instanceof ApiError ? error.message : 'The API did not respond. Is it running on port 4000?';
    }
    const latencyMs = Math.round(performance.now() - started);

    const [capabilitiesResult, meResult] = await Promise.allSettled([
      apiFetch<CapabilitiesResponse>('/capabilities'),
      apiFetch<MeResponse>('/auth/me'),
    ]);
    const me = meResult.status === 'fulfilled' ? meResult.value : null;

    let overview: OverviewResponse | null = null;
    let overviewError: string | null = null;
    if (me) {
      try {
        overview = await apiFetch<OverviewResponse>('/overview');
      } catch (error) {
        if (!(error instanceof ApiError && error.status === 401)) {
          overviewError = error instanceof ApiError ? error.message : 'Workspace metrics could not be loaded.';
        }
      }
    }

    setData({
      health,
      healthError,
      capabilities: capabilitiesResult.status === 'fulfilled' ? capabilitiesResult.value : null,
      capabilitiesError: capabilitiesResult.status === 'rejected' ? 'Capabilities could not be loaded.' : null,
      me,
      overview,
      overviewError,
      latencyMs,
    });
    setLoading(false);
  }, []);

  useEffect(() => {
    // Initial fetch on mount; load() updates state after the request settles.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  // Refresh metrics when the latest scan is still running.
  const latestStatus = data?.overview?.latestScan?.status;
  useEffect(() => {
    if (latestStatus !== 'queued' && latestStatus !== 'running') return;
    const timer = setTimeout(() => void load(true), 1200);
    return () => clearTimeout(timer);
  }, [latestStatus, load]);

  if (loading && !data) {
    return (
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-3">
          <LoadingState label="Loading overview" rows={3} />
        </Card>
      </div>
    );
  }

  if (!data) return null;
  if (data.healthError && !data.health) {
    return <ErrorState title="SURFACE API is not reachable" message={data.healthError} onRetry={() => void load()} />;
  }

  const apiOnline = data.health?.status === 'ok';
  const apiTone: Tone = apiOnline ? 'success' : 'danger';
  const overview = data.overview;
  const metrics = overview?.metrics;
  const hasData = Boolean(overview && metrics && metrics.scans > 0);
  const severityTotal = overview ? SEVERITY_ORDER.reduce((sum, s) => sum + (overview.severityDistribution[s] ?? 0), 0) : 0;

  return (
    <div className="flex flex-col gap-6">
      {/* Intro panel */}
      <Card className="surface-gradient overflow-hidden">
        <div className="flex flex-col gap-6 p-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex max-w-2xl flex-col gap-2.5">
            <Badge variant="danger" className="w-fit">Unified Attack Surface Intelligence</Badge>
            <h2 className="text-2xl font-semibold leading-tight tracking-[-0.02em] text-foreground">
              One intelligence core for multiple exposure engines.
            </h2>
            <p className="text-sm leading-relaxed text-muted-foreground">
              VULNTRACE checks uploaded npm manifests against OSV.dev, PRIVILEGE evaluates uploaded access snapshots with explicit
              least-privilege rules, ATTACKMAP models bounded potential attack paths from authorized infrastructure imports, and GHOSTPRINT analyzes
              authorized organizational exposure observations. All engines feed the same SURFACE Intelligence Core, which persists evidence,
              relationships, exposure chains and explainable risk assessments for one unified Exposure Center.
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-3">
              <ToneIndicator tone={apiTone} label={apiOnline ? 'API online' : 'API degraded'} />
              {data.me ? (
                <span className="text-xs text-muted-foreground">
                  Workspace: <span className="text-foreground">{data.me.organization.name}</span> · {titleCase(data.me.role)}
                </span>
              ) : (
                <span className="text-xs text-muted-foreground">No workspace session</span>
              )}
            </div>
          </div>
          <div className="flex shrink-0 flex-col gap-2">
            <Button onClick={() => onNavigate('vulntrace')}>
              <FileUp aria-hidden="true" />
              Upload a manifest
            </Button>
            <Button variant="secondary" onClick={() => onNavigate('privilege')}>
              <KeyRound aria-hidden="true" />
              Analyze access snapshot
            </Button>
            <Button variant="secondary" onClick={() => onNavigate('attackmap')}>
              <GitBranch aria-hidden="true" />
              Model potential attack paths
            </Button>
            <Button variant="secondary" onClick={() => onNavigate('ghostprint')}>
              <ScanSearch aria-hidden="true" />
              Analyze digital exposure
            </Button>
            <Button variant="outline" onClick={() => onNavigate('exposure')}>
              <ShieldAlert aria-hidden="true" />
              Open Exposure Center
            </Button>
          </div>
        </div>
      </Card>

      {!apiOnline ? (
        <Alert variant="warning" title="API is running in degraded mode">
          The API answered, but its database check failed. Data endpoints will not work until the database is available.
        </Alert>
      ) : null}

      {/* Workspace exposure overview — real persisted data only */}
      <section aria-labelledby="exposure-heading" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <h3 id="exposure-heading" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
            Workspace exposure · persisted data
          </h3>
          {overview ? (
            <span className="text-[11px] text-subtle">
              {overview.latestAssessmentAt ? `Risk assessed ${formatDateTime(overview.latestAssessmentAt)} · ` : ''}
              model <span className="font-mono">{overview.algorithmVersion}</span>
            </span>
          ) : null}
        </div>

        {data.overviewError ? (
          <Alert variant="danger" title="Workspace metrics could not be loaded">{data.overviewError}</Alert>
        ) : !data.me ? (
          <EmptyState
            icon={<ShieldAlert aria-hidden="true" />}
            title="Sign in to see your exposure overview"
            description="Workspace metrics come only from real scans and stored risk assessments. Sign in or create a workspace in VULNTRACE, then upload a manifest."
            action={
              <Button size="sm" onClick={() => onNavigate('vulntrace')}>
                Open VULNTRACE
                <ArrowRight aria-hidden="true" />
              </Button>
            }
          />
        ) : !hasData ? (
          <EmptyState
            icon={<PackageSearch aria-hidden="true" />}
            title="No scans or imports yet in this workspace"
            description="SURFACE has no persisted data yet, so there are no metrics to show. Upload an npm package-lock.json in VULNTRACE, an access snapshot in PRIVILEGE, an infrastructure model in ATTACKMAP or exposure observations in GHOSTPRINT to run the first real analysis."
            action={
              <Button size="sm" onClick={() => onNavigate('vulntrace')}>
                Upload a manifest
                <ArrowRight aria-hidden="true" />
              </Button>
            }
          />
        ) : (
          <div className="flex flex-col gap-4" data-testid="overview-metrics">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
              <MetricTile
                icon={<ScanSearch aria-hidden="true" />}
                label="Scans &amp; imports"
                value={metrics!.scans}
                hint={
                  overview!.latestScan?.engine === 'privilege'
                    ? `${overview!.latestScan.summary.counts?.users ?? 0} users · ${overview!.latestScan.summary.counts?.roles ?? 0} roles in latest import`
                    : overview!.latestScan?.engine === 'attackmap'
                      ? `${overview!.latestScan.summary.counts?.assets ?? 0} assets · ${overview!.latestScan.summary.counts?.paths ?? 0} potential paths in latest import`
                      : overview!.latestScan?.engine === 'ghostprint'
                        ? `${overview!.latestScan.summary.counts?.observations ?? 0} observations · ${overview!.latestScan.summary.counts?.findings ?? 0} findings in latest import`
                        : `${metrics!.packagesInLatestScan} packages in latest scan`
                }
              />
              <MetricTile icon={<Layers aria-hidden="true" />} label="Packages analyzed" value={metrics!.packagesAnalyzed} hint={`${metrics!.vulnerablePackages} vulnerable package(s)`} />
              <MetricTile
                icon={<ShieldAlert aria-hidden="true" />}
                label="Open findings"
                value={metrics!.findingsOpen}
                hint={`${metrics!.findingsVerified} verified · ${metrics!.findingsInferred} inferred · ${metrics!.findingsResolved} resolved`}
                tone={metrics!.findingsOpen > 0 ? 'warning' : 'success'}
              />
              <MetricTile icon={<GitBranch aria-hidden="true" />} label="Exposure chains" value={metrics!.chains} hint={`${metrics!.assessments} current assessments`} />
              <MetricTile
                icon={<Database aria-hidden="true" />}
                label="Assets"
                value={metrics!.assets}
                hint={
                  metrics!.usersInAccessModel + metrics!.rolesInAccessModel > 0
                    ? `${metrics!.usersInAccessModel} users · ${metrics!.rolesInAccessModel} roles in access model`
                    : 'Tracked in the Intelligence Core'
                }
              />
              <MetricTile
                icon={<ScanSearch aria-hidden="true" />}
                label="Exposure observations"
                value={metrics!.ghostprintObservations ?? 0}
                hint={`${metrics!.ghostprintDomains ?? 0} domain(s) · ${metrics!.ghostprintFindingsOpen ?? 0} open GHOSTPRINT finding(s)`}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] text-subtle">
              <span className="uppercase tracking-[0.08em]">Open findings by engine</span>
              {Object.entries(overview!.openByEngine ?? {}).map(([engine, count]) => (
                <Badge key={engine} variant="outline">
                  {ENGINE_LABEL[engine] ?? engine} <span className="tabular font-mono">{count}</span>
                </Badge>
              ))}
              {Object.keys(overview!.openByEngine ?? {}).length === 0 ? <span>None open</span> : null}
              {Object.keys(overview!.openByCategory ?? {}).length > 0 ? (
                <span className="ml-auto">
                  Categories:{' '}
                  {Object.entries(overview!.openByCategory)
                    .map(([category, count]) => `${titleCase(category)} ${count}`)
                    .join(' · ')}
                </span>
              ) : null}
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,340px)_minmax(0,1fr)]">
              {/* Severity distribution */}
              <Card className="min-w-0">
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm">Severity distribution</CardTitle>
                  <CardDescription>
                    Open findings by advisory severity ({severityTotal} total). Severity is technical; risk priority also uses exposure, confidence and
                    context.
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2.5">
                  {severityTotal === 0 ? (
                    <p className="text-[13px] text-muted-foreground">No open findings. Resolved or dismissed findings are not counted here.</p>
                  ) : (
                    SEVERITY_ORDER.map((severity) => {
                      const count = overview!.severityDistribution[severity] ?? 0;
                      const pct = severityTotal > 0 ? Math.round((count / severityTotal) * 100) : 0;
                      return (
                        <div key={severity} className="flex flex-col gap-1" data-testid={`severity-row-${severity}`}>
                          <div className="flex items-center justify-between text-[12px]">
                            <SeverityBadge severity={severity} />
                            <span className="tabular font-mono text-muted-foreground">
                              {count} <span className="text-subtle">({pct}%)</span>
                            </span>
                          </div>
                          <div className="h-1.5 overflow-hidden rounded-full bg-surface-3">
                            <div className={cn('h-full rounded-full', SEVERITY_BAR[severity])} style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })
                  )}
                </CardContent>
              </Card>

              {/* Highest-priority exposures */}
              <Card className="min-w-0">
                <CardHeader className="flex-row items-start justify-between gap-3 pb-3">
                  <div className="flex min-w-0 flex-1 flex-col gap-1">
                    <CardTitle className="text-sm">Highest-priority exposures</CardTitle>
                    <CardDescription>Top {overview!.topPriorities.length} items ranked by the deterministic risk model.</CardDescription>
                  </div>
                  <Button size="sm" variant="secondary" onClick={() => onNavigate('exposure')}>
                    View all
                    <ArrowRight aria-hidden="true" />
                  </Button>
                </CardHeader>
                <CardContent className="flex flex-col gap-1.5">
                  {overview!.topPriorities.length === 0 ? (
                    <p className="text-[13px] text-muted-foreground">No open exposures to rank.</p>
                  ) : (
                    <ol className="flex flex-col divide-y divide-border">
                      {overview!.topPriorities.map((item) => (
                        <li key={`${item.subjectType}-${item.subjectId}`}>
                          <button
                            type="button"
                            onClick={() => onNavigate('exposure')}
                            className="group flex w-full items-center gap-3 py-2.5 text-left"
                          >
                            <span className="tabular flex size-6 shrink-0 items-center justify-center rounded border border-border-strong bg-surface-2 font-mono text-[11px] font-semibold text-muted-foreground">
                              {item.rank}
                            </span>
                            <span className="flex min-w-0 flex-1 flex-col">
                              <span className="truncate text-[13px] font-medium text-foreground">
                                {item.subjectType === 'finding' ? (item.finding?.title ?? item.subjectId) : (item.chain?.title ?? item.subjectId)}
                              </span>
                              <span className="flex flex-wrap items-center gap-2 text-[11px] text-subtle">
                                <SeverityBadge severity={item.assessment.severity} />
                                {(item.finding ? [item.finding.source.engine] : (item.chain?.engines ?? [])).map((engine) => (
                                  <Badge key={engine} variant="outline">
                                    {ENGINE_LABEL[engine] ?? engine}
                                  </Badge>
                                ))}
                                {item.subjectType === 'exposure_chain' ? <Badge variant="outline">Chain</Badge> : null}
                                <span>confidence {Math.round(item.assessment.confidence * 100)}%</span>
                              </span>
                            </span>
                            <span className="tabular font-mono text-base font-semibold text-foreground">{item.assessment.score}</span>
                            <ArrowRight className="size-3.5 text-subtle transition-transform group-hover:translate-x-0.5 group-hover:text-foreground" aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ol>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Latest scan */}
            {overview!.latestScan ? (
              <Card>
                <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 pb-3">
                  <div className="flex min-w-0 flex-col gap-1">
                    <CardTitle className="text-sm">Latest activity</CardTitle>
                    <CardDescription>
                      <Badge variant="outline" className="mr-1.5 align-middle">
                        {ENGINE_LABEL[overview!.latestScan.engine] ?? overview!.latestScan.engine}
                      </Badge>
                      <span className="font-mono">{String(overview!.latestScan.summary.fileName ?? overview!.latestScan.sourceFile ?? 'manifest')}</span> · started{' '}
                      {formatDateTime(overview!.latestScan.createdAt)}
                      {overview!.latestScan.durationMs !== null ? ` · ${overview!.latestScan.durationMs} ms` : ''}
                    </CardDescription>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <ScanStatusBadge status={overview!.latestScan.status} />
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        onNavigate(
                          overview!.latestScan!.engine === 'privilege'
                            ? 'privilege'
                            : overview!.latestScan!.engine === 'attackmap'
                              ? 'attackmap'
                              : overview!.latestScan!.engine === 'ghostprint'
                                ? 'ghostprint'
                                : 'vulntrace',
                        )
                      }
                    >
                      {overview!.latestScan.engine === 'privilege' || overview!.latestScan.engine === 'attackmap' || overview!.latestScan.engine === 'ghostprint' ? 'Import details' : 'Scan details'}
                      <ArrowRight aria-hidden="true" />
                    </Button>
                  </div>
                </CardHeader>
                <CardContent className="flex flex-col gap-2">
                  {overview!.latestScan.engine === 'ghostprint' ? (
                    <div className="flex flex-wrap gap-x-6 gap-y-1 text-[12px] text-muted-foreground">
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.observations ?? 0}</span> observations
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.domains ?? 0}</span> domains
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.inserted ?? 0}</span> new findings
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.updated ?? 0}</span> updated findings
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.findingsProduced}</span> findings produced
                      </span>
                    </div>
                  ) : overview!.latestScan.engine === 'attackmap' ? (
                    <div className="flex flex-wrap gap-x-6 gap-y-1 text-[12px] text-muted-foreground">
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.assets ?? 0}</span> assets
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.services ?? 0}</span> services
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.relationships ?? 0}</span> modeled relationships
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.paths ?? 0}</span> potential paths
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.findingsProduced}</span> path findings
                      </span>
                    </div>
                  ) : overview!.latestScan.engine === 'privilege' ? (
                    <div className="flex flex-wrap gap-x-6 gap-y-1 text-[12px] text-muted-foreground">
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.users ?? 0}</span> users
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.roles ?? 0}</span> roles
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.permissions ?? 0}</span> permissions
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.summary.counts?.assignments ?? 0}</span> assignments
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.findingsProduced}</span> findings produced
                      </span>
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-x-6 gap-y-1 text-[12px] text-muted-foreground">
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.packageCount}</span> packages
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{overview!.latestScan.findingsProduced}</span> findings produced
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{String(overview!.latestScan.stats.packagesVulnerable ?? 0)}</span> vulnerable
                        packages
                      </span>
                      <span>
                        <span className="tabular font-medium text-foreground">{String(overview!.latestScan.stats.packagesQueryFailed ?? 0)}</span> OSV query
                        failures
                      </span>
                    </div>
                  )}
                  {overview!.latestScan.status === 'failed' && overview!.latestScan.error ? (
                    <Alert variant="danger" title="Latest scan failed">{overview!.latestScan.error}</Alert>
                  ) : null}
                  {overview!.latestScan.summary.coverage && !overview!.latestScan.summary.coverage.complete ? (
                    <Alert variant="warning" title="Latest scan has incomplete coverage">{overview!.latestScan.summary.coverage.note}</Alert>
                  ) : null}
                  {overview!.latestScan.status === 'partial' ? (
                    <Alert variant="warning" title="Latest run completed with gaps">
                      {overview!.latestScan.engine === 'attackmap'
                        ? 'Some model references were unresolved, skipped or cut off by path limits. Missing relationships are not treated as proof of absence.'
                        : overview!.latestScan.engine === 'ghostprint'
                          ? 'Some observations were not converted into findings or were reported as coverage gaps. A gap is not proof that no exposure exists.'
                          : 'Some packages could not be checked against OSV. Missing results are not treated as clean.'}
                    </Alert>
                  ) : null}
                </CardContent>
              </Card>
            ) : null}
          </div>
        )}
      </section>

      {/* Real, measured system status */}
      <section aria-labelledby="status-heading" className="flex flex-col gap-3">
        <h3 id="status-heading" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
          System status · measured now
        </h3>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatusTile
            icon={<Activity aria-hidden="true" />}
            label="API"
            value={apiOnline ? 'Online' : 'Degraded'}
            detail={`${data.health?.service} v${data.health?.version} · ${data.health?.environment}`}
            tone={apiOnline ? 'success' : 'danger'}
          />
          <StatusTile
            icon={<Database aria-hidden="true" />}
            label="Database"
            value={data.health?.database.connected ? 'Connected' : 'Unavailable'}
            detail="SQLite · versioned migrations"
            tone={data.health?.database.connected ? 'success' : 'danger'}
          />
          <StatusTile
            icon={<BrainCircuit aria-hidden="true" />}
            label="AI explanations"
            value={data.capabilities?.ai.configured ? 'Configured' : 'Not configured'}
            detail={
              data.capabilities?.ai.configured
                ? `${data.capabilities.ai.provider} · evidence-grounded only`
                : 'Set GEMINI_API_KEY on the server to enable'
            }
            tone={data.capabilities?.ai.configured ? 'success' : 'neutral'}
          />
          <StatusTile
            icon={<Sparkles aria-hidden="true" />}
            label="Prioritization algorithm"
            value={data.capabilities?.prioritization.algorithmVersion ?? 'Unknown'}
            detail={data.latencyMs !== null ? `Health check round trip: ${data.latencyMs} ms` : 'No latency sample'}
            tone="info"
          />
        </div>
      </section>

      {/* Engine contracts */}
      <section aria-labelledby="engines-heading" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <h3 id="engines-heading" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
            Intelligence engines
          </h3>
          <p className="text-xs text-muted-foreground">VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT are implemented.</p>
        </div>
        {data.capabilitiesError || !data.capabilities ? (
          <EmptyState
            title="Capabilities are not available"
            description={data.capabilitiesError ?? 'The capabilities endpoint returned no data.'}
            action={<Button size="sm" variant="secondary" onClick={() => void load()}>Retry</Button>}
          />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {data.capabilities.engines.map((engine, index) => {
              const Icon = ENGINE_ICON[engine.id];
              const implemented = engine.implementationStatus === 'implemented';
              return (
                <motion.div key={engine.id} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: index * 0.04, duration: 0.2 }}>
                  <Card className={cn('h-full', implemented && 'border-info/30')}>
                    <CardHeader>
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-3">
                          <span className={cn('flex size-9 items-center justify-center rounded-lg border bg-surface-2', implemented ? 'border-info/40 text-info' : 'border-border-strong text-subtle')}>
                            <Icon className="size-4" aria-hidden="true" />
                          </span>
                          <div>
                            <CardTitle className="tracking-[0.08em]">{engine.name}</CardTitle>
                            <p className="font-mono text-[11px] text-subtle">engine id: {engine.id} · v{engine.version}</p>
                          </div>
                        </div>
                        <Badge variant={implemented ? 'success' : 'warning'}>{implemented ? 'Implemented' : 'Contract only'}</Badge>
                      </div>
                      <CardDescription className="mt-2">{engine.description}</CardDescription>
                    </CardHeader>
                    <CardContent className="flex flex-col gap-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        {engine.capabilities.categories.map((category) => (
                          <Badge key={category} variant="secondary">
                            {titleCase(category)}
                          </Badge>
                        ))}
                        {engine.capabilities.usesExternalSources ? <Badge variant="info">External sources</Badge> : null}
                        {engine.capabilities.acceptsUserInput ? <Badge variant="outline">User input</Badge> : null}
                      </div>
                      <p className="text-[12px] text-subtle">
                                                  {engine.id === 'vulntrace'
                            ? 'Produces normalized findings backed by OSV.dev evidence.'
                            : engine.id === 'attackmap'
                              ? 'Analyzes bounded potential attack paths from authorized infrastructure imports plus linked VULNTRACE and PRIVILEGE evidence. Paths are potential, never proof of compromise.'
                              : engine.id === 'ghostprint'
                                ? 'Analyzes authorized JSON/CSV exposure observations with documented rules (ghostprint-rules-0.1). It never scans, crawls or collects externally and does not claim compromise from public exposure alone.'
                                : 'Evaluates uploaded access snapshots with explicit rules and produces inferred access-risk findings backed by file evidence.'}
                      </p>
                      {implemented ? (
                        <Button
                          size="sm"
                          variant="outline"
                          className="mt-1 w-fit"
                          onClick={() => onNavigate(engine.id === 'privilege' ? 'privilege' : engine.id === 'attackmap' ? 'attackmap' : engine.id === 'ghostprint' ? 'ghostprint' : 'vulntrace')}
                        >
                          {engine.id === 'privilege' ? 'Open PRIVILEGE' : engine.id === 'attackmap' ? 'Open ATTACKMAP' : engine.id === 'ghostprint' ? 'Open GHOSTPRINT' : 'Open VULNTRACE'}
                          <ArrowRight aria-hidden="true" />
                        </Button>
                      ) : null}
                    </CardContent>
                  </Card>
                </motion.div>
              );
            })}
          </div>
        )}
      </section>

      <Alert variant="info" title="What P4 does and does not do">
        P4 adds GHOSTPRINT: authorized JSON/CSV organizational exposure observation imports (public information, domain and email configuration,
        metadata and documents, digital footprint), documented deterministic rules (ghostprint-rules-0.1), a dedicated GHOSTPRINT workspace, and
        exposure evidence in shared risk, graph, Exposure Center and reports. GHOSTPRINT never scans networks, crawls sites, enumerates people or
        collects credentials, and it does not claim compromise from public exposure alone. AI explanations and automated remediation execution are not
        implemented.
      </Alert>

      {loading ? (
        <div className="flex items-center justify-center gap-2 text-xs text-subtle">
          <Spinner /> Refreshing overview…
        </div>
      ) : (
        <div className="flex justify-center">
          <Button size="sm" variant="ghost" onClick={() => void load(true)}>
            <RefreshCw aria-hidden="true" />
            Refresh overview
          </Button>
        </div>
      )}
    </div>
  );
}

function MetricTile({
  icon,
  label,
  value,
  hint,
  tone = 'neutral',
}: {
  icon: React.ReactNode;
  label: string;
  value: number;
  hint: string;
  tone?: 'neutral' | 'warning' | 'success';
}) {
  return (
    <Card className="h-full">
      <CardContent className="flex flex-col gap-1.5 p-4">
        <div className="flex items-center justify-between text-subtle">
          <span className="text-[10px] font-medium uppercase tracking-[0.08em]">{label}</span>
          <span className="[&_svg]:size-3.5">{icon}</span>
        </div>
        <span
          className={cn(
            'tabular font-mono text-2xl font-semibold leading-none',
            tone === 'warning' ? 'text-[#ffc56b]' : tone === 'success' ? 'text-[#6fe3ab]' : 'text-foreground',
          )}
        >
          {value}
        </span>
        <p className="text-[11px] leading-relaxed text-muted-foreground">{hint}</p>
      </CardContent>
    </Card>
  );
}

function StatusTile({
  icon,
  label,
  value,
  detail,
  tone,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  detail: string;
  tone: Tone;
}) {
  const dot = {
    neutral: 'bg-subtle',
    success: 'bg-success',
    warning: 'bg-warning',
    danger: 'bg-danger',
    info: 'bg-info',
  }[tone];
  return (
    <Card className="h-full">
      <CardContent className="flex flex-col gap-2 p-4">
        <div className="flex items-center justify-between text-subtle">
          <span className="text-[11px] font-medium uppercase tracking-[0.08em]">{label}</span>
          <span className="[&_svg]:size-4">{icon}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className={cn('size-2 rounded-full', dot)} aria-hidden="true" />
          <span className="text-[15px] font-semibold tracking-[-0.01em] text-foreground">{value}</span>
        </div>
        <p className="text-xs leading-relaxed text-muted-foreground">{detail}</p>
      </CardContent>
    </Card>
  );
}
