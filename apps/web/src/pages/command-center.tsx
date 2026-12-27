import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  FileText,
  GitBranch,
  KeyRound,
  Layers,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  SquareTerminal,
  Wrench,
} from 'lucide-react';
import type { Severity, RemediationStatus, VerificationStatus } from '@surface/shared';
import type { PageId } from '@/components/domain/app-shell';
import { Button } from '@/components/ui/button';
import { Input, Select } from '@/components/ui/input';
import { LoadingState } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { SectionHeading } from '@/components/ui/editorial';
import { EngineTag } from '@/components/domain/engine-tag';
import { FindingDetailDrawer } from '@/components/domain/finding-detail';
import { GuidedInvestigation } from '@/components/domain/guide-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import { ENGINE_META, isEngineId } from '@/lib/engines';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

interface EngineStatus {
  id: string;
  name: string;
  purpose: string;
  route: string;
  limitation: string;
  totalFindings: number;
  openFindings: number;
  highestConcern: { findingId: string; title: string; score: number | null; severity: string; verification: string } | null;
  latestAssessment: { id: string; status: string; completedAt: string; findingsProduced: number; sourceFile: string | null } | null;
  latestAttempt: { id: string; status: string; createdAt: string } | null;
  coverage: string;
  assessed: boolean;
}

interface FeedItem {
  findingId: string;
  title: string;
  engine: string;
  category: string;
  severity: string;
  status: string;
  verification: string;
  confidence: number;
  score: number;
  riskBand: string;
  rank: number;
  explanation: string;
  factors: Array<{ code: string; label: string; value: number; explanation: string }>;
  asset: { id: string; name: string; criticality: string } | null;
  nextAction: string;
  evidenceCount: number;
}

interface CommandCenterData {
  organizationId: string;
  generatedAt: string;
  algorithmVersion: string;
  overview: {
    assets: number;
    activeFindings: number;
    totalFindings: number;
    criticalHigh: number;
    findingsByEngine: Record<string, number>;
    verified: number;
    inferred: number;
    otherVerification: number;
    potentialAttackPaths: number;
    openChains: number;
    totalChains: number;
    remediationRequired: number;
    ghostprintObservations: number;
    unassessedEngines: string[];
  };
  engines: EngineStatus[];
  priorityFeed: FeedItem[];
  activity: Array<{ id: string; kind: string; summary: string; engine: string | null; createdAt: string }>;
  coverageLimitations: Array<{ engine: string; name: string; assessed: boolean; note: string }>;
  definitions: Record<string, string>;
  limitations: string[];
}

const ENGINE_ICON: Record<string, typeof Layers> = {
  vulntrace: Layers,
  privilege: KeyRound,
  attackmap: GitBranch,
  ghostprint: ScanSearch,
};
const ENGINE_LABEL: Record<string, string> = { vulntrace: 'VULNTRACE', privilege: 'PRIVILEGE', attackmap: 'ATTACKMAP', ghostprint: 'GHOSTPRINT' };
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const VERIFICATIONS = ['verified', 'inferred', 'unverified', 'hypothetical'];

type LoadState = { phase: 'loading' } | { phase: 'error'; message: string } | { phase: 'ready'; data: CommandCenterData };

export function CommandCenterPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const [state, setState] = useState<LoadState>({ phase: 'loading' });
  const [filters, setFilters] = useState({ engine: '', severity: '', status: '', verification: '', q: '' });
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [feedLoading, setFeedLoading] = useState(false);

  const load = useCallback(async (background = false) => {
    if (background) setFeedLoading(true);
    else setState((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    const params = new URLSearchParams();
    if (filters.engine) params.set('engine', filters.engine);
    if (filters.severity) params.set('severity', filters.severity);
    if (filters.status) params.set('status', filters.status);
    if (filters.verification) params.set('verification', filters.verification);
    if (filters.q.trim()) params.set('q', filters.q.trim());
    try {
      const data = await apiFetch<CommandCenterData>(`/command-center${params.toString() ? `?${params.toString()}` : ''}`);
      setState({ phase: 'ready', data });
    } catch (error) {
      setState({ phase: 'error', message: error instanceof ApiError ? error.message : 'Command Center data could not be loaded.' });
    } finally {
      setFeedLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    // Fetch on mount, refresh and filter changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load(state.phase === 'ready');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters.engine, filters.severity, filters.status, filters.verification, filters.q, reloadKey]);

  if (state.phase === 'loading') return <LoadingState label="Aggregating cross-engine intelligence" rows={6} className="paper-panel" />;
  if (state.phase === 'error') return <ErrorState title="Command Center is not available" message={state.message} onRetry={() => void load()} />;

  const { data } = state;
  const { overview } = data;
  const activeFilters = [filters.engine, filters.severity, filters.status, filters.verification, filters.q.trim()].filter(Boolean).length;
  const hasAnyData = overview.totalFindings > 0 || overview.assets > 0 || overview.ghostprintObservations > 0 || data.engines.some((e) => e.latestAttempt);
  const top = !activeFilters && data.priorityFeed.length > 0 ? data.priorityFeed[0]! : null;
  const clearFilters = () => setFilters({ engine: '', severity: '', status: '', verification: '', q: '' });

  return (
    <div className="flex flex-col gap-9" data-testid="command-center">
      {/* Executive briefing */}
      {!hasAnyData ? (
        <EmptyState
          icon={<SquareTerminal aria-hidden="true" />}
          title="This workspace has no assessment data yet"
          description="Upload a manifest to VULNTRACE, an access snapshot to PRIVILEGE, an infrastructure model to ATTACKMAP or observations to GHOSTPRINT. The Command Center fills only from real stored results."
          action={
            <>
              <Button size="sm" onClick={() => onNavigate('vulntrace')}>Open VULNTRACE</Button>
              <Button size="sm" variant="secondary" onClick={() => onNavigate('attackmap')}>Open ATTACKMAP</Button>
            </>
          }
        />
      ) : (
        <>
          <section aria-labelledby="cc-overview" className="paper-panel relative overflow-hidden">
            <span className="absolute inset-x-0 top-0 h-[2px] bg-primary/80" aria-hidden="true" />
            <div className="flex flex-col gap-6 p-5 sm:p-7">
              <div className="flex flex-wrap items-end justify-between gap-3">
                <div className="min-w-0">
                  <p className="section-overline">Organization exposure briefing</p>
                  <h2 id="cc-overview" className="mt-2 max-w-2xl text-balance font-display text-3xl font-medium leading-[1.06] sm:text-[40px]">
                    What needs attention first.
                  </h2>
                  <p className="mt-2.5 max-w-2xl text-[12px] leading-relaxed text-muted-foreground">
                    Organization-scoped persisted data · generated {formatDateTime(data.generatedAt)} · risk model{' '}
                    <span className="font-mono">{data.algorithmVersion}</span>. Risk priority is a heuristic, not a probability of compromise.
                  </p>
                </div>
                <Button size="sm" variant="secondary" onClick={() => setReloadKey((k) => k + 1)}>
                  <RefreshCw className={cn('size-3.5', feedLoading && 'animate-spin')} aria-hidden="true" />
                  Refresh
                </Button>
              </div>

              <div className="grid gap-px border border-border bg-border sm:grid-cols-2 xl:grid-cols-4" data-testid="cc-metrics">
                <Figure
                  emphasis
                  label="Active findings"
                  value={overview.activeFindings}
                  hint={data.definitions.activeFindings ?? 'Findings with status open, triaged or in remediation.'}
                  tone={overview.activeFindings > 0 ? 'warning' : 'default'}
                />
                <Figure
                  emphasis
                  label="Critical / high"
                  value={overview.criticalHigh}
                  hint={data.definitions.criticalHigh ?? 'Active findings with finding or risk band critical/high.'}
                  tone={overview.criticalHigh > 0 ? 'danger' : 'default'}
                />
                <Figure
                  emphasis
                  label="Verified / inferred"
                  value={`${overview.verified} / ${overview.inferred}`}
                  hint="Active findings by verification status. Confidence is separate and never changes a score."
                />
                <Figure emphasis label="Assets" value={overview.assets} hint="Tracked assets across all engine imports and manual entries" />
              </div>

              <dl className="grid grid-cols-2 gap-x-6 gap-y-4 border-t border-rule pt-4 sm:grid-cols-4">
                <MiniStat label="Potential attack paths" value={overview.potentialAttackPaths} hint={data.definitions.potentialAttackPaths ?? 'Modeled potential paths from the current ATTACKMAP analyzer.'} />
                <MiniStat label="Exposure chains open" value={`${overview.openChains} / ${overview.totalChains}`} hint="Stored connected components with at least one open member finding" />
                <MiniStat label="Requires remediation" value={overview.remediationRequired} hint={data.definitions.remediationRequired ?? 'All active findings.'} />
                <MiniStat label="GHOSTPRINT observations" value={overview.ghostprintObservations} hint="Authorized observations stored; not all observations become findings" />
              </dl>

              {top ? (
                <div className="border-t border-rule pt-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="section-overline">Most important exposure</p>
                    <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">
                      Rank {top.rank} / {data.priorityFeed.length} · {ENGINE_LABEL[top.engine] ?? top.engine}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedFindingId(top.findingId)}
                    className="group mt-2.5 grid w-full gap-4 rounded-md border border-border bg-card p-4 text-left transition-colors hover:border-border-strong hover:bg-surface-2/60 sm:grid-cols-[minmax(0,1fr)_auto] sm:p-5"
                  >
                    <span className="flex min-w-0 flex-col gap-2">
                      <span className="flex flex-wrap items-center gap-1.5">
                        <SeverityBadge severity={top.severity as Severity} />
                        <VerificationBadge status={top.verification as VerificationStatus} />
                        <StatusIndicator status={top.status as RemediationStatus} />
                      </span>
                      <span className="font-display text-xl font-medium leading-snug text-foreground sm:text-2xl">{top.title}</span>
                      <span className="max-w-3xl text-[12px] leading-relaxed text-muted-foreground">{top.explanation}</span>
                      <span className="text-[11px] leading-relaxed text-subtle">
                        <span className="font-medium text-muted-foreground">Next:</span> {top.nextAction}
                        {top.asset ? ` · Asset: ${top.asset.name}` : ''} · {top.evidenceCount} evidence record(s)
                      </span>
                    </span>
                    <span className="flex shrink-0 items-end justify-between gap-3 sm:flex-col sm:items-end sm:justify-center sm:gap-1.5">
                      <span className="flex items-baseline gap-1">
                        <span className="tabular font-mono text-4xl font-medium leading-none text-primary sm:text-[44px]">{top.score}</span>
                        <span className="text-[10px] text-subtle">/100</span>
                      </span>
                      <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">risk · conf {Math.round(top.confidence * 100)}%</span>
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-primary">
                        Inspect evidence
                        <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                      </span>
                    </span>
                  </button>
                </div>
              ) : null}
            </div>
          </section>

          <GuidedInvestigation onNavigate={onNavigate} />
        </>
      )}

      {/* Coverage limitations: a ruled note, not another card. */}
      {data.coverageLimitations.length > 0 || overview.unassessedEngines.length > 0 ? (
        <section aria-labelledby="cc-limits" className="border-l-2 border-warning/70 bg-warning-soft/35 px-4 py-3.5 sm:px-5">
          <p id="cc-limits" className="section-overline text-warning">
            Coverage &amp; limitations
          </p>
          <div className="mt-1.5 flex flex-col gap-1 text-[12px] leading-relaxed text-muted-foreground">
            {overview.unassessedEngines.length > 0 ? (
              <span>Not assessed yet: {overview.unassessedEngines.map((id) => ENGINE_LABEL[id] ?? id).join(', ')}. Missing results are not proof of absence.</span>
            ) : null}
            {data.coverageLimitations.map((item) => (
              <span key={item.engine}>
                <strong className="font-medium text-foreground">{item.name}:</strong> {item.note}
              </span>
            ))}
          </div>
        </section>
      ) : null}

      {/* Engine status */}
      <section aria-labelledby="cc-engines" className="flex flex-col gap-4">
        <SectionHeading
          id="cc-engines"
          overline="Four domains, one evidence model"
          title="Engine status"
          description="Each engine keeps its own scope and limitations. Select one to investigate its results."
        />
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {data.engines.map((engine) => {
            const Icon = ENGINE_ICON[engine.id] ?? Layers;
            const meta = isEngineId(engine.id) ? ENGINE_META[engine.id] : null;
            return (
              <article key={engine.id} className="relative flex flex-col gap-3 overflow-hidden border border-border bg-card p-4 pt-5">
                <span className={cn('absolute inset-x-0 top-0 h-[2px]', meta ? meta.solid : 'bg-border-strong')} aria-hidden="true" />
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon className={cn('size-4', meta ? meta.text : 'text-primary')} aria-hidden="true" />
                    <h3 className="font-mono text-[12px] font-semibold tracking-[0.1em]">{engine.name}</h3>
                  </div>
                  <span
                    className={cn(
                      'inline-flex items-center gap-1.5 rounded-sm border px-1.5 py-0.5 font-mono text-[9px] font-medium uppercase tracking-[0.1em]',
                      engine.assessed ? 'border-success/40 bg-success-soft text-success-text' : 'border-border-strong text-subtle',
                    )}
                  >
                    <span className={cn('size-1.5 rounded-full', engine.assessed ? 'bg-success' : 'bg-subtle')} aria-hidden="true" />
                    {engine.assessed ? 'Assessed' : 'Not assessed'}
                  </span>
                </div>
                <p className="min-h-[36px] text-[12px] leading-relaxed text-muted-foreground">{engine.purpose}</p>
                <dl className="grid grid-cols-2 gap-2 border-y border-rule py-2.5 text-[11px]">
                  <div>
                    <dt className="text-subtle">Active findings</dt>
                    <dd className="tabular mt-0.5 font-mono text-base text-foreground">{engine.openFindings}</dd>
                  </div>
                  <div>
                    <dt className="text-subtle">Latest functioning assessment</dt>
                    <dd className="mt-0.5 text-foreground">{engine.latestAssessment ? formatDateTime(engine.latestAssessment.completedAt) : 'None yet'}</dd>
                  </div>
                </dl>
                <div>
                  <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-subtle">Highest-priority concern</p>
                  {engine.highestConcern ? (
                    <button
                      type="button"
                      onClick={() => setSelectedFindingId(engine.highestConcern!.findingId)}
                      className="mt-1 text-left text-[12px] font-medium leading-snug text-foreground underline-offset-2 hover:underline"
                    >
                      {engine.highestConcern.title}
                      <span className="mt-0.5 block font-mono text-[10px] font-normal text-subtle">
                        score {engine.highestConcern.score ?? '—'} · {engine.highestConcern.verification}
                      </span>
                    </button>
                  ) : (
                    <p className="mt-1 text-[12px] text-muted-foreground">No active finding.</p>
                  )}
                </div>
                <p className="text-[11px] leading-relaxed text-subtle">{engine.coverage}</p>
                <div className="mt-auto flex items-end justify-between gap-2 border-t border-rule pt-2.5">
                  <span className="text-[10px] leading-relaxed text-subtle">{engine.limitation}</span>
                  <Button size="sm" variant="outline" onClick={() => onNavigate(engine.route as PageId)} aria-label={`Open ${engine.name}`}>
                    Open
                    <ArrowRight aria-hidden="true" />
                  </Button>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      {/* Priority feed */}
      <section aria-labelledby="cc-feed" className="flex flex-col gap-4">
        <SectionHeading
          id="cc-feed"
          overline="Ranked by surface-risk-0.2"
          title="Priority intelligence feed"
          description="Active findings ranked by the existing deterministic risk model. Click a finding to inspect evidence, factors and remediation."
          action={
            <>
              <Button size="sm" variant="secondary" onClick={() => onNavigate('remediation')}>
                <Wrench aria-hidden="true" />
                Remediation queue
              </Button>
              <Button size="sm" variant="outline" onClick={() => onNavigate('narratives')}>
                <FileText aria-hidden="true" />
                Narratives
              </Button>
            </>
          }
        />

        <div className="border border-border bg-card p-3">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <label className="flex flex-col gap-1 sm:col-span-2 lg:col-span-1">
              <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-subtle">Search</span>
              <Input aria-label="Search priority feed" placeholder="Title, asset, engine…" value={filters.q} onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value }))} className="h-8 text-[12px]" />
            </label>
            <FilterSelect label="Engine" value={filters.engine} onChange={(v) => setFilters((f) => ({ ...f, engine: v }))}>
              <option value="">All engines</option>
              {Object.entries(ENGINE_LABEL).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
            </FilterSelect>
            <FilterSelect label="Severity / band" value={filters.severity} onChange={(v) => setFilters((f) => ({ ...f, severity: v }))}>
              <option value="">All levels</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}
            </FilterSelect>
            <FilterSelect label="Status" value={filters.status} onChange={(v) => setFilters((f) => ({ ...f, status: v }))}>
              <option value="">All statuses</option>
              {['open', 'triaged', 'in_remediation'].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}
            </FilterSelect>
            <FilterSelect label="Verification" value={filters.verification} onChange={(v) => setFilters((f) => ({ ...f, verification: v }))}>
              <option value="">All verification states</option>
              {VERIFICATIONS.map((v) => <option key={v} value={v}>{titleCase(v)}</option>)}
            </FilterSelect>
          </div>
          {activeFilters > 0 ? (
            <button type="button" className="mt-2 text-[11px] text-primary hover:underline" onClick={clearFilters}>
              Clear {activeFilters} filter{activeFilters === 1 ? '' : 's'}
            </button>
          ) : null}
        </div>

        {data.priorityFeed.length === 0 ? (
          <EmptyState
            title={activeFilters > 0 ? 'No findings match these filters' : 'No active findings to prioritize'}
            description={activeFilters > 0 ? 'Adjust or clear the filters to see more results.' : 'Import evidence in any engine to populate the priority feed.'}
            action={activeFilters > 0 ? <Button size="sm" variant="secondary" onClick={clearFilters}>Clear filters</Button> : undefined}
          />
        ) : (
          <ol className="flex flex-col border-t border-rule">
            {data.priorityFeed.map((item) => (
              <li key={item.findingId} className="border-b border-rule">
                <button
                  type="button"
                  onClick={() => setSelectedFindingId(item.findingId)}
                  className="group grid w-full grid-cols-[2rem_minmax(0,1fr)_auto] items-start gap-3 px-1 py-4 text-left transition-colors hover:bg-surface-2/50 sm:grid-cols-[2.75rem_minmax(0,1fr)_auto] sm:gap-4 sm:px-3"
                >
                  <span className="figure-display pt-0.5 text-2xl leading-none text-subtle transition-colors group-hover:text-primary sm:text-3xl" aria-label={`Rank ${item.rank}`}>
                    {item.rank}
                  </span>
                  <span className="flex min-w-0 flex-1 flex-col gap-1.5">
                    <span className="flex flex-wrap items-center gap-1.5">
                      <EngineTag engine={item.engine} />
                      <SeverityBadge severity={item.severity as Severity} />
                      <VerificationBadge status={item.verification as VerificationStatus} />
                      <StatusIndicator status={item.status as RemediationStatus} />
                    </span>
                    <span className="text-[15px] font-semibold leading-snug text-foreground">{item.title}</span>
                    <span className="line-clamp-2 max-w-3xl text-[12px] leading-relaxed text-muted-foreground">{item.explanation}</span>
                    <span className="text-[11px] leading-relaxed text-subtle">
                      <span className="font-medium text-muted-foreground">Next:</span> {item.nextAction}
                      {item.asset ? <> · Asset: {item.asset.name}</> : null} · {item.evidenceCount} evidence record(s)
                    </span>
                  </span>
                  <span className="flex shrink-0 flex-col items-end gap-1">
                    <span className="tabular font-mono text-2xl font-semibold leading-none text-foreground sm:text-[28px]">{item.score}</span>
                    <span className="text-[9px] uppercase tracking-[0.1em] text-subtle">risk · conf {Math.round(item.confidence * 100)}%</span>
                    <span className="mt-1 inline-flex items-center gap-1 font-mono text-[9px] uppercase tracking-[0.1em] text-subtle">
                      Risk {item.riskBand}
                      <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5 group-hover:text-primary" aria-hidden="true" />
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ol>
        )}
      </section>

      {/* Activity + next steps */}
      <div className="grid gap-7 lg:grid-cols-[minmax(0,1fr)_340px]">
        <section aria-labelledby="cc-activity" className="flex flex-col gap-4">
          <SectionHeading id="cc-activity" overline="Freshness" title="Recent intelligence activity" />
          {data.activity.length === 0 ? (
            <p className="border border-border bg-card p-5 text-[13px] text-muted-foreground">
              No recorded activity yet. Assessments, triage changes, simulations and exports appear here with their real timestamps.
            </p>
          ) : (
            <ol className="flex flex-col border-t border-rule">
              {data.activity.slice(0, 12).map((event) => (
                <li key={event.id} className="flex items-start gap-3 border-b border-rule px-1 py-3">
                  <Activity className="mt-0.5 size-3.5 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="text-[12px] leading-snug text-foreground">{event.summary}</p>
                    <p className="mt-1 font-mono text-[10px] text-subtle">
                      {formatDateTime(event.createdAt)}
                      {event.engine ? ` · ${ENGINE_LABEL[event.engine] ?? event.engine}` : ''} · {event.kind}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>

        <aside className="flex flex-col gap-4">
          <SectionHeading overline="Next steps" title="Do next" />
          <div className="flex flex-col gap-px border border-border bg-border">
            {[
              { label: 'Review cross-engine narratives', detail: 'See where evidence connects across engines', page: 'narratives' as PageId, Icon: FileText },
              { label: 'Work the remediation queue', detail: 'Change status, add notes and keep audit history', page: 'remediation' as PageId, Icon: Wrench },
              { label: 'Simulate remediation', detail: 'Read-only multi-action what-if scenario', page: 'whatif' as PageId, Icon: GitBranch },
              { label: 'Generate the executive report', detail: 'Decision-ready report with limits and coverage', page: 'reports' as PageId, Icon: ShieldAlert },
            ].map(({ label, detail, page, Icon }) => (
              <button key={page} type="button" onClick={() => onNavigate(page)} className="flex items-center gap-3 bg-card p-3.5 text-left transition-colors hover:bg-surface-2">
                <Icon className="size-4 shrink-0 text-primary" aria-hidden="true" />
                <span className="min-w-0 flex-1">
                  <span className="block text-[12px] font-medium text-foreground">{label}</span>
                  <span className="block text-[11px] leading-relaxed text-subtle">{detail}</span>
                </span>
                <ArrowRight className="size-3.5 shrink-0 text-subtle" aria-hidden="true" />
              </button>
            ))}
          </div>
          <p className="text-[11px] leading-relaxed text-subtle">
            {data.limitations.join(' ')} Findings are not proof of compromise; potential paths are not confirmed attacks.
          </p>
        </aside>
      </div>

      <FindingDetailDrawer findingId={selectedFindingId} onClose={() => setSelectedFindingId(null)} onChanged={() => setReloadKey((k) => k + 1)} />
    </div>
  );
}

function Figure({ label, value, hint, tone = 'default', emphasis = false }: { label: string; value: number | string; hint: string; tone?: 'default' | 'warning' | 'danger'; emphasis?: boolean }) {
  return (
    <div className="bg-card p-4 sm:p-5" title={hint}>
      <p className="font-mono text-[10px] font-medium uppercase tracking-[0.14em] text-subtle">{label}</p>
      <p
        className={cn(
          'mt-2 leading-none',
          emphasis ? 'figure-display text-4xl sm:text-[46px]' : 'tabular font-mono text-3xl font-medium',
          tone === 'danger' ? 'text-danger-text' : tone === 'warning' ? 'text-warning-text' : 'text-foreground',
        )}
      >
        {value}
      </p>
      <p className="mt-2.5 text-[11px] leading-relaxed text-muted-foreground">{hint}</p>
    </div>
  );
}

function MiniStat({ label, value, hint }: { label: string; value: number | string; hint: string }) {
  return (
    <div className="min-w-0" title={hint}>
      <dt className="font-mono text-[9px] uppercase tracking-[0.14em] text-subtle">{label}</dt>
      <dd className="tabular mt-1 font-mono text-lg font-medium leading-none text-foreground">{value}</dd>
    </div>
  );
}

function FilterSelect({ label, value, onChange, children }: { label: string; value: string; onChange: (v: string) => void; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-subtle">{label}</span>
      <Select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className="h-8 text-[12px]">
        {children}
      </Select>
    </label>
  );
}
