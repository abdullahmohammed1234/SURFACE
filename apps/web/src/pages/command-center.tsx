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
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input, Select } from '@/components/ui/input';
import { LoadingState } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { FindingDetailDrawer } from '@/components/domain/finding-detail';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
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

  if (state.phase === 'loading') return <Card><LoadingState label="Aggregating cross-engine intelligence" rows={6} /></Card>;
  if (state.phase === 'error') return <ErrorState title="Command Center is not available" message={state.message} onRetry={() => void load()} />;

  const { data } = state;
  const { overview } = data;
  const activeFilters = [filters.engine, filters.severity, filters.status, filters.verification, filters.q.trim()].filter(Boolean).length;
  const hasAnyData = overview.totalFindings > 0 || overview.assets > 0 || overview.ghostprintObservations > 0 || data.engines.some((e) => e.latestAttempt);

  return (
    <div className="flex flex-col gap-7" data-testid="command-center">
      {/* Overview figures */}
      <section aria-labelledby="cc-overview" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 id="cc-overview" className="font-display text-xl font-medium">Organizational exposure</h2>
            <p className="text-[12px] text-muted-foreground">
              Organization-scoped persisted data · generated {formatDateTime(data.generatedAt)} · risk model <span className="font-mono">{data.algorithmVersion}</span>
            </p>
          </div>
          <Button size="sm" variant="secondary" onClick={() => setReloadKey((k) => k + 1)}>
            <RefreshCw className={cn('size-3.5', feedLoading && 'animate-spin')} aria-hidden="true" />
            Refresh
          </Button>
        </div>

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
          <div className="grid gap-px border border-border bg-border sm:grid-cols-2 lg:grid-cols-4" data-testid="cc-metrics">
            <Figure label="Assets" value={overview.assets} hint="Tracked assets across all engine imports and manual entries" />
            <Figure label="Active findings" value={overview.activeFindings} hint={data.definitions.activeFindings ?? 'Findings with status open, triaged or in remediation.'} tone={overview.activeFindings > 0 ? 'warning' : 'default'} />
            <Figure label="Critical / high" value={overview.criticalHigh} hint={data.definitions.criticalHigh ?? 'Active findings with finding or risk band critical/high.'} tone={overview.criticalHigh > 0 ? 'danger' : 'default'} />
            <Figure
              label="Potential attack paths"
              value={overview.potentialAttackPaths}
              hint={data.definitions.potentialAttackPaths ?? 'Modeled potential paths from the current ATTACKMAP analyzer.'}
            />
            <Figure label="Verified / inferred" value={`${overview.verified} / ${overview.inferred}`} hint="Active findings by verification status. Confidence is separate and never changes a score." />
            <Figure label="Exposure chains open" value={`${overview.openChains} / ${overview.totalChains}`} hint="Stored connected components with at least one open member finding" />
            <Figure label="Requires remediation" value={overview.remediationRequired} hint={data.definitions.remediationRequired ?? 'All active findings.'} />
            <Figure label="GHOSTPRINT observations" value={overview.ghostprintObservations} hint="Authorized observations stored; not all observations become findings" />
          </div>
        )}
      </section>

      {/* Coverage limitations */}
      {data.coverageLimitations.length > 0 || overview.unassessedEngines.length > 0 ? (
        <Alert variant="warning" title="Assessment coverage and limitations">
          <div className="flex flex-col gap-1">
            {overview.unassessedEngines.length > 0 ? (
              <span>Not assessed yet: {overview.unassessedEngines.map((id) => ENGINE_LABEL[id] ?? id).join(', ')}. Missing results are not proof of absence.</span>
            ) : null}
            {data.coverageLimitations.map((item) => (
              <span key={item.engine}>
                <strong className="font-medium">{item.name}:</strong> {item.note}
              </span>
            ))}
          </div>
        </Alert>
      ) : null}

      {/* Engine status */}
      <section aria-labelledby="cc-engines" className="flex flex-col gap-3">
        <div>
          <h2 id="cc-engines" className="font-display text-xl font-medium">Engine status</h2>
          <p className="text-[12px] text-muted-foreground">Each engine keeps its own scope and limitations. Select one to investigate its results.</p>
        </div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {data.engines.map((engine) => {
            const Icon = ENGINE_ICON[engine.id] ?? Layers;
            return (
              <article key={engine.id} className="flex flex-col gap-3 border border-border bg-card p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon className="size-4 text-primary" aria-hidden="true" />
                    <h3 className="font-mono text-[12px] font-semibold tracking-[0.1em]">{engine.name}</h3>
                  </div>
                  <Badge variant={engine.assessed ? 'success' : 'outline'}>{engine.assessed ? 'Assessed' : 'Not assessed'}</Badge>
                </div>
                <p className="min-h-[36px] text-[12px] leading-relaxed text-muted-foreground">{engine.purpose}</p>
                <dl className="grid grid-cols-2 gap-2 border-y border-border py-2 text-[11px]">
                  <div><dt className="text-subtle">Active findings</dt><dd className="tabular font-mono text-base text-foreground">{engine.openFindings}</dd></div>
                  <div><dt className="text-subtle">Latest functioning assessment</dt><dd className="text-foreground">{engine.latestAssessment ? formatDateTime(engine.latestAssessment.completedAt) : 'None yet'}</dd></div>
                </dl>
                <div>
                  <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-subtle">Highest-priority concern</p>
                  {engine.highestConcern ? (
                    <button type="button" onClick={() => setSelectedFindingId(engine.highestConcern!.findingId)} className="mt-1 text-left text-[12px] font-medium leading-snug text-foreground underline-offset-2 hover:underline">
                      {engine.highestConcern.title}
                      <span className="mt-0.5 block font-mono text-[10px] text-subtle">score {engine.highestConcern.score ?? '—'} · {engine.highestConcern.verification}</span>
                    </button>
                  ) : (
                    <p className="mt-1 text-[12px] text-muted-foreground">No active finding.</p>
                  )}
                </div>
                <p className="text-[11px] leading-relaxed text-subtle">{engine.coverage}</p>
                <div className="mt-auto flex items-center justify-between gap-2 pt-1">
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
      <section aria-labelledby="cc-feed" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2 id="cc-feed" className="font-display text-xl font-medium">Priority intelligence feed</h2>
            <p className="text-[12px] text-muted-foreground">Active findings ranked by the existing deterministic risk model. Click a finding to inspect evidence.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="secondary" onClick={() => onNavigate('remediation')}>
              <Wrench aria-hidden="true" />
              Remediation queue
            </Button>
            <Button size="sm" variant="outline" onClick={() => onNavigate('narratives')}>
              <FileText aria-hidden="true" />
              Narratives
            </Button>
          </div>
        </div>

        <Card className="p-3">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <label className="flex flex-col gap-1 sm:col-span-2 lg:col-span-1">
              <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">Search</span>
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
            <button type="button" className="mt-2 text-[11px] text-primary hover:underline" onClick={() => setFilters({ engine: '', severity: '', status: '', verification: '', q: '' })}>
              Clear {activeFilters} filter{activeFilters === 1 ? '' : 's'}
            </button>
          ) : null}
        </Card>

        {data.priorityFeed.length === 0 ? (
          <EmptyState
            title={activeFilters > 0 ? 'No findings match these filters' : 'No active findings to prioritize'}
            description={activeFilters > 0 ? 'Adjust or clear the filters to see more results.' : 'Import evidence in any engine to populate the priority feed.'}
            action={activeFilters > 0 ? <Button size="sm" variant="secondary" onClick={() => setFilters({ engine: '', severity: '', status: '', verification: '', q: '' })}>Clear filters</Button> : undefined}
          />
        ) : (
          <ol className="flex flex-col gap-px border border-border bg-border">
            {data.priorityFeed.map((item) => (
              <li key={item.findingId} className="bg-card">
                <button type="button" onClick={() => setSelectedFindingId(item.findingId)} className="group flex w-full items-start gap-3 p-4 text-left transition-colors hover:bg-surface-2 sm:gap-4">
                  <span className="tabular flex size-8 shrink-0 items-center justify-center border border-border-strong bg-surface-2 font-mono text-xs font-semibold text-foreground" aria-label={`Rank ${item.rank}`}>
                    {item.rank}
                  </span>
                  <span className="flex min-w-0 flex-1 flex-col gap-1.5">
                    <span className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="font-mono text-[10px]">{ENGINE_LABEL[item.engine] ?? item.engine}</Badge>
                      <SeverityBadge severity={item.severity as Severity} />
                      <VerificationBadge status={item.verification as VerificationStatus} />
                      <StatusIndicator status={item.status as RemediationStatus} />
                    </span>
                    <span className="text-[14px] font-semibold leading-snug text-foreground">{item.title}</span>
                    <span className="line-clamp-2 text-[12px] leading-relaxed text-muted-foreground">{item.explanation}</span>
                    <span className="text-[11px] text-subtle">
                      <span className="font-medium text-muted-foreground">Next:</span> {item.nextAction}
                      {item.asset ? <> · Asset: {item.asset.name}</> : null} · {item.evidenceCount} evidence record(s)
                    </span>
                  </span>
                  <span className="flex shrink-0 flex-col items-end gap-0.5">
                    <span className="tabular font-mono text-2xl font-semibold leading-none">{item.score}</span>
                    <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">risk · conf {Math.round(item.confidence * 100)}%</span>
                    <ArrowRight className="mt-1 size-4 text-subtle transition-transform group-hover:translate-x-0.5 group-hover:text-primary" aria-hidden="true" />
                  </span>
                </button>
              </li>
            ))}
          </ol>
        )}
      </section>

      {/* Activity + next steps */}
      <div className="grid gap-5 lg:grid-cols-[1fr_340px]">
        <section aria-labelledby="cc-activity" className="flex flex-col gap-3">
          <h2 id="cc-activity" className="font-display text-xl font-medium">Recent intelligence activity</h2>
          {data.activity.length === 0 ? (
            <p className="border border-border bg-card p-5 text-[13px] text-muted-foreground">No recorded activity yet. Assessments, triage changes, simulations and exports appear here with their real timestamps.</p>
          ) : (
            <ol className="flex flex-col divide-y divide-border border border-border bg-card">
              {data.activity.slice(0, 12).map((event) => (
                <li key={event.id} className="flex items-start gap-3 px-4 py-3">
                  <Activity className="mt-0.5 size-3.5 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="text-[12px] leading-snug text-foreground">{event.summary}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-subtle">
                      {formatDateTime(event.createdAt)}
                      {event.engine ? ` · ${ENGINE_LABEL[event.engine] ?? event.engine}` : ''} · {event.kind}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>

        <aside className="flex flex-col gap-3">
          <h2 className="font-display text-xl font-medium">Do next</h2>
          <div className="flex flex-col gap-px border border-border bg-border">
            {[
              { label: 'Review cross-engine narratives', detail: 'See where evidence connects across engines', page: 'narratives' as PageId, Icon: FileText },
              { label: 'Work the remediation queue', detail: 'Change status, add notes and keep audit history', page: 'remediation' as PageId, Icon: Wrench },
              { label: 'Simulate remediation', detail: 'Read-only multi-action what-if scenario', page: 'whatif' as PageId, Icon: GitBranch },
              { label: 'Generate the executive report', detail: 'Decision-ready report with limits and coverage', page: 'reports' as PageId, Icon: ShieldAlert },
            ].map(({ label, detail, page, Icon }) => (
              <button key={page} type="button" onClick={() => onNavigate(page)} className="flex items-center gap-3 bg-card p-3 text-left transition-colors hover:bg-surface-2">
                <Icon className="size-4 shrink-0 text-primary" aria-hidden="true" />
                <span className="min-w-0 flex-1">
                  <span className="block text-[12px] font-medium text-foreground">{label}</span>
                  <span className="block text-[11px] text-subtle">{detail}</span>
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

function Figure({ label, value, hint, tone = 'default' }: { label: string; value: number | string; hint: string; tone?: 'default' | 'warning' | 'danger' }) {
  return (
    <div className="bg-card p-4" title={hint}>
      <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">{label}</p>
      <p className={cn('tabular mt-1.5 font-mono text-3xl font-medium leading-none', tone === 'danger' ? 'text-danger' : tone === 'warning' ? 'text-warning' : 'text-foreground')}>{value}</p>
      <p className="mt-2 text-[11px] leading-relaxed text-muted-foreground">{hint}</p>
    </div>
  );
}

function FilterSelect({ label, value, onChange, children }: { label: string; value: string; onChange: (v: string) => void; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">{label}</span>
      <Select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className="h-8 text-[12px]">
        {children}
      </Select>
    </label>
  );
}
