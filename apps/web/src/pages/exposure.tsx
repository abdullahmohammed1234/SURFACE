import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Building2,
  ChevronDown,
  Download,
  FileJson,
  FileText,
  KeyRound,
  RefreshCw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type { RemediationStatus, Severity, VerificationStatus } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input, Select } from '@/components/ui/input';
import { LoadingState } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { AssetContextDialog } from '@/components/domain/asset-context-dialog';
import { AuthPanel } from '@/components/domain/auth-panel';
import { FindingDetailDrawer } from '@/components/domain/finding-detail';
import { RiskPanel } from '@/components/domain/risk-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { apiDownload, apiFetch, ApiError } from '@/lib/api';
import type { MeResponse, PriorityItem, PriorityResponse } from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const VERIFICATIONS: VerificationStatus[] = ['verified', 'inferred', 'unverified', 'hypothetical'];
const STATUSES: RemediationStatus[] = ['open', 'triaged', 'in_remediation', 'resolved', 'accepted_risk', 'false_positive'];

interface Filters {
  q: string;
  engine: string;
  severity: string;
  verification: string;
  status: string;
  subjectType: 'all' | 'finding' | 'exposure_chain';
}

const EMPTY_FILTERS: Filters = { q: '', engine: '', severity: '', verification: '', status: '', subjectType: 'all' };
const ENGINE_LABEL: Record<string, string> = { vulntrace: 'VULNTRACE', privilege: 'PRIVILEGE', ghostprint: 'GHOSTPRINT', attackmap: 'ATTACKMAP' };

type LoadState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready'; me: MeResponse };

export function ExposurePage({
  onSessionChange,
  onOpenVulntrace,
  onOpenPrivilege,
  onOpenAttackmap,
  onOpenGhostprint,
  initialFindingId,
}: {
  onSessionChange: (signedIn: boolean) => void;
  onOpenVulntrace: () => void;
  onOpenPrivilege: () => void;
  onOpenAttackmap?: () => void;
  onOpenGhostprint?: () => void;
  initialFindingId?: string | null;
}) {
  const [state, setState] = useState<LoadState>({ phase: 'loading' });
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [debouncedQ, setDebouncedQ] = useState('');
  const [priorities, setPriorities] = useState<PriorityResponse | null>(null);
  const [listLoading, setListLoading] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(initialFindingId ?? null);
  const [selectedChain, setSelectedChain] = useState<PriorityItem | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState<'json' | 'markdown' | null>(null);
  const [groupByAsset, setGroupByAsset] = useState(false);
  const [assetDialogOpen, setAssetDialogOpen] = useState(false);
  const requestSeq = useRef(0);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQ(filters.q.trim()), 250);
    return () => clearTimeout(timer);
  }, [filters.q]);

  const loadMe = useCallback(async () => {
    setState((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    try {
      const me = await apiFetch<MeResponse>('/auth/me');
      onSessionChange(true);
      setState({ phase: 'ready', me });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionChange(false);
        setState({ phase: 'unauthenticated' });
        return;
      }
      setState({ phase: 'error', message: error instanceof Error ? error.message : 'Exposure data could not be loaded.' });
    }
  }, [onSessionChange]);

  useEffect(() => {
    // Initial session check on mount; loadMe updates state after the request settles.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadMe();
  }, [loadMe]);

  const loadPriorities = useCallback(async () => {
    const seq = ++requestSeq.current;
    setListLoading(true);
    setListError(null);
    const params = new URLSearchParams();
    if (debouncedQ) params.set('q', debouncedQ);
    if (filters.engine) params.set('engine', filters.engine);
    if (filters.severity) params.set('severity', filters.severity);
    if (filters.verification) params.set('verification', filters.verification);
    if (filters.status) params.set('status', filters.status);
    const qs = params.toString();
    try {
      const res = await apiFetch<PriorityResponse>(`/priorities${qs ? `?${qs}` : ''}`);
      // Ignore stale responses from earlier filter states.
      if (seq === requestSeq.current) setPriorities(res);
    } catch (error) {
      if (seq !== requestSeq.current) return;
      if (error instanceof ApiError && error.status === 401) {
        onSessionChange(false);
        setState({ phase: 'unauthenticated' });
        return;
      }
      setListError(error instanceof ApiError ? error.message : 'Priorities could not be loaded.');
    } finally {
      if (seq === requestSeq.current) setListLoading(false);
    }
  }, [debouncedQ, filters.engine, filters.severity, filters.verification, filters.status, onSessionChange]);

  useEffect(() => {
    if (state.phase !== 'ready') return;
    // Fetch the ranked list when the session is ready or filters change.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadPriorities();
  }, [state.phase, loadPriorities]);

  const refreshAll = useCallback(() => {
    void loadPriorities();
  }, [loadPriorities]);

  const handleExport = useCallback(async (format: 'json' | 'markdown') => {
    setExporting(format);
    setExportError(null);
    try {
      await apiDownload(`/reports/exposure?format=${format}`, format === 'json' ? 'surface-exposure-report.json' : 'surface-exposure-report.md');
    } catch (error) {
      setExportError(error instanceof ApiError ? error.message : 'The report could not be exported.');
    } finally {
      setExporting(null);
    }
  }, []);

  const items = useMemo(() => {
    const all = priorities?.items ?? [];
    return filters.subjectType === 'all' ? all : all.filter((item) => item.subjectType === filters.subjectType);
  }, [priorities, filters.subjectType]);

  const groups = useMemo(() => {
    const map = new Map<string, { key: string; label: string; items: PriorityItem[] }>();
    for (const item of items) {
      const assetEntity = item.finding
        ? item.finding.affectedEntities.find((entity) => entity.kind === 'asset')
        : item.chain?.nodes.find((node) => node.kind === 'asset');
      const key = assetEntity?.id ?? '__none__';
      const label = assetEntity ? (assetEntity.label ?? assetEntity.id) : 'No single asset (access or cross-entity chains)';
      const group = map.get(key) ?? { key, label, items: [] };
      group.items.push(item);
      map.set(key, group);
    }
    return [...map.values()].sort((a, b) => Math.min(...a.items.map((i) => i.rank)) - Math.min(...b.items.map((i) => i.rank)));
  }, [items]);

  const activeFilterCount = [
    filters.engine,
    filters.severity,
    filters.verification,
    filters.status,
    filters.subjectType !== 'all' ? filters.subjectType : '',
    debouncedQ,
  ].filter(Boolean).length;
  const findingCount = items.filter((i) => i.subjectType === 'finding').length;
  const chainCount = items.filter((i) => i.subjectType === 'exposure_chain').length;
  const canTriage = state.phase === 'ready' && state.me.role !== 'viewer';

  if (state.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Loading exposure priorities" rows={5} />
      </Card>
    );
  }
  if (state.phase === 'error') {
    return <ErrorState title="Exposure Center is not available" message={state.message} onRetry={() => void loadMe()} />;
  }
  if (state.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => void loadMe()} />;
  }

  return (
    <div className="flex flex-col gap-5">
      <section aria-label="Exposure summary" className="paper-panel p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="section-overline">Unified ranked exposures</p>
            <h2 className="mt-2 max-w-2xl text-balance font-display text-2xl font-medium leading-tight sm:text-[30px]">
              One priority list across four engines.
            </h2>
            <p className="mt-2 max-w-2xl text-[12px] leading-relaxed text-muted-foreground">
              Active findings and stored exposure chains ranked by the deterministic risk model. A high score means &ldquo;look here first&rdquo;; it
              is not a probability of compromise, and connected chains are not confirmed attack paths.
            </p>
            <div className="mt-3.5 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
              <span className="rounded-sm border border-border-strong bg-surface-2 px-2 py-1">
                Workspace: <span className="text-foreground">{state.me.organization.name}</span>
              </span>
              <span className="rounded-sm border border-border-strong bg-surface-2 px-2 py-1">
                Role: <span className="text-foreground">{titleCase(state.me.role)}</span>
              </span>
              {priorities ? (
                <span className="rounded-sm border border-border-strong bg-surface-2 px-2 py-1">
                  <span className="tabular text-foreground">{findingCount}</span> findings · <span className="tabular text-foreground">{chainCount}</span>{' '}
                  chains · model <span className="font-mono text-foreground">{priorities.algorithmVersion}</span>
                </span>
              ) : null}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => setAssetDialogOpen(true)}>
            <Building2 aria-hidden="true" />
            Assets &amp; context
          </Button>
          <Button variant="secondary" size="sm" onClick={refreshAll} disabled={listLoading}>
            <RefreshCw className={cn(listLoading && 'animate-spin')} aria-hidden="true" />
            Refresh
          </Button>
          <Button variant="outline" size="sm" onClick={() => void handleExport('json')} disabled={exporting !== null}>
            <FileJson aria-hidden="true" />
            {exporting === 'json' ? 'Exporting…' : 'Export JSON'}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void handleExport('markdown')} disabled={exporting !== null}>
            <FileText aria-hidden="true" />
            {exporting === 'markdown' ? 'Exporting…' : 'Export Markdown'}
          </Button>
          </div>
        </div>
      </section>

      {exportError ? <Alert variant="danger" title="Export failed">{exportError}</Alert> : null}

      {/* Filters */}
      <Card className="p-3">
        <div className="flex flex-col gap-2.5">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
              <Input
                aria-label="Search exposures"
                placeholder="Search by package, advisory, CVE or asset…"
                value={filters.q}
                onChange={(event) => setFilters((prev) => ({ ...prev, q: event.target.value }))}
                className="pl-8 pr-8"
              />
              {filters.q ? (
                <button
                  type="button"
                  aria-label="Clear search"
                  onClick={() => setFilters((prev) => ({ ...prev, q: '' }))}
                  className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-subtle hover:text-foreground"
                >
                  <X className="size-4" aria-hidden="true" />
                </button>
              ) : null}
            </div>
            <div className="flex items-center gap-2 text-[11px] text-subtle">
              <SlidersHorizontal className="size-3.5" aria-hidden="true" />
              {activeFilterCount > 0 ? `${activeFilterCount} active filter${activeFilterCount === 1 ? '' : 's'}` : 'No filters'}
              {activeFilterCount > 0 ? (
                <button
                  type="button"
                  className="text-info underline-offset-4 hover:underline"
                  onClick={() => {
                    setFilters(EMPTY_FILTERS);
                    setDebouncedQ('');
                  }}
                >
                  Clear all
                </button>
              ) : null}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2 lg:grid-cols-5">
            <FilterSelect label="Engine" value={filters.engine} onChange={(value) => setFilters((prev) => ({ ...prev, engine: value }))}>
              <option value="">All engines</option>
              <option value="vulntrace">VULNTRACE</option>
              <option value="privilege">PRIVILEGE</option>
              <option value="attackmap">ATTACKMAP</option>
              <option value="ghostprint">GHOSTPRINT</option>
            </FilterSelect>
            <FilterSelect label="Risk level" value={filters.severity} onChange={(value) => setFilters((prev) => ({ ...prev, severity: value }))}>
              <option value="">All risk levels</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {titleCase(s)}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect label="Verification" value={filters.verification} onChange={(value) => setFilters((prev) => ({ ...prev, verification: value }))}>
              <option value="">All verification states</option>
              {VERIFICATIONS.map((v) => (
                <option key={v} value={v}>
                  {titleCase(v)}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect label="Triage status" value={filters.status} onChange={(value) => setFilters((prev) => ({ ...prev, status: value }))}>
              <option value="">All statuses</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {titleCase(s)}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect
              label="Type"
              value={filters.subjectType}
              onChange={(value) => setFilters((prev) => ({ ...prev, subjectType: value as Filters['subjectType'] }))}
            >
              <option value="all">Findings and chains</option>
              <option value="finding">Findings only</option>
              <option value="exposure_chain">Exposure chains only</option>
            </FilterSelect>
          </div>
        </div>
      </Card>

      {listError ? (
        <ErrorState title="Priorities could not be loaded" message={listError} onRetry={() => void loadPriorities()} />
      ) : listLoading && !priorities ? (
        <Card>
          <LoadingState label="Ranking exposures" rows={5} />
        </Card>
      ) : !priorities || priorities.items.length === 0 ? (
        activeFilterCount === 0 ? (
          <EmptyState
            icon={<ShieldAlert aria-hidden="true" />}
            title="No exposure data yet"
            description="Upload an npm manifest in VULNTRACE, an access snapshot in PRIVILEGE, an infrastructure model in ATTACKMAP or exposure observations in GHOSTPRINT. All engines persist evidence and findings in the Intelligence Core, and the Exposure Prioritization Engine ranks them here together. ATTACKMAP potential paths are ranked as findings; they are not proof of compromise."
            action={
              <>
                <Button size="sm" onClick={onOpenVulntrace}>
                  Open VULNTRACE
                  <ArrowRight aria-hidden="true" />
                </Button>
                <Button size="sm" variant="secondary" onClick={onOpenPrivilege}>
                  <KeyRound aria-hidden="true" />
                  Open PRIVILEGE
                </Button>
                {onOpenAttackmap ? (
                  <Button size="sm" variant="secondary" onClick={onOpenAttackmap}>
                    Open ATTACKMAP
                  </Button>
                ) : null}
                {onOpenGhostprint ? (
                  <Button size="sm" variant="secondary" onClick={onOpenGhostprint}>
                    Open GHOSTPRINT
                  </Button>
                ) : null}
              </>
            }
          />
        ) : (
          <EmptyState title="No exposures match these filters" description="Adjust or clear the filters to see more results." />
        )
      ) : items.length === 0 ? (
        <EmptyState
          title="No items match these filters"
          description="The organization has exposures, but none match the current filter combination."
          action={
            <Button size="sm" variant="secondary" onClick={() => { setFilters(EMPTY_FILTERS); setDebouncedQ(''); }}>
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="flex flex-col gap-2" data-testid="priority-list">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 px-1 text-[11px] uppercase tracking-[0.08em] text-subtle">
            <span>
              Ranked exposures <span className="tabular text-muted-foreground">{items.length}</span>
              {listLoading ? <span className="ml-2 normal-case tracking-normal text-info">updating…</span> : null}
            </span>
            <span className="flex items-center gap-3">
              <span>Sorted by explainable risk score</span>
              <button
                type="button"
                aria-pressed={groupByAsset}
                onClick={() => setGroupByAsset((value) => !value)}
                className={cn(
                  'rounded border px-2 py-0.5 text-[10px] font-medium uppercase tracking-[0.08em] transition-colors',
                  groupByAsset ? 'border-info/40 bg-info-soft text-[#7fdcf0]' : 'border-border-strong bg-surface-2 text-muted-foreground hover:text-foreground',
                )}
              >
                Group by asset
              </button>
            </span>
          </div>
          {groupByAsset ? (
            <div className="flex flex-col gap-4" data-testid="priority-groups">
              {groups.map((group) => (
                <section key={group.key} className="flex flex-col gap-2" aria-label={`Asset group ${group.label}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-2/50 px-3 py-2">
                    <span className="flex min-w-0 items-center gap-2 text-[13px] font-medium text-foreground">
                      <Building2 className="size-3.5 shrink-0 text-subtle" aria-hidden="true" />
                      <span className="truncate">{group.label}</span>
                    </span>
                    <span className="text-[11px] text-subtle">
                      {group.items.length} item{group.items.length === 1 ? '' : 's'} · highest score{' '}
                      <span className="tabular font-mono text-muted-foreground">{Math.max(...group.items.map((i) => i.assessment.score))}</span>
                    </span>
                  </div>
                  <ul className="flex flex-col gap-2">
                    {group.items.map((item) => (
                      <PriorityRow
                        key={`${item.subjectType}-${item.subjectId}`}
                        item={item}
                        onSelect={() => {
                          if (item.subjectType === 'finding' && item.finding) setSelectedFindingId(item.finding.id);
                          else if (item.subjectType === 'exposure_chain') setSelectedChain(item);
                        }}
                      />
                    ))}
                  </ul>
                </section>
              ))}
            </div>
          ) : (
            <ul className="flex flex-col gap-2">
              {items.map((item) => (
                <PriorityRow
                  key={`${item.subjectType}-${item.subjectId}`}
                  item={item}
                  onSelect={() => {
                    if (item.subjectType === 'finding' && item.finding) setSelectedFindingId(item.finding.id);
                    else if (item.subjectType === 'exposure_chain') setSelectedChain(item);
                  }}
                />
              ))}
            </ul>
          )}
        </div>
      )}

      <FindingDetailDrawer
        findingId={selectedFindingId}
        onClose={() => setSelectedFindingId(null)}
        onChanged={refreshAll}
        canTriage={canTriage}
      />

      <AssetContextDialog
        open={assetDialogOpen}
        assetId={null}
        canEdit={canTriage}
        onClose={() => setAssetDialogOpen(false)}
        onChanged={() => refreshAll()}
      />

      <Dialog open={selectedChain !== null} onOpenChange={(open) => !open && setSelectedChain(null)}>
        <DialogContent className="max-h-[88vh] w-[calc(100vw-1.5rem)] max-w-2xl overflow-y-auto p-4 sm:p-6">
          {selectedChain?.chain ? (
            <>
              <DialogHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <VerificationBadge status={selectedChain.chain.verification} />
                  <Badge variant="outline">Exposure chain</Badge>
                  {(selectedChain.chain.engines ?? []).map((engine) => (
                    <Badge key={engine} variant="info">
                      {ENGINE_LABEL[engine] ?? engine}
                    </Badge>
                  ))}
                </div>
                <DialogTitle className="mt-1 text-base leading-snug">{selectedChain.chain.title}</DialogTitle>
                <DialogDescription>{selectedChain.chain.summary}</DialogDescription>
              </DialogHeader>
              <div className="flex flex-col gap-4">
                <div className="flex flex-col gap-2 rounded-lg border border-border bg-surface-2/40 p-4">
                  <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Path ({selectedChain.chain.nodeCount} nodes)</p>
                  <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
                    {selectedChain.chain.nodes.map((node, index) => (
                      <span key={node.id} className="flex items-center gap-1.5">
                        {index > 0 ? <ArrowRight className="size-3 text-subtle" aria-hidden="true" /> : null}
                        <span
                          className={cn(
                            'rounded border px-1.5 py-0.5',
                            node.kind === 'vulnerability'
                              ? 'border-danger/40 bg-danger-soft text-[#ffb3b5]'
                              : node.kind === 'software_package'
                                ? 'border-warning/35 bg-warning-soft text-[#f6d49a]'
                                : 'border-border-strong bg-surface-2 text-foreground',
                          )}
                        >
                          {node.label ?? node.id}
                        </span>
                      </span>
                    ))}
                  </div>
                  <p className="text-[12px] text-muted-foreground">
                    Connected component of stored relationships from {selectedChain.chain.findingIds.length} finding(s). It shows how exposures
                    combine in the stored data; it is not a confirmed attack path or an exploitability analysis.
                  </p>
                </div>
                {selectedChain.assessment ? (
                  <RiskPanel
                    assessment={selectedChain.assessment}
                    previousScore={selectedChain.assessment.previousScore}
                    title="Risk assessment (exposure chain)"
                  />
                ) : null}
                <div className="flex flex-wrap gap-2">
                  {selectedChain.chain.findingIds.map((id, index) => (
                    <Button
                      key={id}
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        setSelectedChain(null);
                        setSelectedFindingId(id);
                      }}
                    >
                      Open finding {selectedChain.chain?.findingIds.length === 1 ? '' : `#${index + 1}`}
                    </Button>
                  ))}
                </div>
              </div>
            </>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}

function FilterSelect({
  label,
  value,
  onChange,
  children,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  children: React.ReactNode;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</span>
      <Select value={value} onChange={(event) => onChange(event.target.value)} aria-label={label} className="h-8 text-[13px]">
        {children}
      </Select>
    </label>
  );
}

function PriorityRow({ item, onSelect }: { item: PriorityItem; onSelect: () => void }) {
  const isFinding = item.subjectType === 'finding';
  const title = isFinding ? (item.finding?.title ?? item.subjectId) : (item.chain?.title ?? item.subjectId);
  const summary = isFinding ? (item.finding?.description ?? '') : (item.chain?.summary ?? '');
  const finding = item.finding;
  const chain = item.chain;
  const engines = finding ? [finding.source.engine] : (chain?.engines ?? []);

  return (
    <li>
      <button
        type="button"
        onClick={onSelect}
        className="group flex w-full items-start gap-3 rounded-lg border border-border bg-card p-3 text-left transition-colors hover:border-border-strong hover:bg-surface-2/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:gap-4 sm:p-4"
        data-testid="priority-row"
        data-subject-type={item.subjectType}
      >
        <span
          className="tabular mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-2 font-mono text-sm font-semibold text-foreground"
          aria-label={`Rank ${item.rank}`}
        >
          {item.rank}
        </span>
        <span className="flex min-w-0 flex-1 flex-col gap-1.5">
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={item.assessment.severity} />
            {engines.map((engine) => (
              <Badge key={engine} variant={engine === 'privilege' ? 'info' : 'secondary'}>
                {ENGINE_LABEL[engine] ?? engine}
              </Badge>
            ))}
            {isFinding && finding && finding.severity !== item.assessment.severity ? (
              <span className="text-[11px] text-subtle">
                finding severity <span className="font-medium text-muted-foreground">{titleCase(finding.severity)}</span>
              </span>
            ) : null}
            {chain ? (
              <Badge variant="outline" className="gap-1">
                <ChevronDown className="size-3 -rotate-90" aria-hidden="true" />
                Connected chain · {chain.nodeCount} nodes
              </Badge>
            ) : null}
            {isFinding && finding?.tags.includes('transitive') ? <Badge variant="outline">Transitive</Badge> : null}
            {isFinding && finding?.tags.includes('direct') ? <Badge variant="outline">Direct</Badge> : null}
            {item.correlatedWith ? (
              <Badge variant="secondary" title="Shares a correlation key with another finding; counted once in prioritization">
                Correlated
              </Badge>
            ) : null}
          </span>
          <span className="line-clamp-2 text-[14px] font-semibold leading-snug tracking-[-0.005em] text-foreground">{title}</span>
          <span className="line-clamp-1 hidden text-[12px] leading-relaxed text-muted-foreground sm:block">{summary}</span>
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-subtle">
            {isFinding && finding ? (
              <>
                <VerificationBadge status={finding.verification} />
                <StatusIndicator status={finding.status} />
                <span>Detected {formatDateTime(finding.detectedAt)}</span>
              </>
            ) : null}
            {chain ? <VerificationBadge status={chain.verification} /> : null}
          </span>
        </span>
        <span className="flex shrink-0 flex-col items-end gap-1">
          <span className="flex items-baseline gap-1">
            <span className="tabular font-mono text-2xl font-semibold leading-none text-foreground">{item.assessment.score}</span>
            <span className="text-[10px] text-subtle">/100</span>
          </span>
          <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">risk · conf {Math.round(item.assessment.confidence * 100)}%</span>
          <ArrowRight className="mt-1 size-4 text-subtle transition-transform group-hover:translate-x-0.5 group-hover:text-foreground" aria-hidden="true" />
        </span>
      </button>
    </li>
  );
}

export { Download };
