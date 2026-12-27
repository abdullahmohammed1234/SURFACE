import { useCallback, useEffect, useMemo, useState } from 'react';
import type { FormEvent } from 'react';
import { ArrowRight, Building2, CheckCircle2, Clock, History, RefreshCw, Search, Wrench } from 'lucide-react';
import type { Evidence, Finding, RemediationStatus, Severity, VerificationStatus } from '@surface/shared';
import type { StoredAssessment } from '@/lib/api-types';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input, Select, Textarea } from '@/components/ui/input';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { EvidencePanel } from '@/components/domain/evidence-panel';
import { RiskPanel } from '@/components/domain/risk-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

interface QueueItem {
  findingId: string;
  title: string;
  engine: string;
  category: string;
  severity: string;
  status: string;
  verification: string;
  confidence: number;
  detectedAt: string;
  updatedAt: string;
  score: number;
  riskBand: string;
  rank: number;
  explanation: string;
  factors: Array<{ code: string; label: string; value: number; explanation: string }>;
  asset: { id: string; name: string; criticality: string; owner: string | null; environment: string | null } | null;
  recommendation: string;
  evidenceIds: string[];
  historyCount: number;
  noteCount: number;
}

interface QueueResponse {
  generatedAt: string;
  algorithmVersion: string;
  canTriage: boolean;
  statuses: string[];
  summary: { active: number; open: number; triaged: number; inRemediation: number; resolved: number; acceptedRisk: number; falsePositive: number; withoutOwner: number };
  items: QueueItem[];
  definitions: Record<string, string>;
}

interface RemediationDetail {
  finding: Finding;
  evidence: Evidence[];
  assessment: StoredAssessment | null;
  queueItem: QueueItem | null;
  notes: Array<{ id: string; authorUserId: string; authorName: string | null; note: string; createdAt: string }>;
  history: Array<{ id: string; action: string; actorUserId: string | null; actorName: string | null; metadata: Record<string, unknown>; createdAt: string }>;
  related: Array<{ id: string; title: string; engine: string; severity: string; status: string; verification: string }>;
  canTriage: boolean;
}

const ENGINE_LABEL: Record<string, string> = { vulntrace: 'VULNTRACE', privilege: 'PRIVILEGE', attackmap: 'ATTACKMAP', ghostprint: 'GHOSTPRINT' };
const STATUSES = ['open', 'triaged', 'in_remediation', 'resolved', 'accepted_risk', 'false_positive'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

type QueueState = { phase: 'loading' } | { phase: 'error'; message: string } | { phase: 'ready'; data: QueueResponse };

export function RemediationPage() {
  const [state, setState] = useState<QueueState>({ phase: 'loading' });
  const [filters, setFilters] = useState({ q: '', engine: '', severity: '', status: '', asset: 'all' });
  const [groupByAsset, setGroupByAsset] = useState(false);
  const [sort, setSort] = useState<'priority' | 'score' | 'severity'>('priority');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [refreshTick, setRefreshTick] = useState(0);

  const load = useCallback(async () => {
    setState((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    try {
      const data = await apiFetch<QueueResponse>('/remediation/queue');
      setState({ phase: 'ready', data });
      setSelectedId((current) => current ?? data.items[0]?.findingId ?? null);
    } catch (error) {
      setState({ phase: 'error', message: error instanceof ApiError ? error.message : 'The remediation queue could not be loaded.' });
    }
  }, []);

  useEffect(() => {
    // Fetch the queue on mount and when a triage change asks for a refresh.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load, reloadKey]);

  const items = useMemo(() => (state.phase === 'ready' ? state.data.items : []), [state]);
  const assets = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of items) if (item.asset) map.set(item.asset.id, item.asset.name);
    return [...map.entries()];
  }, [items]);

  const filtered = useMemo(() => {
    const q = filters.q.trim().toLowerCase();
    let list = items.filter((item) => {
      if (filters.engine && item.engine !== filters.engine) return false;
      if (filters.severity && item.severity !== filters.severity && item.riskBand !== filters.severity) return false;
      if (filters.status && item.status !== filters.status) return false;
      if (filters.asset !== 'all' && item.asset?.id !== filters.asset) return false;
      if (q && !`${item.title} ${item.engine} ${item.asset?.name ?? ''} ${item.recommendation}`.toLowerCase().includes(q)) return false;
      return true;
    });
    if (sort === 'score') list = [...list].sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));
    else if (sort === 'severity') {
      const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      list = [...list].sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || b.score - a.score);
    }
    return list;
  }, [items, filters, sort]);

  const grouped = useMemo(() => {
    const map = new Map<string, { key: string; label: string; items: QueueItem[] }>();
    for (const item of filtered) {
      const key = item.asset?.id ?? '__none__';
      const label = item.asset ? item.asset.name : 'No linked asset';
      const group = map.get(key) ?? { key, label, items: [] };
      group.items.push(item);
      map.set(key, group);
    }
    return [...map.values()].sort((a, b) => Math.min(...a.items.map((i) => i.rank)) - Math.min(...b.items.map((i) => i.rank)));
  }, [filtered]);

  const activeFilterCount = [filters.engine, filters.severity, filters.status, filters.asset !== 'all' ? filters.asset : '', filters.q.trim()].filter(Boolean).length;

  if (state.phase === 'loading') return <Card><LoadingState label="Loading remediation queue" rows={6} /></Card>;
  if (state.phase === 'error') return <ErrorState title="Remediation queue is not available" message={state.message} onRetry={() => setReloadKey((k) => k + 1)} />;

  const { data } = state;

  return (
    <div className="flex flex-col gap-5" data-testid="remediation-page">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <p className="max-w-3xl text-[12px] leading-relaxed text-muted-foreground">
          Active findings from all four engines, ranked by the existing deterministic risk model. Status changes use the existing triage API, preserve
          audit history and trigger ATTACKMAP reconciliation when a supporting finding changes eligibility.
        </p>
        <Button size="sm" variant="secondary" onClick={() => setReloadKey((k) => k + 1)}>
          <RefreshCw aria-hidden="true" />
          Refresh
        </Button>
      </div>

      <div className="grid gap-px border border-border bg-border grid-cols-2 sm:grid-cols-3 lg:grid-cols-6" data-testid="remediation-summary">
        <Summary label="Active" value={data.summary.active} hint="Open, triaged or in remediation" />
        <Summary label="Open" value={data.summary.open} hint="Not yet triaged" />
        <Summary label="Triaged" value={data.summary.triaged} hint="Under investigation" />
        <Summary label="In remediation" value={data.summary.inRemediation} hint="Remediation work started" />
        <Summary label="Resolved" value={data.summary.resolved} hint="Closed as resolved" />
        <Summary label="Without owner" value={data.summary.withoutOwner} hint="Active findings whose linked asset has no recorded owner" />
      </div>

      {!data.canTriage ? (
        <Alert variant="info" title="Read-only workspace role">
          Your role can review findings but cannot change remediation status or add notes. Ask a workspace owner or administrator for triage access.
        </Alert>
      ) : null}

      <Card className="p-3 no-print">
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
          <label className="flex flex-col gap-1 sm:col-span-2">
            <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">Search findings</span>
            <span className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-subtle" aria-hidden="true" />
              <Input aria-label="Search remediation queue" placeholder="Finding, asset or recommendation…" value={filters.q} onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value }))} className="h-8 pl-8 text-[12px]" />
            </span>
          </label>
          <Filter label="Engine" value={filters.engine} onChange={(v) => setFilters((f) => ({ ...f, engine: v }))}>
            <option value="">All engines</option>
            {Object.entries(ENGINE_LABEL).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </Filter>
          <Filter label="Severity" value={filters.severity} onChange={(v) => setFilters((f) => ({ ...f, severity: v }))}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}
          </Filter>
          <Filter label="Status" value={filters.status} onChange={(v) => setFilters((f) => ({ ...f, status: v }))}>
            <option value="">All active statuses</option>
            {STATUSES.slice(0, 3).map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}
          </Filter>
          <Filter label="Asset" value={filters.asset} onChange={(v) => setFilters((f) => ({ ...f, asset: v }))}>
            <option value="all">All assets</option>
            {assets.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </Filter>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] text-subtle">
          <label className="flex items-center gap-1.5">
            Sort
            <Select aria-label="Sort remediation queue" value={sort} onChange={(e) => setSort(e.target.value as typeof sort)} className="h-7 w-36 text-[11px]">
              <option value="priority">Risk priority (rank)</option>
              <option value="score">Score (high to low)</option>
              <option value="severity">Severity</option>
            </Select>
          </label>
          <button type="button" aria-pressed={groupByAsset} onClick={() => setGroupByAsset((v) => !v)} className={cn('rounded border px-2 py-1 uppercase tracking-[0.08em] transition-colors', groupByAsset ? 'border-primary/50 bg-primary/10 text-primary' : 'border-border-strong text-muted-foreground hover:text-foreground')}>
            Group by asset
          </button>
          {activeFilterCount > 0 ? (
            <button type="button" className="text-primary hover:underline" onClick={() => setFilters({ q: '', engine: '', severity: '', status: '', asset: 'all' })}>
              Clear {activeFilterCount} filter{activeFilterCount === 1 ? '' : 's'}
            </button>
          ) : null}
          <span className="ml-auto tabular font-mono">{filtered.length} of {items.length} active finding(s)</span>
        </div>
      </Card>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)]">
        <section aria-label="Remediation queue" className="flex min-w-0 flex-col gap-2">
          {items.length === 0 ? (
            <EmptyState
              icon={<Wrench aria-hidden="true" />}
              title="No active findings to remediate"
              description="When an engine produces open findings, they appear here ranked by the shared risk model. Resolved and accepted-risk findings stay in each finding's history."
            />
          ) : filtered.length === 0 ? (
            <EmptyState title="No findings match these filters" description="Adjust or clear the filters." action={<Button size="sm" variant="secondary" onClick={() => setFilters({ q: '', engine: '', severity: '', status: '', asset: 'all' })}>Clear filters</Button>} />
          ) : groupByAsset ? (
            grouped.map((group) => (
              <div key={group.key} className="flex flex-col gap-1">
                <div className="flex items-center gap-2 border-b border-border pb-1 pt-2 text-[11px] text-muted-foreground">
                  <Building2 className="size-3.5" aria-hidden="true" />
                  <span className="font-medium text-foreground">{group.label}</span>
                  <span className="tabular font-mono text-subtle">{group.items.length}</span>
                </div>
                {group.items.map((item) => <QueueRow key={item.findingId} item={item} selected={item.findingId === selectedId} onSelect={() => setSelectedId(item.findingId)} />)}
              </div>
            ))
          ) : (
            <ul className="flex flex-col gap-px border border-border bg-border">
              {filtered.map((item) => <QueueRow key={item.findingId} item={item} selected={item.findingId === selectedId} onSelect={() => setSelectedId(item.findingId)} />)}
            </ul>
          )}
        </section>

        <section aria-label="Remediation detail" className="min-w-0">
          {selectedId ? (
            <RemediationDetailPanel
              key={selectedId}
              findingId={selectedId}
              refreshTick={refreshTick}
              onChanged={() => {
                setReloadKey((k) => k + 1);
                setRefreshTick((t) => t + 1);
              }}
            />
          ) : (
            <Card className="p-6 text-[13px] text-muted-foreground">Select a finding to review evidence, recommendation, status and history.</Card>
          )}
        </section>
      </div>
    </div>
  );
}

function RemediationDetailPanel({ findingId, onChanged, refreshTick }: { findingId: string; onChanged: () => void; refreshTick: number }) {
  const [detail, setDetail] = useState<RemediationDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState('');
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [confirmClose, setConfirmClose] = useState<string | null>(null);
  const [localTick, setLocalTick] = useState(0);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<RemediationDetail>(`/findings/${encodeURIComponent(findingId)}/remediation`);
      setDetail(res);
      setStatus(res.finding.status);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Finding remediation detail could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    // Reload detail after a status update or when another row triggers a refresh.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load, refreshTick, localTick]);

  async function submitSave(trimmed: string, statusUnchanged: boolean) {
    setSaving(true);
    setSaveError(null);
    setSuccess(null);
    try {
      await apiFetch(`/findings/${encodeURIComponent(findingId)}/triage`, {
        method: 'PATCH',
        body: JSON.stringify({ status, ...(trimmed ? { note: trimmed } : {}) }),
      });
      setNote('');
      setConfirmClose(null);
      setSuccess(statusUnchanged ? 'Note recorded.' : `Status updated to ${titleCase(status)}${trimmed ? ' with a note' : ''}.`);
      setLocalTick((t) => t + 1);
      onChanged();
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.message : 'The remediation update could not be saved.');
    } finally {
      setSaving(false);
    }
  }

  async function handleSave(event: FormEvent) {
    event.preventDefault();
    if (!detail) return;
    setSaveError(null);
    setSuccess(null);
    const trimmed = note.trim();
    if (status === detail.finding.status && !trimmed) {
      setSaveError('Change the status or add a remediation note before saving.');
      return;
    }
    // Closing a finding changes open risk priority and can reconcile ATTACKMAP paths.
    // Ask for an explicit second click before the request is sent.
    const closing = ['resolved', 'accepted_risk', 'false_positive'].includes(status) && status !== detail.finding.status;
    if (closing && confirmClose !== status) {
      setConfirmClose(status);
      return;
    }
    await submitSave(trimmed, status === detail.finding.status);
  }

  if (loading && !detail) return <Card><LoadingState label="Loading finding remediation detail" rows={5} /></Card>;
  if (error && !detail) return <ErrorState title="Finding detail is not available" message={error} onRetry={() => void load()} />;
  if (!detail) return null;

  const finding = detail.finding;
  const item = detail.queueItem;
  const relatedFindings = detail.related;

  return (
    <Card className="flex flex-col gap-4 p-4 sm:p-5" data-testid="remediation-detail">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className="font-mono text-[10px]">{ENGINE_LABEL[finding.source.engine] ?? finding.source.engine}</Badge>
        <SeverityBadge severity={finding.severity as Severity} />
        <VerificationBadge status={finding.verification as VerificationStatus} />
        <StatusIndicator status={finding.status as RemediationStatus} />
        {finding.evidenceIds.length > 0 ? <span className="ml-auto font-mono text-[10px] text-subtle">{finding.evidenceIds.length} evidence</span> : null}
      </div>
      <div>
        <h2 className="font-display text-xl font-medium leading-snug">{finding.title}</h2>
        <p className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">{finding.description}</p>
      </div>

      <section>
        <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">What was identified and why it matters</h3>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          {finding.category === 'vulnerability'
            ? 'A package version in the uploaded manifest matches a known vulnerability advisory. The finding is evidence of potential software exposure, not proof that it has been exploited.'
            : finding.category === 'access_risk'
              ? 'Documented least-privilege rules flag this access configuration as risky. The finding is inferred from the uploaded snapshot; the role or policy owner must confirm the change.'
              : finding.category === 'attack_path'
                ? 'ATTACKMAP models this as a potential infrastructure path from imported relationships and supporting findings. It is not a confirmed attack or proof of compromise.'
                : 'GHOSTPRINT rules derive this finding from authorized exposure observations. Public exposure alone does not imply compromise.'}
        </p>
        <p className="mt-1.5 text-[12px] leading-relaxed text-muted-foreground">Confidence {Math.round(finding.confidence * 100)}% · detected {formatDateTime(finding.detectedAt)} · updated {formatDateTime(finding.updatedAt)}.</p>
        {finding.affectedEntities.length > 0 ? (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {finding.affectedEntities.map((entity) => (
              <Badge key={`${entity.kind}:${entity.id}`} variant="outline">
                {titleCase(entity.kind)}: {entity.label ?? entity.id}
              </Badge>
            ))}
          </div>
        ) : null}
      </section>

      {detail.assessment ? (
        <RiskPanel assessment={detail.assessment} previousScore={detail.assessment.previousScore} title="Why this is prioritized" />
      ) : (
        <Alert variant="info" title="No current risk assessment">Closed findings keep their stored evidence and history but are excluded from open risk priority.</Alert>
      )}

      {item ? (
        <section>
          <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Recommended remediation</h3>
          <p className="mt-1 text-[13px] leading-relaxed text-foreground">{item.recommendation}</p>
          <p className="mt-1 text-[11px] text-subtle">
            {item.asset ? `Linked asset: ${item.asset.name}${item.asset.owner ? ` · owner ${item.asset.owner}` : ' · no owner recorded'}` : 'No linked asset. Ownership is not modeled for this finding type.'}
          </p>
        </section>
      ) : null}

      <section>
        <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Supporting evidence</h3>
        <div className="mt-2">
          <EvidencePanel evidence={detail.evidence} />
        </div>
      </section>

      {relatedFindings.length > 0 ? (
        <section>
          <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Related findings on shared entities</h3>
          <ul className="mt-2 flex flex-col divide-y divide-border border border-border">
            {relatedFindings.map((rel) => (
              <li key={rel.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-[12px]">
                <Badge variant="outline" className="font-mono text-[10px]">{ENGINE_LABEL[rel.engine] ?? rel.engine}</Badge>
                <span className="min-w-0 flex-1 text-foreground">{rel.title}</span>
                <span className="text-[11px] text-subtle">{rel.status} · {rel.verification}</span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <form onSubmit={handleSave} className="flex flex-col gap-3 border-t border-border pt-4" data-testid="remediation-form">
        <h3 className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">
          <Wrench className="size-3.5" aria-hidden="true" />
          Remediation workflow
        </h3>
        {!detail.canTriage ? (
          <p className="text-[12px] text-muted-foreground">Your role can review this finding but cannot change status or add notes.</p>
        ) : (
          <>
            <label className="flex flex-col gap-1">
              <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">Status</span>
              <Select aria-label="Remediation status" value={status} onChange={(e) => { setStatus(e.target.value); setConfirmClose(null); }}>
                {STATUSES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}
              </Select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">Remediation note (optional)</span>
              <Textarea aria-label="Remediation note" value={note} onChange={(e) => { setNote(e.target.value); setConfirmClose(null); }} maxLength={2000} placeholder="Record the decision, owner, ticket or verification detail…" />
            </label>
            {saveError ? <Alert variant="danger" title="Update failed">{saveError}</Alert> : null}
            {success ? <Alert variant="success" title="Remediation updated"><span className="flex items-center gap-1.5"><CheckCircle2 className="size-3.5" aria-hidden="true" />{success}</span></Alert> : null}
            {confirmClose === status ? (
              <div role="group" aria-label="Confirm closing finding" className="rounded-md border border-warning/40 bg-warning-soft/50 p-3">
                <p className="text-[12px] font-medium text-foreground">Close this finding as {titleCase(status)}?</p>
                <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
                  This removes it from open risk priority and may trigger ATTACKMAP path reconciliation. The change is written to the audit log and
                  kept in history.
                </p>
                <div className="mt-2.5 flex flex-wrap gap-2">
                  <Button type="button" size="sm" disabled={saving} onClick={() => void submitSave(note.trim(), false)}>
                    {saving ? <Spinner /> : <CheckCircle2 aria-hidden="true" />}
                    Confirm &amp; save
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={saving} onClick={() => setConfirmClose(null)}>
                    Cancel
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                <Button type="submit" size="sm" disabled={saving}>
                  {saving ? <Spinner /> : <CheckCircle2 aria-hidden="true" />}
                  Save remediation update
                </Button>
                {(['triaged', 'in_remediation', 'resolved'] as const).map((quick) => (
                  <Button key={quick} type="button" size="sm" variant="outline" disabled={saving || (status === quick && !note.trim())} onClick={() => { setStatus(quick); setConfirmClose(null); }}>
                    {titleCase(quick)}
                  </Button>
                ))}
              </div>
            )}
            <p className="text-[11px] leading-relaxed text-subtle">Status changes are recorded in the audit log. Resolving or reopening a supporting VULNTRACE or PRIVILEGE finding may trigger ATTACKMAP path reconciliation.</p>
          </>
        )}
      </form>

      <section>
        <h3 className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">
          <Clock className="size-3.5" aria-hidden="true" />
          Remediation history
        </h3>
        {detail.history.length === 0 ? <p className="mt-1.5 text-[12px] text-muted-foreground">No recorded status changes or notes yet.</p> : (
          <ol className="mt-2 flex flex-col divide-y divide-border border border-border">
            {detail.history.map((entry) => (
              <li key={entry.id} className="flex items-start gap-2 px-3 py-2 text-[12px]">
                <History className="mt-0.5 size-3.5 shrink-0 text-subtle" aria-hidden="true" />
                <span className="min-w-0 flex-1">
                  <span className="block text-foreground">
                    {entry.action === 'finding.note_added' ? 'Remediation note added' : `Status changed${entry.metadata.from ? ` from ${String(entry.metadata.from)}` : ''}${entry.metadata.to ? ` to ${String(entry.metadata.to)}` : ''}`}
                  </span>
                  <span className="block font-mono text-[10px] text-subtle">{formatDateTime(entry.createdAt)}{entry.actorName ? ` · ${entry.actorName}` : ''}</span>
                </span>
              </li>
            ))}
          </ol>
        )}
        {detail.notes.length > 0 ? (
          <ul className="mt-2 flex flex-col gap-2">
            {detail.notes.map((n) => (
              <li key={n.id} className="border-l-2 border-primary/60 bg-surface-2 px-3 py-2 text-[12px]">
                <p className="whitespace-pre-wrap text-foreground">{n.note}</p>
                <p className="mt-1 font-mono text-[10px] text-subtle">{formatDateTime(n.createdAt)}{n.authorName ? ` · ${n.authorName}` : ''}</p>
              </li>
            ))}
          </ul>
        ) : null}
      </section>
    </Card>
  );
}

function QueueRow({ item, selected, onSelect }: { item: QueueItem; selected: boolean; onSelect: () => void }) {
  return (
    <li className="bg-card">
      <button
        type="button"
        onClick={onSelect}
        aria-current={selected ? 'true' : undefined}
        className={cn('flex w-full items-start gap-3 p-3 text-left transition-colors', selected ? 'bg-primary/10' : 'hover:bg-surface-2')}
        data-testid="remediation-row"
      >
        <span className="tabular mt-0.5 flex size-7 shrink-0 items-center justify-center border border-border-strong bg-surface-2 font-mono text-[11px] text-muted-foreground" aria-label={`Rank ${item.rank}`}>{item.rank}</span>
        <span className="flex min-w-0 flex-1 flex-col gap-1">
          <span className="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" className="font-mono text-[10px]">{ENGINE_LABEL[item.engine] ?? item.engine}</Badge>
            <SeverityBadge severity={item.severity as Severity} />
            <StatusIndicator status={item.status as RemediationStatus} />
          </span>
          <span className="line-clamp-2 text-[13px] font-medium leading-snug text-foreground">{item.title}</span>
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-subtle">
            {item.asset ? <span>{item.asset.name}{item.asset.owner ? ` · ${item.asset.owner}` : ' · no owner'}</span> : <span>No linked asset</span>}
            <span>{item.historyCount} status change(s)</span>
            {item.noteCount > 0 ? <span>{item.noteCount} note(s)</span> : null}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-1 font-mono text-lg font-semibold leading-none">
          {item.score}
          <ArrowRight className="size-3.5 text-subtle" aria-hidden="true" />
        </span>
      </button>
    </li>
  );
}

function Summary({ label, value, hint }: { label: string; value: number; hint: string }) {
  return (
    <div className="bg-card p-3" title={hint}>
      <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">{label}</p>
      <p className="tabular mt-1 font-mono text-2xl font-medium leading-none">{value}</p>
      <p className="mt-1.5 text-[10px] leading-relaxed text-muted-foreground">{hint}</p>
    </div>
  );
}

function Filter({ label, value, onChange, children }: { label: string; value: string; onChange: (v: string) => void; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">{label}</span>
      <Select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className="h-8 text-[12px]">{children}</Select>
    </label>
  );
}
