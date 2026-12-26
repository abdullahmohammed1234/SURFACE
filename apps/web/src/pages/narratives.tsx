import { useCallback, useEffect, useState } from 'react';
import { ArrowRight, ExternalLink, FileText, Network, RefreshCw } from 'lucide-react';
import type { Severity, VerificationStatus } from '@surface/shared';
import type { PageId } from '@/components/domain/app-shell';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Select } from '@/components/ui/input';
import { LoadingState } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { FindingDetailDrawer } from '@/components/domain/finding-detail';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import { cn } from '@/lib/utils';

export interface Narrative {
  id: string;
  kind: 'shared_asset' | 'attack_path' | 'exposure_chain';
  title: string;
  summary: string;
  engines: string[];
  assets: Array<{ id: string; name: string; criticality?: string | null; route: string }>;
  findings: Array<{ id: string; title: string; engine: string; severity: string; verification: string; confidence: number; status: string; score: number | null; riskBand: string | null }>;
  evidence: Array<{ id: string; title: string; kind: string; engine: string | null; verification: string }>;
  relationships: Array<{ id: string; type: string; fromLabel: string; toLabel: string; verification: string; evidenceIds: string[] }>;
  steps: Array<{ title: string; detail: string; engine: string | null; evidenceIds: string[]; verification: string }>;
  confidence: number;
  verification: string;
  known: string[];
  unknown: string[];
  whyItMatters: string;
  actions: string[];
  score: number;
  rank: number;
  drillDown: { findingIds: string[]; assetIds: string[]; evidenceIds: string[]; relationshipIds: string[]; pathId?: string; chainId?: string };
  disclaimer: string;
}

interface NarrativesResponse {
  generatedAt: string;
  total: number;
  items: Narrative[];
  methodology: string;
}

const ENGINE_LABEL: Record<string, string> = { vulntrace: 'VULNTRACE', privilege: 'PRIVILEGE', attackmap: 'ATTACKMAP', ghostprint: 'GHOSTPRINT' };
const KIND_LABEL: Record<string, string> = { shared_asset: 'Shared asset', attack_path: 'Potential path', exposure_chain: 'Exposure chain' };

type LoadState = { phase: 'loading' } | { phase: 'error'; message: string } | { phase: 'ready'; data: NarrativesResponse };

export function NarrativesPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const [state, setState] = useState<LoadState>({ phase: 'loading' });
  const [engine, setEngine] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const load = useCallback(async () => {
    setState((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    try {
      const data = await apiFetch<NarrativesResponse>(`/narratives${engine ? `?engine=${engine}` : ''}`);
      setState({ phase: 'ready', data });
      setSelectedId((current) => (current && data.items.some((n) => n.id === current) ? current : data.items[0]?.id ?? null));
    } catch (error) {
      setState({ phase: 'error', message: error instanceof ApiError ? error.message : 'Narratives could not be loaded.' });
    }
  }, [engine]);

  useEffect(() => {
    // Fetch narratives when the engine filter or refresh key changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load, reloadKey]);

  if (state.phase === 'loading') return <Card><LoadingState label="Building evidence-backed narratives" rows={6} /></Card>;
  if (state.phase === 'error') return <ErrorState title="Narratives are not available" message={state.message} onRetry={() => void load()} />;

  const { data } = state;
  const selected = data.items.find((n) => n.id === selectedId) ?? data.items[0] ?? null;

  return (
    <div className="flex flex-col gap-5" data-testid="narratives-page">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="max-w-3xl text-[12px] leading-relaxed text-muted-foreground">{data.methodology}</p>
          <p className="mt-1 font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">
            {data.total} narrative(s) · deterministic · no external LLM required · ranked by existing risk score and confidence
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-[11px] text-subtle">
            Engine
            <Select aria-label="Filter narratives by engine" value={engine} onChange={(e) => setEngine(e.target.value)} className="h-8 w-40 text-[12px]">
              <option value="">All engines</option>
              {Object.entries(ENGINE_LABEL).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
            </Select>
          </label>
          <Button size="sm" variant="secondary" onClick={() => setReloadKey((k) => k + 1)}>
            <RefreshCw aria-hidden="true" />
            Refresh
          </Button>
        </div>
      </div>

      <Alert variant="info" title="How to read a narrative">
        Correlations connect stored findings only through explicit shared assets, exposure chains or modeled potential paths. Verified facts,
        inferred correlations and potential paths stay distinct. No narrative asserts compromise, exploitation or attacker control.
      </Alert>

      {data.items.length === 0 ? (
        <EmptyState
          icon={<FileText aria-hidden="true" />}
          title={engine ? 'No narratives for this engine' : 'No cross-engine narratives yet'}
          description="A narrative appears only when stored evidence connects at least two engines through a shared asset, an exposure chain or a potential ATTACKMAP path with cross-engine supporting findings. Import and analyze multiple engines to create real correlations."
          action={engine ? <Button size="sm" variant="secondary" onClick={() => setEngine('')}>Clear engine filter</Button> : <Button size="sm" onClick={() => onNavigate('exposure')}>Open Exposure Center</Button>}
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[340px_1fr]">
          <ol className="flex flex-col gap-px border border-border bg-border" aria-label="Narrative list">
            {data.items.map((n) => (
              <li key={n.id} className="bg-card">
                <button
                  type="button"
                  onClick={() => setSelectedId(n.id)}
                  aria-current={n.id === selected?.id ? 'true' : undefined}
                  className={cn('flex w-full flex-col gap-1.5 p-4 text-left transition-colors', n.id === selected?.id ? 'bg-primary/10' : 'hover:bg-surface-2')}
                >
                  <span className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-[10px] text-primary">#{n.rank}</span>
                    <Badge variant="outline">{KIND_LABEL[n.kind] ?? n.kind}</Badge>
                    <VerificationBadge status={n.verification as VerificationStatus} />
                  </span>
                  <span className="text-[13px] font-semibold leading-snug text-foreground">{n.title}</span>
                  <span className="flex flex-wrap items-center gap-1.5">
                    {n.engines.map((e) => <Badge key={e} variant="secondary" className="font-mono text-[10px]">{ENGINE_LABEL[e] ?? e}</Badge>)}
                  </span>
                  <span className="flex items-center justify-between font-mono text-[10px] text-subtle">
                    <span>score {n.score} · confidence {Math.round(n.confidence * 100)}%</span>
                    <ArrowRight className="size-3.5" aria-hidden="true" />
                  </span>
                </button>
              </li>
            ))}
          </ol>

          {selected ? <NarrativeDetail narrative={selected} onNavigate={onNavigate} onOpenFinding={setSelectedFindingId} /> : null}
        </div>
      )}

      <FindingDetailDrawer findingId={selectedFindingId} onClose={() => setSelectedFindingId(null)} onChanged={() => setReloadKey((k) => k + 1)} />
    </div>
  );
}

function NarrativeDetail({ narrative: n, onNavigate, onOpenFinding }: { narrative: Narrative; onNavigate: (page: PageId) => void; onOpenFinding: (id: string) => void }) {
  const primaryEngineRoute = (n.engines.find((e) => e !== 'attackmap') ?? n.engines[0] ?? 'overview') as PageId;
  return (
    <article className="flex flex-col gap-5 border border-border-strong bg-card p-5 sm:p-6" data-testid="narrative-detail">
      <header className="flex flex-col gap-2 border-b border-border pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-[10px] text-primary">Narrative #{n.rank}</span>
          <Badge variant="outline">{KIND_LABEL[n.kind] ?? n.kind}</Badge>
          {n.engines.map((e) => <Badge key={e} variant="secondary" className="font-mono text-[10px]">{ENGINE_LABEL[e] ?? e}</Badge>)}
          <VerificationBadge status={n.verification as VerificationStatus} />
          <span className="ml-auto font-mono text-[11px] text-subtle">priority {n.score} · confidence {Math.round(n.confidence * 100)}%</span>
        </div>
        <h2 className="font-display text-2xl font-medium leading-tight">{n.title}</h2>
        <p className="text-[13px] leading-relaxed text-muted-foreground">{n.summary}</p>
        <p className="text-[11px] leading-relaxed text-subtle">{n.disclaimer}</p>
      </header>

      <section className="grid gap-4 sm:grid-cols-2">
        <div>
          <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Why it matters</h3>
          <p className="mt-1.5 text-[13px] leading-relaxed text-foreground">{n.whyItMatters}</p>
        </div>
        <div>
          <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Suggested actions</h3>
          <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-4 text-[12px] leading-relaxed text-muted-foreground">
            {n.actions.map((a, i) => <li key={`${i}-${a}`}>{a}</li>)}
          </ul>
        </div>
      </section>

      <section>
        <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Step-by-step correlation</h3>
        <ol className="mt-2 flex flex-col gap-px border border-border bg-border">
          {n.steps.map((step, index) => (
            <li key={`${index}-${step.title}`} className="grid grid-cols-[1.75rem_1fr] gap-2 bg-surface-2 p-3">
              <span className="font-mono text-[11px] text-primary">{String(index + 1).padStart(2, '0')}</span>
              <span>
                <span className="flex flex-wrap items-center gap-2 text-[12px] font-medium text-foreground">
                  {step.title}
                  <span className="font-mono text-[10px] font-normal text-subtle">{step.verification}</span>
                  {step.evidenceIds.length > 0 ? <span className="font-mono text-[10px] font-normal text-subtle">{step.evidenceIds.length} evidence</span> : null}
                </span>
                <span className="mt-0.5 block text-[12px] leading-relaxed text-muted-foreground">{step.detail}</span>
              </span>
            </li>
          ))}
        </ol>
      </section>

      <div className="grid gap-4 sm:grid-cols-2">
        <section>
          <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Known from stored evidence</h3>
          <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-4 text-[12px] leading-relaxed text-muted-foreground">
            {n.known.map((k, i) => <li key={`k-${i}`}>{k}</li>)}
          </ul>
        </section>
        <section>
          <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Unknown or not established</h3>
          <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-4 text-[12px] leading-relaxed text-muted-foreground">
            {n.unknown.map((u, i) => <li key={`u-${i}`}>{u}</li>)}
          </ul>
        </section>
      </div>

      <section>
        <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Findings and assets</h3>
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          {n.findings.map((f) => (
            <button key={f.id} type="button" onClick={() => onOpenFinding(f.id)} className="flex flex-col gap-1 border border-border bg-surface-2 p-3 text-left transition-colors hover:border-border-strong">
              <span className="flex flex-wrap items-center gap-1.5">
                <Badge variant="outline" className="font-mono text-[10px]">{ENGINE_LABEL[f.engine] ?? f.engine}</Badge>
                <SeverityBadge severity={f.severity as Severity} />
                <VerificationBadge status={f.verification as VerificationStatus} />
              </span>
              <span className="text-[12px] font-medium leading-snug text-foreground">{f.title}</span>
              <span className="font-mono text-[10px] text-subtle">score {f.score ?? '—'} · confidence {Math.round(f.confidence * 100)}% · {f.status}</span>
            </button>
          ))}
        </div>
        {n.assets.length > 0 ? (
          <div className="mt-2 flex flex-wrap gap-2">
            {n.assets.map((a) => (
              <button key={a.id} type="button" onClick={() => onNavigate(a.route === 'graph' ? 'graph' : a.route === 'attackmap' ? 'attackmap' : 'exposure')} className="border border-border px-2.5 py-1 text-[11px] text-muted-foreground hover:border-border-strong hover:text-foreground">
                Asset: {a.name}{a.criticality ? ` · ${a.criticality}` : ''}
              </button>
            ))}
          </div>
        ) : null}
      </section>

      <section>
        <h3 className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Supporting evidence and relationships</h3>
        {n.evidence.length === 0 ? <p className="mt-1.5 text-[12px] text-muted-foreground">No evidence records are stored for this correlation. Missing evidence is not proof of absence.</p> : (
          <ul className="mt-2 flex flex-col divide-y divide-border border border-border">
            {n.evidence.map((ev) => (
              <li key={ev.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-[12px]">
                <span className="font-mono text-[10px] text-subtle">{ev.id}</span>
                <span className="min-w-0 flex-1 truncate text-foreground">{ev.title}</span>
                <span className="text-[11px] text-muted-foreground">{ev.kind}{ev.engine ? ` · ${ENGINE_LABEL[ev.engine] ?? ev.engine}` : ''} · {ev.verification}</span>
              </li>
            ))}
          </ul>
        )}
        {n.relationships.length > 0 ? (
          <ul className="mt-2 flex flex-col gap-1 text-[12px] text-muted-foreground">
            {n.relationships.slice(0, 8).map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-2 border border-border bg-surface-2 px-3 py-2">
                <Network className="size-3.5 text-subtle" aria-hidden="true" />
                <span className="text-foreground">{r.fromLabel} → {r.toLabel}</span>
                <span className="font-mono text-[10px] text-subtle">{r.type} · {r.verification} · {r.evidenceIds.length} evidence</span>
              </li>
            ))}
          </ul>
        ) : null}
      </section>

      <footer className="flex flex-wrap gap-2 border-t border-border pt-4">
        <Button size="sm" variant="secondary" onClick={() => onOpenFinding(n.findings[0]?.id ?? '')} disabled={!n.findings[0]}>
          <ExternalLink aria-hidden="true" />
          Open first finding
        </Button>
        <Button size="sm" variant="outline" onClick={() => onNavigate(primaryEngineRoute)}>Open engine workspace</Button>
        {n.kind === 'attack_path' ? <Button size="sm" variant="outline" onClick={() => onNavigate('attackmap')}>Open ATTACKMAP paths</Button> : null}
        {n.kind === 'shared_asset' ? <Button size="sm" variant="outline" onClick={() => onNavigate('graph')}>Open graph</Button> : null}
        <Button size="sm" variant="outline" onClick={() => onNavigate('exposure')}>Open Exposure Center</Button>
      </footer>
    </article>
  );
}
