import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowRight, Network, RefreshCw, Search } from 'lucide-react';
import type { GraphNode, GraphSnapshot } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Select } from '@/components/ui/input';
import { LoadingState } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { AuthPanel } from '@/components/domain/auth-panel';
import { GraphContainer } from '@/components/domain/graph-container';
import { VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

const ENGINE_LABEL: Record<string, string> = { vulntrace: 'VULNTRACE', privilege: 'PRIVILEGE', ghostprint: 'GHOSTPRINT', attackmap: 'ATTACKMAP' };
type EngineFilter = 'all' | 'vulntrace' | 'privilege' | 'attackmap' | 'ghostprint';
const ENGINE_FILTERS: Array<{ id: EngineFilter; label: string }> = [
  { id: 'all', label: 'All engines' },
  { id: 'vulntrace', label: 'VULNTRACE' },
  { id: 'privilege', label: 'PRIVILEGE' },
  { id: 'attackmap', label: 'ATTACKMAP' },
  { id: 'ghostprint', label: 'GHOSTPRINT' },
];
const EVIDENCE_STATUSES = ['verified', 'inferred', 'unverified', 'hypothetical'] as const;

type SessionState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready' };

function keyOf(kind: string, id: string): string {
  return `${kind}:${id}`;
}

function matchesEngine(node: GraphNode, engine: EngineFilter): boolean {
  if (engine === 'all') return true;
  if (node.engines?.includes(engine)) return true;
  if (engine === 'privilege') return node.kind === 'identity' || node.kind === 'role' || node.kind === 'permission';
  if (engine === 'attackmap') return node.kind === 'service';
  return node.kind === 'software_package' || node.kind === 'vulnerability';
}

/**
 * Intelligence Graph: the stored entity/relationship graph across engines.
 * Users can filter by engine (based on engines that reported findings on an
 * entity), search labels and inspect connected relationships. Shared entities
 * across engines are shown as overlaps, not as attack paths.
 */
export function IntelligenceGraphPage() {
  const [session, setSession] = useState<SessionState>({ phase: 'loading' });
  const [snapshot, setSnapshot] = useState<GraphSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [engine, setEngine] = useState<EngineFilter>('all');
  const [entityKind, setEntityKind] = useState('all');
  const [relType, setRelType] = useState('all');
  const [evidenceStatus, setEvidenceStatus] = useState('all');
  const [query, setQuery] = useState('');
  const [hideIsolated, setHideIsolated] = useState(false);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  const loadSession = useCallback(async () => {
    setSession((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    try {
      await apiFetch('/auth/me');
      setSession({ phase: 'ready' });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setSession({ phase: 'unauthenticated' });
        return;
      }
      setSession({ phase: 'error', message: err instanceof Error ? err.message : 'The Intelligence Graph could not be loaded.' });
    }
  }, []);

  useEffect(() => {
    // Initial session check on mount.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadSession();
  }, [loadSession]);

  useEffect(() => {
    if (session.phase !== 'ready') return;
    let cancelled = false;
    // Fetch the stored graph snapshot when the session is ready or refresh is requested.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoading(true);
    setError(null);
    apiFetch<GraphSnapshot>('/graph')
      .then((res) => {
        if (!cancelled) setSnapshot(res);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          setSession({ phase: 'unauthenticated' });
          return;
        }
        setError(err instanceof ApiError ? err.message : 'The graph snapshot could not be loaded.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [session.phase, reloadKey]);

  const entityKinds = useMemo(() => [...new Set((snapshot?.nodes ?? []).map((node) => node.kind))].sort(), [snapshot]);
  const relTypes = useMemo(() => [...new Set((snapshot?.edges ?? []).map((edge) => edge.type))].sort(), [snapshot]);
  const edgeFilterActive = relType !== 'all' || evidenceStatus !== 'all';

  const filtered = useMemo(() => {
    if (!snapshot) return null;
    const needle = query.trim().toLowerCase();
    let nodes = snapshot.nodes.filter(
      (node) =>
        matchesEngine(node, engine) &&
        (entityKind === 'all' || node.kind === entityKind) &&
        (needle.length === 0 || node.label.toLowerCase().includes(needle) || node.ref.id.toLowerCase().includes(needle)),
    );
    let keys = new Set(nodes.map((node) => keyOf(node.kind, node.ref.id)));
    let edges = snapshot.edges.filter(
      (edge) =>
        keys.has(keyOf(edge.from.kind, edge.from.id)) &&
        keys.has(keyOf(edge.to.kind, edge.to.id)) &&
        (relType === 'all' || edge.type === relType) &&
        (evidenceStatus === 'all' || edge.verification === evidenceStatus),
    );
    if (hideIsolated || edgeFilterActive) {
      const degree = new Map<string, number>();
      for (const edge of edges) {
        for (const end of [edge.from, edge.to]) {
          const key = keyOf(end.kind, end.id);
          degree.set(key, (degree.get(key) ?? 0) + 1);
        }
      }
      nodes = nodes.filter((node) => (degree.get(keyOf(node.kind, node.ref.id)) ?? 0) > 0);
      keys = new Set(nodes.map((node) => keyOf(node.kind, node.ref.id)));
      edges = edges.filter((edge) => keys.has(keyOf(edge.from.kind, edge.from.id)) && keys.has(keyOf(edge.to.kind, edge.to.id)));
    }
    return { ...snapshot, nodes, edges };
  }, [snapshot, engine, entityKind, relType, evidenceStatus, edgeFilterActive, query, hideIsolated]);

  const selected = useMemo(() => snapshot?.nodes.find((node) => keyOf(node.kind, node.ref.id) === selectedKey) ?? null, [snapshot, selectedKey]);
  const selectedEdges = useMemo(() => {
    if (!selected || !snapshot) return [];
    const key = keyOf(selected.kind, selected.ref.id);
    return snapshot.edges.filter((edge) => keyOf(edge.from.kind, edge.from.id) === key || keyOf(edge.to.kind, edge.to.id) === key);
  }, [selected, snapshot]);

  const sharedAcrossEngines = useMemo(
    () => (snapshot?.nodes ?? []).filter((node) => (node.engines?.length ?? 0) > 1),
    [snapshot],
  );
  const engineCounts = useMemo(() => {
    const counts: Record<string, number> = { vulntrace: 0, privilege: 0, attackmap: 0, ghostprint: 0 };
    for (const node of snapshot?.nodes ?? []) {
      for (const name of node.engines ?? []) counts[name] = (counts[name] ?? 0) + 1;
    }
    return counts;
  }, [snapshot]);

  if (session.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Loading Intelligence Graph" rows={4} />
      </Card>
    );
  }
  if (session.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => void loadSession()} />;
  }
  if (session.phase === 'error') {
    return <ErrorState title="Intelligence Graph is not available" message={session.message} onRetry={() => void loadSession()} />;
  }

  const filtersActive = engine !== 'all' || entityKind !== 'all' || relType !== 'all' || evidenceStatus !== 'all' || query.trim().length > 0 || hideIsolated;
  const clearFilters = () => {
    setEngine('all');
    setEntityKind('all');
    setRelType('all');
    setEvidenceStatus('all');
    setQuery('');
    setHideIsolated(false);
  };
  const nodeLabel = (kind: string, id: string): string => {
    const node = snapshot?.nodes.find((item) => item.kind === kind && item.ref.id === id);
    return node?.label ?? id;
  };

  return (
    <div className="flex flex-col gap-5" data-testid="intelligence-graph-page">
      <Card className="surface-gradient">
        <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-start sm:justify-between sm:p-6">
          <div className="flex max-w-3xl flex-col gap-1.5">
            <Badge variant="info" className="w-fit">Cross-engine relationship view</Badge>
            <h2 className="text-lg font-semibold tracking-[-0.015em] text-foreground">Stored entities and evidence-backed relationships</h2>
            <p className="text-[13px] leading-relaxed text-muted-foreground">
              Nodes come from findings, assets, the access model and package inventory. Edges are relationships stored in the Intelligence Core
              (for example <span className="font-mono text-[12px]">depends_on</span>, <span className="font-mono text-[12px]">member_of</span>,{' '}
              <span className="font-mono text-[12px]">grants</span>, <span className="font-mono text-[12px]">trusts</span>,{' '}
              <span className="font-mono text-[12px]">connects_to</span>, <span className="font-mono text-[12px]">hosts</span>). Sharing an asset or
              label does not create an edge, and a path in this graph is not a confirmed attack path. ATTACKMAP potential paths are analyzed as
              separate ranked paths, not as connected-component exposure chains.
            </p>
            {snapshot ? (
              <p className="text-[11px] text-subtle">
                Generated {formatDateTime(snapshot.generatedAt)} · {snapshot.nodes.length} entities · {snapshot.edges.length} relationships ·{' '}
                VULNTRACE entities <span className="tabular font-mono text-muted-foreground">{engineCounts.vulntrace ?? 0}</span> · PRIVILEGE
                entities <span className="tabular font-mono text-muted-foreground">{engineCounts.privilege ?? 0}</span> · ATTACKMAP entities{' '}
                <span className="tabular font-mono text-muted-foreground">{engineCounts.attackmap ?? 0}</span> · GHOSTPRINT entities{' '}
                <span className="tabular font-mono text-muted-foreground">{engineCounts.ghostprint ?? 0}</span>
              </p>
            ) : null}
          </div>
          <Button variant="secondary" size="sm" onClick={() => setReloadKey((key) => key + 1)} disabled={loading}>
            <RefreshCw className={cn(loading && 'animate-spin')} aria-hidden="true" />
            Refresh
          </Button>
        </div>
      </Card>

      {error ? (
        <ErrorState title="Graph snapshot could not be loaded" message={error} onRetry={() => setReloadKey((key) => key + 1)} />
      ) : loading && !snapshot ? (
        <Card>
          <LoadingState label="Loading graph snapshot" rows={4} />
        </Card>
      ) : !snapshot || snapshot.nodes.length === 0 ? (
        <EmptyState
          icon={<Network aria-hidden="true" />}
          title="No graph data yet"
          description="Run a scan in VULNTRACE, import an access snapshot in PRIVILEGE or import an infrastructure model in ATTACKMAP. Findings, assets, access entities, services and stored relationships appear here after they are persisted."
        />
      ) : (
        <>
          <Card className="p-3">
            <div className="flex flex-col gap-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter graph by engine">
                  {ENGINE_FILTERS.map((option) => (
                    <Button
                      key={option.id}
                      size="sm"
                      variant={engine === option.id ? 'secondary' : 'outline'}
                      aria-pressed={engine === option.id}
                      onClick={() => setEngine(option.id)}
                      className={cn(engine === option.id && 'border-info/40 text-[#7fdcf0]')}
                    >
                      {option.label}
                    </Button>
                  ))}
                </div>
                <div className="relative sm:w-72">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                  <Input
                    aria-label="Search graph entities"
                    placeholder="Search entity label or id…"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    className="h-8 pl-8 text-[13px]"
                  />
                </div>
              </div>
              <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-4">
                <Select aria-label="Filter by entity type" value={entityKind} onChange={(event) => setEntityKind(event.target.value)} className="h-8 text-[12px]">
                  <option value="all">All entity types</option>
                  {entityKinds.map((kind) => (
                    <option key={kind} value={kind}>
                      {titleCase(kind)}
                    </option>
                  ))}
                </Select>
                <Select aria-label="Filter by relationship type" value={relType} onChange={(event) => setRelType(event.target.value)} className="h-8 text-[12px]">
                  <option value="all">All relationship types</option>
                  {relTypes.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </Select>
                <Select aria-label="Filter by evidence status" value={evidenceStatus} onChange={(event) => setEvidenceStatus(event.target.value)} className="h-8 text-[12px]">
                  <option value="all">Any evidence status</option>
                  {EVIDENCE_STATUSES.map((status) => (
                    <option key={status} value={status}>
                      {titleCase(status)}
                    </option>
                  ))}
                </Select>
                <p className="self-center text-[11px] text-subtle">
                  Relationship or evidence filters keep only the entities at matching edges.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-subtle">
                <span>
                  Showing <span className="tabular text-muted-foreground">{filtered?.nodes.length ?? 0}</span> of{' '}
                  <span className="tabular text-muted-foreground">{snapshot.nodes.length}</span> entities and{' '}
                  <span className="tabular text-muted-foreground">{filtered?.edges.length ?? 0}</span> of{' '}
                  <span className="tabular text-muted-foreground">{snapshot.edges.length}</span> relationships
                  {loading ? <span className="ml-2 text-info">updating…</span> : null}
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant={hideIsolated ? 'secondary' : 'ghost'}
                    aria-pressed={hideIsolated}
                    onClick={() => setHideIsolated((value) => !value)}
                    className="h-7"
                  >
                    Hide isolated entities
                  </Button>
                  {filtersActive ? (
                    <Button size="sm" variant="ghost" className="h-7" onClick={clearFilters}>
                      Clear
                    </Button>
                  ) : null}
                </div>
              </div>
            </div>
          </Card>

          {filtered && filtered.nodes.length === 0 ? (
            <EmptyState
              title="No entities match these filters"
              description="Change the engine, entity type, relationship type or evidence status filter, clear the search or show isolated entities."
              action={
                <Button size="sm" variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <GraphContainer
              graph={filtered ?? snapshot}
              height={520}
              onSelect={(node) => setSelectedKey(node ? keyOf(node.kind, node.ref.id) : null)}
            />
          )}

          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            {/* Selected entity detail */}
            <Card data-testid="graph-node-detail">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm">Selected entity</CardTitle>
                <CardDescription>Click a node or a shared entity below to inspect its stored relationships.</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {selected ? (
                  <>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">{titleCase(selected.kind)}</Badge>
                      <span className="min-w-0 break-words text-[14px] font-semibold text-foreground [overflow-wrap:anywhere]">{selected.label}</span>
                      {(selected.engines ?? []).map((name) => (
                        <Badge key={name} variant="info">
                          {ENGINE_LABEL[name] ?? name}
                        </Badge>
                      ))}
                    </div>
                    <p className="break-all font-mono text-[11px] text-subtle">{selected.ref.id}</p>
                    <div className="flex flex-wrap gap-x-5 gap-y-1 text-[12px] text-muted-foreground">
                      <span>
                        Findings on entity: <span className="tabular font-mono text-foreground">{selected.findingCount}</span>
                      </span>
                      {selected.criticality ? (
                        <span>
                          Criticality: <span className="text-foreground">{titleCase(selected.criticality)}</span>
                        </span>
                      ) : null}
                      <span>
                        Relationships: <span className="tabular font-mono text-foreground">{selectedEdges.length}</span>
                      </span>
                    </div>
                    {selectedEdges.length === 0 ? (
                      <p className="text-[12px] text-muted-foreground">
                        No stored relationship touches this entity. It appears because a finding references it.
                      </p>
                    ) : (
                      <ul className="flex flex-col divide-y divide-border rounded-md border border-border text-[12px]">
                        {selectedEdges.slice(0, 12).map((edge) => {
                          const outgoing = keyOf(edge.from.kind, edge.from.id) === keyOf(selected.kind, selected.ref.id);
                          const other = outgoing ? edge.to : edge.from;
                          return (
                            <li key={edge.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                              <span className="flex min-w-0 items-center gap-1.5">
                                <ArrowRight className={cn('size-3 shrink-0 text-subtle', !outgoing && 'rotate-180')} aria-hidden="true" />
                                <span className="font-mono text-[11px] text-info">{edge.type}</span>
                                <span className="truncate text-foreground">{nodeLabel(other.kind, other.id)}</span>
                              </span>
                              <span className="flex items-center gap-2 text-[11px] text-subtle">
                                <VerificationBadge status={edge.verification} />
                                <span>{edge.evidenceIds.length} evidence</span>
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                    {selectedEdges.length > 12 ? (
                      <p className="text-[11px] text-subtle">Showing 12 of {selectedEdges.length} relationships.</p>
                    ) : null}
                  </>
                ) : (
                  <p className="text-[12px] text-muted-foreground">
                    No entity selected. Select a node in the graph to see its engine, finding count and every stored incoming and outgoing
                    relationship with verification status and evidence count.
                  </p>
                )}
              </CardContent>
            </Card>

            {/* Shared entities */}
            <Card data-testid="graph-overlaps">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm">Entities reported by more than one engine ({sharedAcrossEngines.length})</CardTitle>
                <CardDescription>
                  Overlap means two engines have findings on the same entity. It is not proof of an attack path and SURFACE does not create
                  extra relationships from it.
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-2">
                {sharedAcrossEngines.length === 0 ? (
                  <p className="text-[12px] text-muted-foreground">
                    No entity currently has findings from more than one engine. This is expected when VULNTRACE packages and PRIVILEGE access
                    entities are separate. A shared asset alone is not treated as an attack path.
                  </p>
                ) : (
                  <ul className="flex flex-col divide-y divide-border rounded-md border border-border text-[12px]">
                    {sharedAcrossEngines.map((node) => {
                      const key = keyOf(node.kind, node.ref.id);
                      return (
                        <li key={key}>
                          <button
                            type="button"
                            onClick={() => setSelectedKey(key)}
                            className="flex w-full flex-wrap items-center justify-between gap-2 px-3 py-2 text-left transition-colors hover:bg-surface-2/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            <span className="flex min-w-0 flex-col">
                              <span className="truncate font-medium text-foreground">{node.label}</span>
                              <span className="font-mono text-[10px] text-subtle">{node.ref.id}</span>
                            </span>
                            <span className="flex flex-wrap items-center gap-1">
                              <Badge variant="outline">{titleCase(node.kind)}</Badge>
                              {(node.engines ?? []).map((name) => (
                                <Badge key={name} variant="info">
                                  {ENGINE_LABEL[name] ?? name}
                                </Badge>
                              ))}
                            </span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
                <Alert variant="info" title="How to read this view">
                  Solid green edges are verified facts of the stored data (for example a role assignment, a dependency from a lockfile or a
                  relationship explicitly declared in an imported ATTACKMAP model). Dashed cyan edges are inferred. Hypothesis edges are dotted amber.
                  Exposure chains in the Exposure Center are connected components or dependency paths over stored relationships, excluding ATTACKMAP
                  imported edges and attack_path findings. Potential attack paths are ranked separately on the ATTACKMAP page.
                </Alert>
              </CardContent>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
