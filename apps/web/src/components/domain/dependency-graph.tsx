import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import type { Core, ElementDefinition } from 'cytoscape';
import { ExternalLink, GitBranch, Maximize2, Minus, Plus, RefreshCw, Search } from 'lucide-react';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { apiFetch, ApiError } from '@/lib/api';
import type { ScanDependencyGraph, ScanGraphNode } from '@/lib/api-types';
import { cn } from '@/lib/utils';
import { safeExternalUrl } from '@/lib/url';

export interface DependencyGraphProps {
  scanRunId: string;
  /** Opens the finding drawer for a finding linked to the selected package. */
  onOpenFinding?: (findingId: string) => void;
}

const NODE_COLOR = {
  asset: '#3ec7e0',
  vulnerable: '#e5484d',
  clean: '#7c8798',
};

/**
 * VULNTRACE dependency graph for one scan. Nodes are the application asset and
 * packages from the scan inventory; edges are stored `depends_on` relationships.
 * A dependency edge is a declared relationship, not a confirmed attack path.
 */
export function DependencyGraph({ scanRunId, onOpenFinding }: DependencyGraphProps) {
  const [data, setData] = useState<ScanDependencyGraph | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [query, setQuery] = useState('');
  const [vulnerableOnly, setVulnerableOnly] = useState(false);
  const [directOnly, setDirectOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  useEffect(() => {
    let cancelled = false;
    // Reset filters and load the graph for the selected scan.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoading(true);
    setError(null);
    setQuery('');
    setVulnerableOnly(false);
    setDirectOnly(false);
    setSelectedId(null);
    apiFetch<ScanDependencyGraph>(`/scans/${encodeURIComponent(scanRunId)}/graph`)
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setData(null);
          setError(err instanceof ApiError ? err.message : 'The dependency graph could not be loaded.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanRunId, reloadKey]);

  const filtered = useMemo(() => {
    if (!data) return { nodes: [] as ScanGraphNode[], edges: [] as ScanDependencyGraph['edges'] };
    const needle = query.trim().toLowerCase();
    const nodes = data.nodes.filter((node) => {
      if (node.kind === 'asset') return needle.length === 0 ? !vulnerableOnly && !directOnly : true;
      if (vulnerableOnly && !node.vulnerable) return false;
      if (directOnly && !node.direct) return false;
      if (needle && !node.label.toLowerCase().includes(needle) && !(node.purl ?? '').toLowerCase().includes(needle)) return false;
      return true;
    });
    const ids = new Set(nodes.map((node) => node.id));
    const edges = data.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target));
    return { nodes, edges };
  }, [data, query, vulnerableOnly, directOnly]);

  useEffect(() => {
    if (!containerRef.current || filtered.nodes.length === 0) return;
    const elements: ElementDefinition[] = [
      ...filtered.nodes.map((node) => ({
        data: {
          id: node.id,
          label: node.kind === 'asset' ? node.label : `${node.name}@${node.version ?? '?'}`,
          color: node.kind === 'asset' ? NODE_COLOR.asset : node.vulnerable ? NODE_COLOR.vulnerable : NODE_COLOR.clean,
          size: node.kind === 'asset' ? 36 : node.vulnerable ? 28 : 20,
          borderWidth: node.direct && node.kind === 'package' ? 3 : 2,
          borderColor: node.direct && node.kind === 'package' ? '#c4ccd8' : '#0e1014',
        },
      })),
      ...filtered.edges.map((edge) => ({
        data: { id: edge.id, source: edge.source, target: edge.target },
      })),
    ];
    const roots = filtered.nodes.filter((node) => node.kind === 'asset').map((node) => node.id);
    const dense = filtered.nodes.length > 120;

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            'border-color': 'data(borderColor)',
            'border-width': 'data(borderWidth)',
            width: 'data(size)',
            height: 'data(size)',
            label: 'data(label)',
            color: '#c4ccd8',
            'font-size': dense ? '7px' : '9px',
            'font-family': 'ui-monospace, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'text-max-width': '120px',
            'text-wrap': 'ellipsis',
          },
        },
        {
          selector: 'node:selected',
          style: { 'border-color': '#eef1f5', 'border-width': 4 },
        },
        {
          selector: 'edge',
          style: {
            width: 1.2,
            'line-color': '#39424f',
            'target-arrow-color': '#5d6878',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.7,
            'curve-style': 'bezier',
          },
        },
        {
          selector: 'edge:selected',
          style: { 'line-color': '#3ec7e0', 'target-arrow-color': '#3ec7e0' },
        },
      ],
      layout: {
        name: 'breadthfirst',
        directed: true,
        roots: roots.length > 0 ? roots : undefined,
        animate: false,
        padding: 28,
        spacingFactor: dense ? 0.85 : 1.15,
      },
      minZoom: 0.3,
      maxZoom: 3,
      wheelSensitivity: 0.25,
    });
    cy.on('tap', 'node', (event) => {
      setSelectedId(String(event.target.id()));
    });
    cy.on('tap', (event) => {
      if (event.target === cy) setSelectedId(null);
    });
    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [filtered]);

  const selected = useMemo(() => data?.nodes.find((node) => node.id === selectedId) ?? null, [data, selectedId]);
  const selectedAdvisories = useMemo(() => {
    if (!data || !selected) return [];
    const ids = new Set(selected.advisoryIds);
    return data.advisories.filter((advisory) => ids.has(advisory.osvId) || advisory.affectedPurls.includes(selected.purl ?? ''));
  }, [data, selected]);
  const selectedIncoming = useMemo(() => {
    if (!selected) return [];
    return filtered.edges.filter((edge) => edge.target === selected.id);
  }, [filtered.edges, selected]);

  if (loading) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-border bg-card px-4 py-10 text-[13px] text-muted-foreground" role="status">
        <Spinner /> Loading dependency graph…
      </div>
    );
  }
  if (error) {
    return <ErrorState title="Dependency graph is not available" message={error} onRetry={() => setReloadKey((k) => k + 1)} />;
  }
  if (!data || data.nodes.length === 0) {
    return (
      <EmptyState
        icon={<GitBranch aria-hidden="true" />}
        title="No dependency data for this scan"
        description="This scan has no stored package inventory or dependency relationships. Run a new scan to build the graph."
      />
    );
  }

  const packageCount = data.nodes.filter((node) => node.kind === 'package').length;
  const visiblePackages = filtered.nodes.filter((node) => node.kind === 'package').length;
  const filtersActive = query.trim().length > 0 || vulnerableOnly || directOnly;

  return (
    <div className="flex flex-col gap-4" data-testid="dependency-graph">
      {data.truncated ? (
        <Alert variant="warning" title="Large graph truncated">
          This scan contains {data.totalPackages} packages. The graph shows the {packageCount} most relevant packages (vulnerable and direct
          first, limit {data.limit}) so it stays responsive. Use the inventory tab or the filters to inspect the rest.
        </Alert>
      ) : null}

      <div className="flex flex-col gap-3 rounded-lg border border-border bg-card p-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
            <Input
              aria-label="Search dependency graph"
              placeholder="Search package or purl…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className="h-8 pl-8 text-[13px]"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant={vulnerableOnly ? 'secondary' : 'outline'}
              aria-pressed={vulnerableOnly}
              onClick={() => setVulnerableOnly((value) => !value)}
              className={cn(vulnerableOnly && 'border-danger/40 text-[#ff8a8e]')}
            >
              Vulnerable only
            </Button>
            <Button
              size="sm"
              variant={directOnly ? 'secondary' : 'outline'}
              aria-pressed={directOnly}
              onClick={() => setDirectOnly((value) => !value)}
              className={cn(directOnly && 'border-info/40 text-[#7fdcf0]')}
            >
              Direct only
            </Button>
            {filtersActive ? (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setQuery('');
                  setVulnerableOnly(false);
                  setDirectOnly(false);
                }}
              >
                Clear
              </Button>
            ) : null}
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-subtle">
          <span>
            Showing <span className="tabular text-muted-foreground">{visiblePackages}</span> of{' '}
            <span className="tabular text-muted-foreground">{packageCount}</span> packages ·{' '}
            <span className="tabular text-muted-foreground">{filtered.edges.length}</span> dependency edges
          </span>
          <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-[#3ec7e0]" /> Application
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-danger" /> Vulnerable
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-[#7c8798]" /> No known advisory
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full border-2 border-[#c4ccd8] bg-transparent" /> Direct dependency (ring)
            </span>
          </span>
        </div>
      </div>

      {filtered.nodes.length === 0 ? (
        <EmptyState
          title="No packages match these filters"
          description="Clear or adjust the graph filters to show packages again."
          action={
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setQuery('');
                setVulnerableOnly(false);
                setDirectOnly(false);
              }}
            >
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-border bg-card">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2">
            <p className="text-[11px] text-muted-foreground">
              Dependency relationships from the lockfile. These edges are not confirmed attack paths.
            </p>
            <div className="flex items-center gap-1">
              <Button variant="ghost" size="icon-sm" aria-label="Zoom in" onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.2)}>
                <Plus />
              </Button>
              <Button variant="ghost" size="icon-sm" aria-label="Zoom out" onClick={() => cyRef.current?.zoom(cyRef.current.zoom() / 1.2)}>
                <Minus />
              </Button>
              <Button variant="ghost" size="icon-sm" aria-label="Fit graph" onClick={() => cyRef.current?.fit(undefined, 28)}>
                <Maximize2 />
              </Button>
              <Button variant="ghost" size="icon-sm" aria-label="Reload graph" onClick={() => setReloadKey((k) => k + 1)}>
                <RefreshCw />
              </Button>
            </div>
          </div>
          <div
            ref={containerRef}
            style={{ height: 480 }}
            className="surface-grid w-full"
            role="img"
            aria-label="Dependency graph of the application asset and its packages"
          />
        </div>
      )}

      <div className="rounded-lg border border-border bg-card p-4" data-testid="dependency-node-detail">
        {selected ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-[14px] font-semibold text-foreground">
                  {selected.kind === 'asset' ? selected.label : `${selected.name}@${selected.version ?? 'unknown'}`}
                </h3>
                {selected.kind === 'asset' ? (
                  <Badge variant="info">Application asset</Badge>
                ) : selected.vulnerable ? (
                  <Badge variant="danger">Vulnerable</Badge>
                ) : (
                  <Badge variant="outline">No known advisory</Badge>
                )}
                {selected.kind === 'package' ? (
                  <Badge variant="outline">{selected.direct ? 'Direct dependency' : `Transitive · depth ${selected.depth ?? '?'}`}</Badge>
                ) : null}
                {selected.highestSeverity ? <SeverityBadge severity={selected.highestSeverity} /> : null}
              </div>
              <span className="break-all font-mono text-[10px] text-subtle">{selected.purl ?? selected.id}</span>
            </div>

            {selected.kind === 'asset' ? (
              <p className="text-[13px] text-muted-foreground">
                Root of this scan. Outgoing edges are the dependencies declared in the scanned file; {selectedIncoming.length} incoming edge(s) are
                not expected for the asset root.
              </p>
            ) : (
              <>
                <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-[12px] sm:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="text-[11px] uppercase tracking-[0.06em] text-subtle">Dependency path</dt>
                    <dd className="mt-0.5 break-words text-foreground [overflow-wrap:anywhere]">
                      {selected.dependencyPath.length > 0 ? selected.dependencyPath.join(' → ') : 'Path not recorded'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-[11px] uppercase tracking-[0.06em] text-subtle">Evidence</dt>
                    <dd className="mt-0.5 text-foreground">
                      {selectedIncoming.length > 0
                        ? `${selectedIncoming.length} incoming dependency edge(s) with ${selectedIncoming.reduce((sum, edge) => sum + edge.evidenceIds.length, 0)} evidence reference(s)`
                        : 'No incoming edge in the visible graph (parent may be filtered out)'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-[11px] uppercase tracking-[0.06em] text-subtle">Fixed versions</dt>
                    <dd className="mt-0.5 break-words font-mono text-foreground">
                      {selected.fixedVersions.length > 0 ? selected.fixedVersions.join(', ') : 'No fixed version listed by the advisory source'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-[11px] uppercase tracking-[0.06em] text-subtle">Findings</dt>
                    <dd className="mt-0.5 text-foreground">{selected.findingCount} finding(s) linked to this package</dd>
                  </div>
                </dl>

                {selectedAdvisories.length > 0 ? (
                  <div className="flex flex-col gap-2 border-t border-border pt-3">
                    <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Advisories ({selectedAdvisories.length})</p>
                    <ul className="flex flex-col gap-2">
                      {selectedAdvisories.map((advisory) => {
                        const url = safeExternalUrl(advisory.sourceUrl);
                        return (
                          <li key={advisory.osvId} className="rounded-md border border-border bg-surface-2/40 px-3 py-2 text-[12px]">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-foreground">{advisory.osvId}</span>
                              <SeverityBadge severity={advisory.severity} />
                              <span className="text-muted-foreground">{advisory.title}</span>
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-subtle">
                              <span>
                                Fixed in:{' '}
                                <span className="font-mono text-muted-foreground">{advisory.fixedVersion ?? 'not listed'}</span>
                              </span>
                              {url ? (
                                <a href={url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-info hover:underline">
                                  Advisory source
                                  <ExternalLink className="size-3" aria-hidden="true" />
                                </a>
                              ) : (
                                <span>No external source link</span>
                              )}
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                ) : (
                  <p className="text-[12px] text-subtle">No advisory is linked to this package in the current scan.</p>
                )}

                {selected.findingIds.length > 0 && onOpenFinding ? (
                  <div className="flex flex-wrap gap-2 border-t border-border pt-3">
                    {selected.findingIds.map((findingId, index) => (
                      <Button key={findingId} size="sm" variant="secondary" onClick={() => onOpenFinding(findingId)}>
                        Open finding{selected.findingIds.length > 1 ? ` #${index + 1}` : ''}
                      </Button>
                    ))}
                  </div>
                ) : null}
              </>
            )}
          </div>
        ) : (
          <p className="text-[12px] text-muted-foreground">
            Select a node to inspect its dependency path, advisories, fixed versions and linked findings. Ringed nodes are direct dependencies;
            red nodes have at least one linked finding.
          </p>
        )}
      </div>
    </div>
  );
}

export default DependencyGraph;

