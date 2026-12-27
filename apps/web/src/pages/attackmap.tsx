import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  FileUp,
  GitBranch,
  History,
  Network,
  Play,
  RefreshCw,
  Route,
  TriangleAlert,
  UploadCloud,
  X,
} from 'lucide-react';
import type { GraphNode, GraphSnapshot } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Select } from '@/components/ui/input';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { AuthPanel } from '@/components/domain/auth-panel';
import { EngineMasthead } from '@/components/domain/engine-masthead';
import { FindingDetailDrawer } from '@/components/domain/finding-detail';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { ScanStatusBadge, VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import type {
  AttackmapModelResponse,
  AttackmapPathView,
  AttackmapPathsResponse,
  AttackmapSimulationAction,
  AttackmapSimulationResponse,
  MeResponse,
  ScanRunRecord,
} from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

// Cytoscape is heavy. Load the graph component only when this page is open.
const GraphContainer = lazy(() => import('@/components/domain/graph-container').then((module) => ({ default: module.GraphContainer })));

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ALLOWED_EXTENSIONS = ['.json', '.csv'];
const ACTIVE_STATUSES = ['queued', 'running'];

const PATH_TYPE_LABEL: Record<string, string> = {
  exposed_to_vulnerability: 'Exposed → vulnerability',
  exposed_to_privilege: 'Exposed → privilege',
  exposed_to_sensitive_asset: 'Exposed → sensitive asset',
  identity_to_privileged_resource: 'Identity → privileged resource',
};

const ENTITY_KINDS = ['asset', 'service', 'identity', 'role', 'permission', 'software_package', 'vulnerability'];

type SessionState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready'; me: MeResponse };

function keyOf(kind: string, id: string): string {
  return `${kind}:${id}`;
}

/**
 * ATTACKMAP workspace: import an authorized infrastructure model (JSON/CSV),
 * inspect import coverage and the model graph, review ranked potential attack
 * paths with provenance and linked VULNTRACE/PRIVILEGE evidence, and simulate
 * defensive remediation without changing stored data.
 */
export function AttackmapPage({ onSessionChange }: { onSessionChange: (signedIn: boolean) => void }) {
  const [session, setSession] = useState<SessionState>({ phase: 'loading' });
  const [model, setModel] = useState<AttackmapModelResponse | null>(null);
  const [pathsResp, setPathsResp] = useState<AttackmapPathsResponse | null>(null);
  const [scans, setScans] = useState<ScanRunRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [selectedNodeKey, setSelectedNodeKey] = useState<string | null>(null);
  const [simulation, setSimulation] = useState<AttackmapSimulationResponse | null>(null);
  const [simBusy, setSimBusy] = useState<string | null>(null);
  const [simError, setSimError] = useState<string | null>(null);
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadIssues, setUploadIssues] = useState<string[]>([]);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  // Graph filters.
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState('all');
  const [relFilter, setRelFilter] = useState('all');
  const [internetOnly, setInternetOnly] = useState(false);
  const [hideIsolated, setHideIsolated] = useState(false);

  const handleAuthError = useCallback(
    (error: unknown): boolean => {
      if (error instanceof ApiError && error.status === 401) {
        onSessionChange(false);
        setSession({ phase: 'unauthenticated' });
        return true;
      }
      return false;
    },
    [onSessionChange],
  );

  const loadSession = useCallback(async () => {
    setSession((prev) => (prev.phase === 'ready' ? prev : { phase: 'loading' }));
    try {
      const me = await apiFetch<MeResponse>('/auth/me');
      onSessionChange(true);
      setSession({ phase: 'ready', me });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionChange(false);
        setSession({ phase: 'unauthenticated' });
        return;
      }
      setSession({ phase: 'error', message: error instanceof Error ? error.message : 'ATTACKMAP could not be loaded.' });
    }
  }, [onSessionChange]);

  useEffect(() => {
    // Initial session check on mount.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadSession();
  }, [loadSession]);

  useEffect(() => {
    if (session.phase !== 'ready') return;
    let cancelled = false;
    // Load the infrastructure model, live path analysis and import history.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoading(true);
    setLoadError(null);
    (async () => {
      try {
        const [modelRes, pathsRes, scansRes] = await Promise.all([
          apiFetch<AttackmapModelResponse>('/attackmap/model'),
          apiFetch<AttackmapPathsResponse>('/attackmap/paths'),
          apiFetch<{ items: ScanRunRecord[] }>('/scans?engine=attackmap&limit=50'),
        ]);
        if (cancelled) return;
        setModel(modelRes);
        setPathsResp(pathsRes);
        setScans(scansRes.items);
        setSelectedPathId((prev) => prev ?? pathsRes.paths[0]?.pathId ?? null);
      } catch (error) {
        if (cancelled) return;
        if (handleAuthError(error)) return;
        setLoadError(error instanceof ApiError ? error.message : 'ATTACKMAP data could not be loaded.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session.phase, tick, handleAuthError]);

  const latestImport = useMemo(() => {
    if (selectedScanId) return scans.find((scan) => scan.id === selectedScanId) ?? scans[0] ?? null;
    return scans[0] ?? null;
  }, [scans, selectedScanId]);
  const isActive = latestImport !== null && ACTIVE_STATUSES.includes(latestImport.status);
  useEffect(() => {
    if (!isActive) return;
    const timer = setTimeout(() => setTick((value) => value + 1), 800);
    return () => clearTimeout(timer);
  }, [isActive, tick]);

  const handleFile = useCallback(async (file: File) => {
    setUploadError(null);
    setUploadIssues([]);
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      setUploadError('Unsupported file type. Upload a .json model or a .csv bundle.');
      return;
    }
    if (file.size === 0) {
      setUploadError('The selected file is empty.');
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setUploadError(`The file is ${(file.size / (1024 * 1024)).toFixed(1)} MB. The maximum accepted model size is 2 MB.`);
      return;
    }
    let content: string;
    try {
      content = await file.text();
    } catch {
      setUploadError('The file could not be read from disk.');
      return;
    }
    setUploadBusy(true);
    try {
      const res = await apiFetch<{ scan: ScanRunRecord }>('/scans', {
        method: 'POST',
        body: JSON.stringify({ engine: 'attackmap', filename: file.name, content }),
      });
      setSelectedScanId(res.scan.id);
      setSimulation(null);
      setSimError(null);
      setTick((value) => value + 1);
    } catch (error) {
      if (error instanceof ApiError) {
        setUploadError(error.message);
        const details = error.details as { reason?: string; issues?: Array<{ path?: string; message?: string }> } | undefined;
        const issues: string[] = [];
        if (details?.reason && details.reason !== 'INVALID_INFRASTRUCTURE_IMPORT') issues.push(`Reason: ${details.reason}`);
        if (details?.issues) issues.push(...details.issues.map((issue) => `${issue.path ? `${issue.path}: ` : ''}${issue.message ?? ''}`));
        setUploadIssues(issues.slice(0, 12));
        if (error.status === 409) setTick((value) => value + 1);
      } else {
        setUploadError('The import failed. Check that the API is running and try again.');
      }
    } finally {
      setUploadBusy(false);
    }
  }, []);

  const onFileInput = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (file) void handleFile(file);
  };
  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file && !uploadBusy) void handleFile(file);
  };

  const runSimulation = useCallback(async (action: AttackmapSimulationAction, targetId: string) => {
    setSimBusy(`${action}|${targetId}`);
    setSimError(null);
    try {
      const res = await apiFetch<AttackmapSimulationResponse>('/attackmap/what-if', {
        method: 'POST',
        body: JSON.stringify({ action, targetId }),
      });
      setSimulation(res);
    } catch (error) {
      setSimError(error instanceof ApiError ? error.message : 'The simulation could not be completed.');
    } finally {
      setSimBusy(null);
    }
  }, []);

  // Graph filtering.
  const graph = model?.graph ?? null;
  const exposedKeys = useMemo(() => {
    const keys = new Set<string>();
    for (const asset of model?.assets ?? []) if (asset.effectiveInternetExposed) keys.add(keyOf('asset', asset.assetId));
    for (const service of model?.services ?? []) if (service.exposure === 'internet') keys.add(keyOf('service', service.id));
    return keys;
  }, [model]);
  const relTypesPresent = useMemo(() => {
    const set = new Set<string>();
    for (const edge of graph?.edges ?? []) set.add(edge.type);
    return [...set].sort();
  }, [graph]);
  const filteredGraph = useMemo<GraphSnapshot | null>(() => {
    if (!graph) return null;
    const needle = query.trim().toLowerCase();
    let nodes: GraphNode[] = (graph.nodes as GraphNode[]).filter((node) => {
      const key = keyOf(node.kind, node.ref.id);
      if (kindFilter !== 'all' && node.kind !== kindFilter) return false;
      if (internetOnly && !exposedKeys.has(key)) return false;
      if (needle.length > 0 && !node.label.toLowerCase().includes(needle) && !node.ref.id.toLowerCase().includes(needle)) return false;
      return true;
    });
    let keys = new Set(nodes.map((node) => keyOf(node.kind, node.ref.id)));
    let edges = graph.edges.filter(
      (edge) =>
        keys.has(keyOf(edge.from.kind, edge.from.id)) &&
        keys.has(keyOf(edge.to.kind, edge.to.id)) &&
        (relFilter === 'all' || edge.type === relFilter),
    );
    if (relFilter !== 'all' || hideIsolated) {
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
    return { ...graph, nodes, edges };
  }, [graph, query, kindFilter, relFilter, internetOnly, hideIsolated, exposedKeys]);

  const graphFiltersActive = query.trim().length > 0 || kindFilter !== 'all' || relFilter !== 'all' || internetOnly || hideIsolated;
  const clearGraphFilters = () => {
    setQuery('');
    setKindFilter('all');
    setRelFilter('all');
    setInternetOnly(false);
    setHideIsolated(false);
  };

  const selectedPath = useMemo<AttackmapPathView | null>(() => {
    if (!pathsResp) return null;
    return pathsResp.paths.find((path) => path.pathId === selectedPathId) ?? pathsResp.paths[0] ?? null;
  }, [pathsResp, selectedPathId]);

  const selectedNode = useMemo(() => (graph && selectedNodeKey ? graph.nodes.find((node) => keyOf(node.kind, node.ref.id) === selectedNodeKey) ?? null : null), [graph, selectedNodeKey]);
  const selectedNodeEdges = useMemo(() => {
    if (!selectedNode || !model) return [];
    const key = keyOf(selectedNode.kind, selectedNode.ref.id);
    return model.relationships.filter((rel) => keyOf(rel.from.kind, rel.from.id) === key || keyOf(rel.to.kind, rel.to.id) === key);
  }, [selectedNode, model]);
  const selectedAsset = selectedNode?.kind === 'asset' ? model?.assets.find((asset) => asset.assetId === selectedNode.ref.id) : undefined;
  const selectedService = selectedNode?.kind === 'service' ? model?.services.find((service) => service.id === selectedNode.ref.id) : undefined;

  if (session.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Loading ATTACKMAP" rows={4} />
      </Card>
    );
  }
  if (session.phase === 'error') {
    return <ErrorState title="ATTACKMAP is not available" message={session.message} onRetry={() => void loadSession()} />;
  }
  if (session.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => void loadSession()} />;
  }

  const canUpload = session.me.role !== 'viewer';
  const counts = model?.counts;
  const hasModel = Boolean(counts && counts.assets > 0);
  const importSummary = latestImport?.summary ?? {};
  const importWarnings = importSummary.warnings ?? [];
  const importErrors = importSummary.errors ?? [];
  const importCoverage = importSummary.coverage as
    | { complete?: boolean; note?: string; unresolvedReferences?: Array<{ source?: string; destination?: string; reason?: string }>; skippedRelationships?: number; skippedServices?: number }
    | undefined;
  return (
    <div className="flex min-w-0 flex-col gap-6" data-testid="attackmap-page">
      <EngineMasthead
        engine="attackmap"
        description="Import an authorized JSON or CSV infrastructure model with assets, services and explicit relationships. ATTACKMAP analyzes bounded potential paths and explains every transition with provenance, evidence, missing conditions and assumptions. It never scans a network."
        meta={
          <>
            <span>
              Workspace <span className="text-foreground">{session.me.organization.name}</span>
            </span>
            <span className="text-border-strong" aria-hidden="true">/</span>
            <span>
              Source <span className="text-foreground">uploaded model · no scanning</span>
            </span>
            {model ? (
              <>
                <span className="text-border-strong" aria-hidden="true">/</span>
                <span>
                  Path rules <span className="font-mono text-foreground">{model.rules.pathRulesVersion}</span>
                </span>
              </>
            ) : null}
          </>
        }
        action={
          <Button variant="secondary" size="sm" onClick={() => setTick((value) => value + 1)} disabled={loading}>
            <RefreshCw className={cn(loading && 'animate-spin')} aria-hidden="true" />
            Refresh
          </Button>
        }
      >
        <p className="text-[11px] text-subtle">
          Fictional sample model: <span className="font-mono text-muted-foreground">docs/examples/attackmap-model.json</span> (or .csv)
        </p>
      </EngineMasthead>

      {loadError ? <Alert variant="danger" title="ATTACKMAP data could not be loaded">{loadError}</Alert> : null}

      {/* Import + history */}
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Card className="surface-gradient">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <GitBranch className="size-4 text-info" aria-hidden="true" />
              Import an authorized infrastructure model
            </CardTitle>
            <CardDescription>
              Upload a JSON model or a single CSV bundle with assets, services and explicit relationships (each with provenance). Each import
              replaces the previous ATTACKMAP model for this workspace. Files are parsed as data only and never executed; no network is scanned.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div
              onDragOver={(event) => {
                event.preventDefault();
                if (canUpload) setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={onDrop}
              className={cn(
                'flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-4 py-6 text-center transition-colors',
                dragging ? 'border-info bg-info-soft/40' : 'border-border-strong bg-surface-2/30',
              )}
              data-testid="attackmap-dropzone"
            >
              <span className="flex size-10 items-center justify-center rounded-lg border border-border bg-surface-2 text-info">
                {uploadBusy ? <Spinner /> : <FileUp className="size-5" aria-hidden="true" />}
              </span>
              <p className="text-[13px] text-foreground">
                {uploadBusy ? 'Validating model and analyzing potential paths…' : 'Drop a .json or .csv infrastructure model here, or choose a file'}
              </p>
              <p className="text-[11px] text-subtle">Max 2 MB · JSON or CSV · uploaded files are never executed</p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.csv,application/json,text/csv"
                className="sr-only"
                onChange={onFileInput}
                disabled={uploadBusy || !canUpload}
                data-testid="attackmap-input"
                aria-label="Infrastructure model file"
              />
              <Button size="sm" className="mt-1" onClick={() => fileInputRef.current?.click()} disabled={uploadBusy || !canUpload}>
                {uploadBusy ? <Spinner /> : <UploadCloud aria-hidden="true" />}
                Choose model file
              </Button>
              {!canUpload ? <p className="text-[12px] text-warning">Your role is read-only. Ask an owner or analyst to import models.</p> : null}
              {canUpload && isActive ? (
                <p className="text-[12px] text-info">An import is already running for this workspace. It must finish before a new upload.</p>
              ) : null}
            </div>

            {uploadError ? (
              <Alert variant="danger" title="Import was rejected">
                {uploadError}
                {uploadIssues.length > 0 ? (
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {uploadIssues.map((issue) => (
                      <li key={issue} className="break-words [overflow-wrap:anywhere]">{issue}</li>
                    ))}
                  </ul>
                ) : null}
              </Alert>
            ) : null}

            <details className="rounded-md border border-border bg-surface-2/30 px-3 py-2 text-[12px] text-muted-foreground">
              <summary className="cursor-pointer text-[12px] font-medium text-foreground">Accepted model formats</summary>
              <div className="mt-2 flex flex-col gap-2">
                <p>
                  <span className="font-medium text-foreground">JSON model:</span> object with <code className="font-mono">assets</code>,{' '}
                  <code className="font-mono">services</code>, <code className="font-mono">relationships</code> and optional{' '}
                  <code className="font-mono">asset_name</code>.
                </p>
                <ul className="list-disc space-y-0.5 pl-4 font-mono text-[11px] text-subtle">
                  <li>asset: id, name, type, criticality?, environment?, internet_exposed?, owner?, description?</li>
                  <li>service: id, name, service_type, host (asset id), port?, protocol?, exposure? (internet|internal|restricted|unknown)</li>
                  <li>relationship: source, destination, type, provenance (source field)</li>
                  <li>
                    types: connects_to · hosts · depends_on · can_access · administers · trusts · exposes
                  </li>
                  <li>external references: asset:&lt;id&gt; · service:&lt;id&gt; · identity:&lt;principal&gt; · role:&lt;id&gt; · permission:&lt;id&gt; · package:&lt;purl&gt;</li>
                </ul>
                <p>
                  <span className="font-medium text-foreground">CSV:</span> header with <code className="font-mono">record_type</code> (asset, service,
                  relationship) and columns <code className="font-mono">id,name,asset_type,environment,criticality,internet_exposed,owner,description,service_type,host,port,protocol,exposure,source,destination,relationship_type,provenance</code>.
                </p>
                <p>
                  Relationships use explicit <code className="font-mono">asset:</code>, <code className="font-mono">identity:</code>,{' '}
                  <code className="font-mono">role:</code> or <code className="font-mono">package:</code> references to link VULNTRACE and PRIVILEGE
                  data by stable identifier. Unresolved references are reported and skipped, never invented. Missing relationships are not proof that
                  a relationship does not exist.
                </p>
              </div>
            </details>
          </CardContent>
        </Card>

        <Card className="flex flex-col">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <History className="size-4 text-subtle" aria-hidden="true" />
              Import history
            </CardTitle>
            <CardDescription>
              {scans.length === 0 ? 'No infrastructure imports yet.' : `${scans.length} model import${scans.length === 1 ? '' : 's'} in this workspace.`}
            </CardDescription>
          </CardHeader>
          <CardContent className="max-h-[360px] overflow-y-auto px-3 pb-3">
            {scans.length === 0 ? (
              <p className="px-1 pb-2 text-[12px] text-subtle">Upload a model to create the first import run.</p>
            ) : (
              <ul className="flex flex-col gap-1" data-testid="attackmap-history">
                {scans.map((scan) => {
                  const active = scan.id === latestImport?.id;
                  return (
                    <li key={scan.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedScanId(scan.id)}
                        aria-current={active ? 'true' : undefined}
                        className={cn(
                          'flex w-full flex-col gap-1.5 rounded-md border px-2.5 py-2 text-left transition-colors',
                          active ? 'border-info/40 bg-info-soft/30' : 'border-transparent hover:border-border hover:bg-surface-2/60',
                        )}
                        data-testid="attackmap-history-item"
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[12px] text-foreground">
                            {String(scan.summary.fileName ?? scan.sourceFile ?? 'model')}
                          </span>
                          <ScanStatusBadge status={scan.status} />
                        </span>
                        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-subtle">
                          <span>{formatDateTime(scan.createdAt)}</span>
                          {scan.summary.counts ? (
                            <span className="tabular">
                              {scan.summary.counts.assets ?? 0} assets · {scan.summary.counts.services ?? 0} services · {scan.summary.counts.paths ?? 0} paths
                            </span>
                          ) : null}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Import detail / coverage */}
      {latestImport ? (
        <Card data-testid="attackmap-import-detail">
          <CardHeader className="gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <ScanStatusBadge status={latestImport.status} />
              <span className="font-mono text-[11px] text-subtle">{latestImport.id}</span>
              {importSummary.format ? <Badge variant="outline">{String(importSummary.format).toUpperCase()} model</Badge> : null}
              {isActive ? <Badge variant="info">In progress</Badge> : null}
            </div>
            <CardTitle className="text-base">{String(importSummary.assetName ?? importSummary.fileName ?? latestImport.sourceFile ?? 'Infrastructure model')}</CardTitle>
            <CardDescription>
              {String(importSummary.fileName ?? latestImport.sourceFile ?? 'model')} · {formatDateTime(latestImport.createdAt)}
              {latestImport.sourceHash ? (
                <>
                  {' '}· SHA-256 <span className="font-mono text-[11px]">{latestImport.sourceHash.slice(0, 16)}…</span>
                </>
              ) : null}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {isActive ? (
              <div className="flex items-center gap-3 rounded-lg border border-info/30 bg-info-soft/40 px-4 py-3 text-[13px] text-[#bfeaf4]" role="status">
                <Spinner className="text-info" />
                <span>Resolving entities, analyzing bounded potential attack paths and recalculating risk. This panel updates automatically.</span>
              </div>
            ) : null}
            {latestImport.status === 'failed' ? (
              <Alert variant="danger" title="Import failed">
                {importErrors.length > 0 ? (
                  <ul className="list-disc space-y-0.5 pl-4">
                    {importErrors.map((issue) => (
                      <li key={issue} className="break-words [overflow-wrap:anywhere]">{issue}</li>
                    ))}
                  </ul>
                ) : (
                  (latestImport.error ?? 'The model could not be imported.')
                )}
                <p className="mt-1">No partial results were kept for the failed import.</p>
              </Alert>
            ) : null}
            {importWarnings.length > 0 ? (
              <Alert variant="warning" title="Import warnings">
                <ul className="list-disc space-y-0.5 pl-4">
                  {importWarnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              </Alert>
            ) : null}
            {latestImport.status !== 'failed' && importCoverage ? (
              <>
                {importCoverage.complete ? (
                  <p className="flex items-start gap-1.5 text-[12px] text-[#6fe3ab]">
                    <CheckCircle2 className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                    <span>Complete model coverage: every record was validated, every edge resolved and path search stayed within safety limits. {importCoverage.note}</span>
                  </p>
                ) : (
                  <Alert variant="warning" title="Partial model coverage">
                    {importCoverage.note}
                    {importCoverage.unresolvedReferences && importCoverage.unresolvedReferences.length > 0 ? (
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[12px]">
                        {importCoverage.unresolvedReferences.slice(0, 6).map((ref, index) => (
                          <li key={`${ref.source}-${ref.destination}-${index}`} className="break-words [overflow-wrap:anywhere]">
                            <span className="font-mono">{ref.source}</span> → <span className="font-mono">{ref.destination}</span>: {ref.reason}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </Alert>
                )}
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
                  <Stat label="Assets" value={importSummary.counts?.assets ?? 0} />
                  <Stat label="Services" value={importSummary.counts?.services ?? 0} />
                  <Stat label="Relationships" value={importSummary.counts?.relationships ?? 0} hint="Declared + service host edges" />
                  <Stat label="Paths" value={importSummary.counts?.paths ?? 0} hint="Potential paths modeled" />
                  <Stat label="Potential" value={importSummary.pathSummary?.potential ?? 0} hint="All required conditions supported" />
                  <Stat label="Incomplete" value={importSummary.pathSummary?.incomplete ?? 0} hint="Hypothetical: missing conditions" />
                </div>
              </>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {/* Infrastructure map */}
      <Card data-testid="attackmap-model">
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 pb-3">
          <div className="flex min-w-0 flex-col gap-1">
            <CardTitle className="text-base">Infrastructure map</CardTitle>
            <CardDescription>
              Entities and relationships stored for this workspace. Solid sage edges are verified facts of the imported model or linked snapshot; dashed
              blue edges are inferred; dotted amber edges are hypothetical. Imported relationships are declared facts of the authorized model, not
              live-verified observations.
            </CardDescription>
          </div>
          {model?.latestImport ? (
            <span className="text-[11px] text-subtle">
              Latest import {formatDateTime(model.latestImport.createdAt)} · <span className="font-mono">{model.latestImport.sourceFile ?? ''}</span>
            </span>
          ) : null}
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {!hasModel ? (
            <EmptyState
              icon={<Network aria-hidden="true" />}
              title="No infrastructure model yet"
              description="Import a JSON or CSV infrastructure model above. ATTACKMAP normalizes assets, services and explicit relationships, then looks for bounded potential paths using linked VULNTRACE and PRIVILEGE evidence. It never scans networks or fetches URLs."
            />
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
                <Stat label="Assets" value={counts!.assets} hint={`${counts!.internetExposedAssets} internet-exposed`} />
                <Stat label="Services" value={counts!.services} hint={`${counts!.internetExposedServices} internet-exposed`} />
                <Stat label="Relationships" value={counts!.relationships} hint="Imported model edges" />
                <Stat label="Potential paths" value={pathsResp?.summary.total ?? 0} hint={`${pathsResp?.summary.byStatus.potential ?? 0} potential · ${pathsResp?.summary.byStatus.incomplete ?? 0} incomplete`} />
                <Stat label="Entry points" value={pathsResp?.summary.entryPoints ?? 0} hint="With at least one modeled path" />
                <Stat label="Destinations" value={pathsResp?.summary.destinations ?? 0} hint="Reached by a modeled path" />
              </div>

              <div className="flex flex-col gap-2 rounded-lg border border-border bg-surface-2/30 p-3">
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-[minmax(0,1fr)_160px_160px_auto]">
                  <Input
                    aria-label="Search infrastructure entities"
                    placeholder="Search entity label or id…"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    className="h-8 text-[13px]"
                  />
                  <Select aria-label="Filter by entity type" value={kindFilter} onChange={(event) => setKindFilter(event.target.value)} className="h-8 text-[12px]">
                    <option value="all">All entity types</option>
                    {ENTITY_KINDS.map((kind) => (
                      <option key={kind} value={kind}>{titleCase(kind)}</option>
                    ))}
                  </Select>
                  <Select aria-label="Filter by relationship type" value={relFilter} onChange={(event) => setRelFilter(event.target.value)} className="h-8 text-[12px]">
                    <option value="all">All relationship types</option>
                    {relTypesPresent.map((type) => (
                      <option key={type} value={type}>{type}</option>
                    ))}
                  </Select>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button size="sm" variant={internetOnly ? 'secondary' : 'outline'} aria-pressed={internetOnly} onClick={() => setInternetOnly((value) => !value)} className="h-8">
                      Internet-exposed only
                    </Button>
                    <Button size="sm" variant={hideIsolated ? 'secondary' : 'outline'} aria-pressed={hideIsolated} onClick={() => setHideIsolated((value) => !value)} className="h-8">
                      Hide isolated
                    </Button>
                    {graphFiltersActive ? (
                      <Button size="sm" variant="ghost" className="h-8" onClick={clearGraphFilters}>
                        Clear
                      </Button>
                    ) : null}
                  </div>
                </div>
                <p className="text-[11px] text-subtle">
                  Showing <span className="tabular text-muted-foreground">{filteredGraph?.nodes.length ?? 0}</span> of{' '}
                  <span className="tabular text-muted-foreground">{graph?.nodes.length ?? 0}</span> entities and{' '}
                  <span className="tabular text-muted-foreground">{filteredGraph?.edges.length ?? 0}</span> of{' '}
                  <span className="tabular text-muted-foreground">{graph?.edges.length ?? 0}</span> relationships.
                  {relFilter !== 'all' ? ' Relationship-type filters keep only connected entities.' : ''}
                </p>
              </div>

              <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
                <div className="flex min-w-0 flex-col gap-2">
                  {!filteredGraph || filteredGraph.nodes.length === 0 ? (
                    <EmptyState
                      title="No entities match these filters"
                      description="Change the entity type, relationship type, exposure filter or search."
                      action={
                        <Button size="sm" variant="secondary" onClick={clearGraphFilters}>
                          Clear filters
                        </Button>
                      }
                    />
                  ) : (
                    <Suspense fallback={<Card><LoadingState label="Loading interactive graph" rows={4} /></Card>}>
                      <GraphContainer
                        graph={filteredGraph}
                        height={440}
                        onSelect={(node) => setSelectedNodeKey(node ? keyOf(node.kind, node.ref.id) : null)}
                      />
                    </Suspense>
                  )}
                  {pathsResp?.truncated ? (
                    <Alert variant="warning" title="Path search limit reached">
                      Analysis hit a safety limit ({pathsResp.limits.maxPaths} paths, {pathsResp.limits.maxPathsPerEntry} per entry, depth{' '}
                      {pathsResp.limits.maxDepth}). Only recorded paths are shown; this is not a complete list of every possible path.
                    </Alert>
                  ) : null}
                </div>

                {/* Node detail */}
                <Card className="min-w-0">
                  <CardHeader className="pb-3">
                    <CardTitle className="text-sm">Entity details</CardTitle>
                    <CardDescription>Select a node to inspect its model fields, provenance and evidence.</CardDescription>
                  </CardHeader>
                  <CardContent className="flex min-w-0 flex-col gap-3 text-[12px]">
                    {!selectedNode ? (
                      <p className="text-muted-foreground">
                        No entity selected. Click a node in the map to see its type, criticality or exposure, imported provenance and linked evidence.
                        Findings are counted per entity; sharing an entity does not create extra edges.
                      </p>
                    ) : (
                      <>
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline">{titleCase(selectedNode.kind)}</Badge>
                          <span className="min-w-0 break-words text-[14px] font-semibold text-foreground [overflow-wrap:anywhere]">{selectedNode.label}</span>
                          {exposedKeys.has(keyOf(selectedNode.kind, selectedNode.ref.id)) ? <Badge variant="danger">Internet-exposed</Badge> : null}
                          {(selectedNode.engines ?? []).map((engine) => (
                            <Badge key={engine} variant="info">{engine.toUpperCase()}</Badge>
                          ))}
                        </div>
                        <p className="break-all font-mono text-[11px] text-subtle">{selectedNode.ref.id}</p>
                        <dl className="grid grid-cols-1 gap-x-4 gap-y-2">
                          {selectedAsset ? (
                            <>
                              <Meta label="Model id" value={selectedAsset.externalId} mono />
                              <Meta label="Type / criticality" value={`${titleCase(selectedAsset.type)} · ${titleCase(selectedAsset.criticality)}`} />
                              <Meta label="Environment / owner" value={`${selectedAsset.environment ?? 'not stated'} · ${selectedAsset.owner ?? 'not stated'}`} />
                              <Meta
                                label="Internet exposure"
                                value={selectedAsset.internetExposed === null ? (selectedAsset.effectiveInternetExposed ? 'context only (not stated in model)' : 'not stated in model') : selectedAsset.internetExposed ? 'explicitly exposed' : 'explicitly not exposed'}
                              />
                              {selectedAsset.description ? <Meta label="Description" value={selectedAsset.description} /> : null}
                              <Meta label="Model file" value={`${selectedAsset.sourceFile ?? 'unknown'}${selectedAsset.sourceHash ? ` · ${selectedAsset.sourceHash.slice(0, 16)}…` : ''}`} mono />
                            </>
                          ) : null}
                          {selectedService ? (
                            <>
                              <Meta label="Model id" value={selectedService.externalId} mono />
                              <Meta label="Service type" value={selectedService.serviceType} />
                              <Meta label="Host" value={selectedService.hostAssetName ?? selectedService.hostAssetId} />
                              <Meta label="Port / protocol" value={`${selectedService.port ?? '—'} / ${selectedService.protocol ?? 'not stated'}`} />
                              <Meta label="Exposure classification" value={selectedService.exposure ?? 'not stated'} />
                              <Meta label="Model file" value={`${selectedService.sourceFile ?? 'unknown'}${selectedService.sourceHash ? ` · ${selectedService.sourceHash.slice(0, 16)}…` : ''}`} mono />
                            </>
                          ) : null}
                          {!selectedAsset && !selectedService ? (
                            <>
                              <Meta label="Criticality" value={selectedNode.criticality ?? 'not applicable'} />
                              <Meta label="Findings on entity" value={String(selectedNode.findingCount)} />
                            </>
                          ) : null}
                        </dl>
                        <div>
                          <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">
                            Incident model relationships ({selectedNodeEdges.length})
                          </p>
                          {selectedNodeEdges.length === 0 ? (
                            <p className="text-muted-foreground">No imported ATTACKMAP relationship touches this entity.</p>
                          ) : (
                            <ul className="flex max-h-[260px] flex-col gap-1.5 overflow-y-auto pr-1">
                              {selectedNodeEdges.map((rel) => {
                                const outgoing = keyOf(rel.from.kind, rel.from.id) === keyOf(selectedNode.kind, selectedNode.ref.id);
                                const other = outgoing ? rel.to : rel.from;
                                return (
                                  <li key={rel.id} className="rounded-md border border-border bg-surface-2/30 px-2.5 py-2">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <Badge variant="outline" className="normal-case tracking-normal font-mono">{rel.type}</Badge>
                                      <span className="break-all font-mono text-[11px] text-subtle">{rel.id}</span>
                                      <VerificationBadge status={rel.verification} />
                                    </div>
                                    <p className="mt-1 text-foreground">
                                      {outgoing ? 'to' : 'from'} <span className="font-medium">{other.label ?? other.id}</span>{' '}
                                      <span className="text-subtle">({other.kind})</span>
                                    </p>
                                    <p className="mt-0.5 text-muted-foreground">
                                      Provenance: <span className="text-foreground">{rel.provenance || 'not recorded'}</span>
                                    </p>
                                    <p className="mt-0.5 text-subtle">
                                      {rel.evidenceIds.length} evidence record{rel.evidenceIds.length === 1 ? '' : 's'}
                                      {rel.evidenceIds.length > 0 ? `: ${rel.evidenceIds.slice(0, 2).map((id) => `${id.slice(0, 14)}…`).join(', ')}` : ''}
                                    </p>
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                        </div>
                      </>
                    )}
                  </CardContent>
                </Card>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* Attack paths */}
      <Card data-testid="attackmap-paths">
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 pb-3">
          <div className="flex min-w-0 flex-col gap-1">
            <CardTitle className="text-base">Ranked potential attack paths</CardTitle>
            <CardDescription>
              Bounded deterministic search over explicit imported relationships plus stored VULNTRACE/PRIVILEGE relationships and open findings. Each
              path is a potential path modeled from data, not proof of compromise, and is always inferred or hypothetical, never verified.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-subtle">
            {pathsResp ? (
              <>
                <Badge variant="outline">{pathsResp.summary.total} path(s)</Badge>
                {Object.entries(pathsResp.summary.byType).sort().map(([type, total]) => (
                  <Badge key={type} variant="secondary" className="normal-case tracking-normal">{PATH_TYPE_LABEL[type] ?? type}: {total}</Badge>
                ))}
              </>
            ) : null}
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {loadError ? (
            <ErrorState title="Attack paths could not be loaded" message={loadError} onRetry={() => setTick((value) => value + 1)} />
          ) : loading && !pathsResp ? (
            <LoadingState label="Analyzing potential attack paths" rows={4} />
          ) : !hasModel || !pathsResp || pathsResp.paths.length === 0 ? (
            <EmptyState
              icon={<Route aria-hidden="true" />}
              title={hasModel ? 'No potential attack paths modeled' : 'Paths appear after a model import'}
              description={
                hasModel
                  ? 'No path connects an internet-exposed entry or identity to a vulnerable package, privileged role or sensitive asset with the stored relationships. This is not proof that no path exists: add missing modeled relationships and linked findings.'
                  : 'Import an infrastructure model above. Paths are modeled from explicit relationships plus VULNTRACE findings (vulnerable packages) and PRIVILEGE facts (identity → privileged role).'
              }
            />
          ) : (
            <div className="grid gap-4 lg:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
              {/* Ranked list */}
              <ol className="flex max-h-[720px] flex-col gap-1.5 overflow-y-auto pr-1" data-testid="attackmap-path-list">
                {pathsResp.paths.map((path, index) => {
                  const active = selectedPath?.pathId === path.pathId;
                  return (
                    <li key={path.pathId}>
                      <button
                        type="button"
                        onClick={() => setSelectedPathId(path.pathId)}
                        aria-current={active ? 'true' : undefined}
                        data-testid="attackmap-path-item"
                        className={cn(
                          'flex w-full flex-col gap-1.5 rounded-md border px-3 py-2.5 text-left transition-colors',
                          active ? 'border-info/50 bg-info-soft/25' : 'border-border bg-surface-2/30 hover:border-border-strong hover:bg-surface-2/60',
                        )}
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="flex min-w-0 items-center gap-2">
                            <span className="tabular flex size-5 shrink-0 items-center justify-center rounded border border-border-strong bg-surface-2 font-mono text-[10px] font-semibold text-muted-foreground">
                              {index + 1}
                            </span>
                            <SeverityBadge severity={path.severity} />
                            <Badge variant={path.status === 'potential' ? 'outline' : 'warning'}>{path.status === 'potential' ? 'Potential' : 'Incomplete'}</Badge>
                          </span>
                          <span className="tabular font-mono text-sm font-semibold text-foreground" title="Risk priority score (0-100), not a probability of compromise">
                            {path.assessment.score}
                          </span>
                        </span>
                        <span className="break-words text-[13px] font-medium leading-snug text-foreground [overflow-wrap:anywhere]">{path.title}</span>
                        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-subtle">
                          <span>{PATH_TYPE_LABEL[path.pathType] ?? path.pathType}</span>
                          <VerificationBadge status={path.verification} />
                          <span>{path.pathLength} step(s)</span>
                          <span>{path.supportingFindings.length} finding(s)</span>
                          {path.missingConditions.length > 0 ? <span className="text-warning">{path.missingConditions.length} missing condition(s)</span> : null}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ol>

              {/* Path detail */}
              {selectedPath ? (
                <div className="flex min-w-0 flex-col gap-4 rounded-lg border border-border bg-card p-4" data-testid="attackmap-path-detail">
                  <div className="flex flex-col gap-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={selectedPath.severity} />
                      <VerificationBadge status={selectedPath.verification} />
                      <Badge variant={selectedPath.status === 'potential' ? 'outline' : 'warning'}>
                        {selectedPath.status === 'potential' ? 'Potential path · all modeled conditions present' : 'Incomplete · hypothetical'}
                      </Badge>
                      <Badge variant="secondary" className="normal-case tracking-normal">{PATH_TYPE_LABEL[selectedPath.pathType] ?? selectedPath.pathType}</Badge>
                    </div>
                    <h3 className="break-words text-[15px] font-semibold leading-snug text-foreground [overflow-wrap:anywhere]">{selectedPath.title}</h3>
                    <p className="text-[12px] leading-relaxed text-muted-foreground">{selectedPath.description}</p>
                    <p className="break-all font-mono text-[10px] text-subtle">
                      {selectedPath.pathId} · risk model {selectedPath.assessment.algorithmVersion} · confidence {Math.round(selectedPath.confidence * 100)}%
                    </p>
                  </div>

                  <Alert variant="warning" title="Potential attack path, not proof of compromise">
                    {selectedPath.disclaimer} A vulnerability does not prove reachability, a role assignment does not prove attacker control of an
                    identity, and a service dependency does not prove network connectivity.
                  </Alert>

                  {/* Score + context */}
                  <section className="flex flex-col gap-2 rounded-md border border-border bg-surface-2/30 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-[12px] font-semibold text-foreground">Risk priority</h4>
                      <span className="tabular font-mono text-lg font-semibold text-foreground">{selectedPath.assessment.score}<span className="text-[11px] text-subtle"> / 100 · {titleCase(selectedPath.assessment.severity)}</span></span>
                    </div>
                    <p className="text-[12px] leading-relaxed text-muted-foreground">{selectedPath.assessment.explanation}</p>
                    <p className="text-[11px] text-subtle">Scores rank remediation priority; they are not probabilities of compromise. Confidence is reported separately and never changes a score.</p>
                    <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-border pt-2 text-[11px] text-muted-foreground">
                      <span>Entry: <span className="text-foreground">{selectedPath.entry.label ?? selectedPath.entry.id}</span> ({selectedPath.entry.kind})</span>
                      <span>Destination: <span className="text-foreground">{selectedPath.destination.label ?? selectedPath.destination.id}</span> ({selectedPath.destination.kind})</span>
                      <span>Length: <span className="tabular text-foreground">{selectedPath.pathLength}</span></span>
                      <span>Criticality: <span className="text-foreground">{selectedPath.context.assetCriticality ?? 'not applicable'}</span></span>
                      <span>Internet exposed (entry): <span className="text-foreground">{selectedPath.context.internetExposed ? 'yes' : 'no'}</span></span>
                      <span>Privileged context: <span className="text-foreground">{selectedPath.context.privileged ? 'yes' : 'no'}</span></span>
                      <span>Highest finding severity: <span className="text-foreground">{selectedPath.context.highestFindingSeverity ?? 'none'}</span></span>
                    </div>
                  </section>

                  {/* Transitions */}
                  <section className="flex flex-col gap-2">
                    <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Transitions ({selectedPath.edges.length})</h4>
                    <ol className="flex flex-col gap-2">
                      {selectedPath.edges.map((edge, index) => (
                        <li key={`${edge.type}-${index}-${edge.relationshipKey}`} className="rounded-md border border-border bg-surface-2/30 p-3">
                          <div className="flex flex-wrap items-center gap-1.5 text-[13px]">
                            <span className="tabular flex size-5 shrink-0 items-center justify-center rounded border border-border-strong bg-surface-2 font-mono text-[10px] text-muted-foreground">{index + 1}</span>
                            <span className="font-medium text-foreground">{edge.fromLabel}</span>
                            <Badge variant="outline" className="normal-case tracking-normal font-mono">{edge.type}</Badge>
                            <ArrowRight className="size-3.5 text-subtle" aria-hidden="true" />
                            <span className="font-medium text-foreground">{edge.toLabel}</span>
                            <VerificationBadge status={edge.verification} />
                            <span className="text-[11px] text-subtle">confidence {Math.round(edge.confidence * 100)}%</span>
                          </div>
                          <dl className="mt-2 grid grid-cols-1 gap-x-4 gap-y-1.5 text-[11px]">
                            <Meta label="Provenance" value={edge.provenance} />
                            <Meta label="Why this transition is modeled" value={edge.assumption} />
                            <Meta
                              label="Relationship"
                              value={edge.relationshipId ? `${edge.relationshipId} (dedup key ${edge.relationshipKey})` : `${edge.relationshipKey} (backend id pending re-analysis; the dedup key resolves it for simulation)`}
                              mono
                            />
                            <Meta
                              label="Evidence"
                              value={edge.evidenceIds.length > 0 ? `${edge.evidenceIds.length} record(s): ${edge.evidenceIds.slice(0, 3).join(', ')}${edge.evidenceIds.length > 3 ? '…' : ''}` : 'No evidence record is attached to this relationship (not expected for imported or baseline engine relationships).'}
                              mono={edge.evidenceIds.length > 0}
                            />
                          </dl>
                        </li>
                      ))}
                    </ol>
                  </section>

                  {/* Supporting findings */}
                  <section className="flex flex-col gap-2">
                    <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Supporting findings ({selectedPath.supportingFindings.length})</h4>
                    {selectedPath.supportingFindings.length === 0 ? (
                      <p className="rounded-md border border-dashed border-border px-3 py-2 text-[12px] text-muted-foreground">
                        No open VULNTRACE or PRIVILEGE finding supports this path. It is shown as incomplete and hypothetical for that reason; no finding
                        was invented.
                      </p>
                    ) : (
                      <ul className="flex flex-col gap-2">
                        {selectedPath.supportingFindings.map((finding) => (
                          <li key={finding.findingId} className="rounded-md border border-border bg-surface-2/30 p-3">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge variant="info">{finding.engine.toUpperCase()}</Badge>
                              <Badge variant="outline">{titleCase(finding.category)}</Badge>
                              <SeverityBadge severity={finding.severity} />
                              <VerificationBadge status={finding.verification} />
                              {finding.riskScore !== null ? (
                                <span className="text-[11px] text-subtle">
                                  existing risk score <span className="tabular font-mono text-foreground">{finding.riskScore}</span> ({finding.riskBand})
                                </span>
                              ) : null}
                            </div>
                            <p className="mt-1.5 break-words text-[13px] font-medium text-foreground [overflow-wrap:anywhere]">{finding.title}</p>
                            <dl className="mt-2 grid grid-cols-1 gap-x-4 gap-y-1.5 text-[11px]">
                              {finding.ruleCode ? <Meta label="PRIVILEGE rule" value={finding.ruleCode} mono /> : null}
                              {finding.advisoryIds.length > 0 || finding.cveIds.length > 0 ? (
                                <Meta label="Advisories" value={[...finding.advisoryIds, ...finding.cveIds].join(', ')} mono />
                              ) : null}
                              {finding.packageName ? (
                                <Meta
                                  label="Affected package"
                                  value={`${finding.packageName}@${finding.packageVersion ?? 'unknown'}${finding.fixedVersion ? ` → fixed in ${finding.fixedVersion}` : ' (no fixed version listed)'}`}
                                  mono
                                />
                              ) : null}
                              {finding.recommendation ? <Meta label="Recommendation" value={finding.recommendation} /> : null}
                              <Meta label="Finding" value={finding.findingId} mono />
                              <Meta label="Evidence records" value={finding.evidenceIds.length > 0 ? finding.evidenceIds.slice(0, 3).join(', ') : 'none linked'} mono={finding.evidenceIds.length > 0} />
                            </dl>
                            <Button size="sm" variant="outline" className="mt-2 h-7" onClick={() => setSelectedFindingId(finding.findingId)}>
                              Open finding &amp; evidence
                              <ArrowRight aria-hidden="true" />
                            </Button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>

                  {/* Missing conditions + assumptions */}
                  <section className="grid gap-3 md:grid-cols-2">
                    <div className="flex flex-col gap-1.5">
                      <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Missing conditions ({selectedPath.missingConditions.length})</h4>
                      {selectedPath.missingConditions.length === 0 ? (
                        <p className="rounded-md border border-border bg-surface-2/30 px-3 py-2 text-[12px] text-muted-foreground">
                          None identified in the stored data. The path is still a potential path (inferred), not a confirmed attack.
                        </p>
                      ) : (
                        <ul className="flex list-disc flex-col gap-1 rounded-md border border-warning/40 bg-warning/5 py-2 pl-6 pr-3 text-[12px] text-[#ffd28d]">
                          {selectedPath.missingConditions.map((condition) => (
                            <li key={condition}>{condition}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Assumptions</h4>
                      <ul className="flex list-disc flex-col gap-1 rounded-md border border-border bg-surface-2/30 py-2 pl-6 pr-3 text-[12px] text-muted-foreground">
                        {selectedPath.assumptions.map((assumption) => (
                          <li key={assumption}>{assumption}</li>
                        ))}
                      </ul>
                    </div>
                  </section>

                  {/* Remediation + simulation */}
                  <section className="flex flex-col gap-2">
                    <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Defensive remediation · simulate read-only</h4>
                    <p className="text-[12px] text-muted-foreground">
                      Each action runs the same bounded analysis on a copy of the stored model. Nothing is changed: not the model, findings, relationships
                      or assessments. Apply a real change only after validating it with the model owner.
                    </p>
                    {selectedPath.remediation.length === 0 ? (
                      <p className="text-[12px] text-muted-foreground">No remediation option is available for this path.</p>
                    ) : (
                      <ul className="flex flex-col gap-2">
                        {selectedPath.remediation.map((action) => {
                          const busy = simBusy === `${action.action}|${action.targetId}`;
                          return (
                            <li key={`${action.action}|${action.targetId}`} className="flex flex-col gap-2 rounded-md border border-border bg-surface-2/30 px-3 py-2.5 sm:flex-row sm:items-center sm:justify-between">
                              <div className="flex min-w-0 flex-col gap-0.5">
                                <span className="flex flex-wrap items-center gap-1.5">
                                  <Badge variant="outline" className="normal-case tracking-normal font-mono">{action.action}</Badge>
                                  <span className="break-words text-[12px] font-medium text-foreground [overflow-wrap:anywhere]">{action.label}</span>
                                </span>
                                <span className="text-[11px] text-muted-foreground">{action.description}</span>
                              </div>
                              <Button
                                size="sm"
                                variant="secondary"
                                className="w-fit shrink-0"
                                disabled={simBusy !== null}
                                onClick={() => void runSimulation(action.action, action.targetId)}
                                data-testid="attackmap-simulate"
                              >
                                {busy ? <Spinner /> : <Play aria-hidden="true" />}
                                {busy ? 'Simulating…' : 'Simulate'}
                              </Button>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                    {simError ? <Alert variant="danger" title="Simulation could not be completed">{simError}</Alert> : null}
                  </section>

                  {selectedPath.persistedFindingId && selectedPath.status !== 'incomplete' ? (
                    <p className="text-[11px] text-subtle">
                      Stored as finding <span className="font-mono">{selectedPath.persistedFindingId}</span> ({selectedPath.persistedFindingStatus}).
                    </p>
                  ) : selectedPath.persistedFindingId ? (
                    <p className="text-[11px] text-subtle">
                      Stored as finding <span className="font-mono">{selectedPath.persistedFindingId}</span> ({selectedPath.persistedFindingStatus}). Also listed in the
                      Exposure Center under ATTACKMAP.
                    </p>
                  ) : null}
                  <div className="flex flex-wrap gap-2">
                    {selectedPath.persistedFindingId ? (
                      <Button size="sm" variant="outline" className="w-fit" onClick={() => setSelectedFindingId(selectedPath.persistedFindingId)}>
                        Open stored finding
                        <ArrowRight aria-hidden="true" />
                      </Button>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </CardContent>
      </Card>

      {/* What-if simulation result */}
      {simulation ? (
        <Card className="border-dashed border-warning/50" data-testid="attackmap-whatif">
          <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 pb-3">
            <div className="flex min-w-0 flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="warning">Simulation only</Badge>
                <span className="text-[11px] text-subtle">Stored model, findings, relationships and assessments are unchanged.</span>
              </div>
              <CardTitle className="text-base">What-if: {simulation.action.label}</CardTitle>
              <CardDescription>
                {simulation.action.description} · generated {formatDateTime(simulation.generatedAt)} · path rules{' '}
                <span className="font-mono">{simulation.rules.pathRulesVersion}</span>
              </CardDescription>
            </div>
            <Button size="sm" variant="ghost" onClick={() => setSimulation(null)}>
              <X aria-hidden="true" />
              Clear simulation
            </Button>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <Alert variant="info" title="Simulated result — not stored data">
              {simulation.note}
            </Alert>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Stat label="Paths before" value={simulation.before.paths.length} />
              <Stat label="Paths after" value={simulation.after.paths.length} />
              <Stat label="Eliminated" value={simulation.eliminated.length} hint="No longer modeled in the simulation" />
              <Stat label="Top score after" value={simulation.after.summary.highestScore ?? 0} hint={`Before: ${simulation.before.summary.highestScore ?? 0}`} />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="flex flex-col gap-2">
                <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Eliminated paths ({simulation.eliminated.length})</h4>
                {simulation.eliminated.length === 0 ? (
                  <p className="text-[12px] text-muted-foreground">No modeled path is eliminated by this action.</p>
                ) : (
                  <ul className="flex flex-col gap-1.5">
                    {simulation.eliminated.map((path) => (
                      <li key={path.pathId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-success/30 bg-success/5 px-3 py-2 text-[12px]">
                        <span className="min-w-0 break-words text-foreground [overflow-wrap:anywhere]">{path.title}</span>
                        <span className="flex items-center gap-1.5 text-[11px] text-subtle">
                          <Badge variant="outline">{PATH_TYPE_LABEL[path.pathType] ?? path.pathType}</Badge>
                          <span className="tabular font-mono">{path.assessment.score} → eliminated</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <h4 className="mt-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Paths remaining ({simulation.remaining.length})</h4>
                {simulation.remaining.length === 0 ? (
                  <p className="text-[12px] text-muted-foreground">No modeled paths remain after this simulated change.</p>
                ) : (
                  <ul className="flex max-h-[220px] flex-col gap-1.5 overflow-y-auto pr-1">
                    {simulation.remaining.map((path) => (
                      <li key={path.pathId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-2/30 px-3 py-2 text-[12px]">
                        <span className="min-w-0 break-words text-foreground [overflow-wrap:anywhere]">{path.title}</span>
                        <span className="tabular font-mono text-[11px] text-muted-foreground">{path.assessment.score}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div className="flex flex-col gap-2">
                <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Score changes ({simulation.scoreChanges.length})</h4>
                {simulation.scoreChanges.length === 0 ? (
                  <p className="text-[12px] text-muted-foreground">No modeled path score changes in this simulation.</p>
                ) : (
                  <ul className="flex flex-col gap-1.5">
                    {simulation.scoreChanges.slice(0, 12).map((change) => (
                      <li key={change.pathId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-2/30 px-3 py-2 text-[12px]">
                        <span className="min-w-0 break-words text-foreground [overflow-wrap:anywhere]">{change.title}</span>
                        <span className="tabular font-mono text-[11px] text-muted-foreground">
                          {change.beforeScore} → {change.afterScore} ({change.delta >= 0 ? '+' : ''}{change.delta})
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <h4 className="mt-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Findings still open after the simulation ({simulation.unresolvedFindings.length})</h4>
                {simulation.unresolvedFindings.length === 0 ? (
                  <p className="text-[12px] text-muted-foreground">No supporting finding remains open after this simulation.</p>
                ) : (
                  <ul className="flex max-h-[160px] flex-col gap-1.5 overflow-y-auto pr-1">
                    {simulation.unresolvedFindings.map((finding) => (
                      <li key={finding.findingId} className="rounded-md border border-border bg-surface-2/30 px-3 py-2 text-[11px]">
                        <span className="font-medium text-foreground">[{finding.engine.toUpperCase()} · {finding.severity}] {finding.title}</span>
                        <p className="mt-0.5 text-muted-foreground">{finding.reason}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
            <details className="rounded-md border border-border bg-surface-2/30 px-3 py-2 text-[12px] text-muted-foreground">
              <summary className="cursor-pointer font-medium text-foreground">Simulation assumptions</summary>
              <ul className="mt-2 list-disc space-y-1 pl-4">
                {simulation.assumptions.map((assumption) => (
                  <li key={assumption}>{assumption}</li>
                ))}
              </ul>
            </details>
          </CardContent>
        </Card>
      ) : null}

      {/* Rules and limits */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <TriangleAlert className="size-4 text-warning" aria-hidden="true" />
            Path rules, scope and limits
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-[12px] leading-relaxed text-muted-foreground">
          <p>
            <span className="font-medium text-foreground">Path rules ({model?.rules.pathRulesVersion ?? 'attackmap-paths-0.1'}):</span> bounded deterministic
            BFS over compatible relationship meanings only. Entries are internet-exposed assets, internet-exposed services and identities. Destinations
            are vulnerable packages with open VULNTRACE findings, privileged roles or permissions from PRIVILEGE wildcard/sensitive grants, and critical or
            high criticality assets. Depth ≤ {model?.limits.path.maxDepth ?? 6}, ≤ {model?.limits.path.maxPathsPerEntry ?? 8} paths per entry, ≤{' '}
            {model?.limits.path.maxPaths ?? 150} paths and ≤ {model?.limits.path.maxExpansions ?? 20000} expansions per analysis. Relationships that
            would create a cycle are not followed; duplicate paths are removed. Confidence is the product of edge and supporting finding confidences.
          </p>
          <p>
            <span className="font-medium text-foreground">What ATTACKMAP does not claim:</span> imported relationships are declared facts of the authorized
            model, not live-verified observations. A modeled path is a potential path, never proof of compromise, exploitation, attacker control of an
            identity or network reachability. Missing relationships are not proof that a relationship does not exist. Missing findings make a path
            incomplete and hypothetical instead of inventing evidence. Path findings are kept separate from connected-component exposure chains.
          </p>
          <p className="text-[11px] text-subtle">
            Import limits per file: {model?.limits.import.maxAssets ?? 1000} assets, {model?.limits.import.maxServices ?? 3000} services,{' '}
            {model?.limits.import.maxRelationships ?? 10000} relationships, {model?.limits.import.maxCsvRows ?? 15000} CSV rows, max 2 MB. Malformed,
            ambiguous or duplicate records are rejected with a list of issues. Unresolved references and skipped relationships are reported as partial
            coverage. What-if simulations are read-only and recorded in the audit log as <span className="font-mono">attackmap.what_if</span>.
          </p>
        </CardContent>
      </Card>

      <FindingDetailDrawer
        findingId={selectedFindingId}
        onClose={() => setSelectedFindingId(null)}
        onChanged={() => setTick((value) => value + 1)}
        canTriage={canUpload}
      />
    </div>
  );
}

function Stat({ label, value, hint }: { label: string; value: number; hint?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface-2/40 px-3 py-2.5">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</p>
      <p className="tabular mt-0.5 font-mono text-xl font-semibold leading-none text-foreground">{value}</p>
      {hint ? <p className="mt-1 truncate text-[11px] text-subtle" title={hint}>{hint}</p> : null}
    </div>
  );
}

function Meta({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</dt>
      <dd className={cn('break-words text-foreground [overflow-wrap:anywhere]', mono && 'font-mono text-[11px]')}>{value}</dd>
    </div>
  );
}
