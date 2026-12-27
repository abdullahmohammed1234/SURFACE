import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent } from 'react';
import {
  ArrowRight,
  Boxes,
  CheckCircle2,
  FileUp,
  GitBranch,
  History,
  Layers,
  RefreshCw,
  ShieldAlert,
  TriangleAlert,
  UploadCloud,
} from 'lucide-react';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { AuthPanel } from '@/components/domain/auth-panel';
import { FindingCard } from '@/components/domain/finding-card';
import { EngineMasthead } from '@/components/domain/engine-masthead';
import { FindingDetailDrawer } from '@/components/domain/finding-detail';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { ScanStatusBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import type { FindingWithAssessment, MeResponse, ScanPackageRow, ScanRunRecord } from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

// Cytoscape is code-split: the dependency graph loads only when its tab opens.
const DependencyGraph = lazy(() => import('@/components/domain/dependency-graph').then((module) => ({ default: module.DependencyGraph })));

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ALLOWED_EXTENSIONS = ['.json', '.lock'];
const ACTIVE_STATUSES = ['queued', 'running'];

type SessionState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready'; me: MeResponse };

export function VulntracePage({
  onSessionChange,
  onOpenExposure,
}: {
  onSessionChange: (signedIn: boolean) => void;
  onOpenExposure: () => void;
}) {
  const [session, setSession] = useState<SessionState>({ phase: 'loading' });
  const [scans, setScans] = useState<ScanRunRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [scanDetail, setScanDetail] = useState<ScanRunRecord | null>(null);
  const [packages, setPackages] = useState<ScanPackageRow[]>([]);
  const [findings, setFindings] = useState<FindingWithAssessment[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [tab, setTab] = useState<'inventory' | 'graph' | 'findings'>('inventory');
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadIssues, setUploadIssues] = useState<string[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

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
      setSession({ phase: 'error', message: error instanceof Error ? error.message : 'VULNTRACE could not be loaded.' });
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
    // Fetch scan history and the selected scan whenever the selection or a poll tick changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setDetailLoading(true);
    setDetailError(null);
    (async () => {
      try {
        const scansRes = await apiFetch<{ items: ScanRunRecord[] }>('/scans?engine=vulntrace&limit=50');
        if (cancelled) return;
        setScans(scansRes.items);
        const id = selectedId ?? scansRes.items[0]?.id ?? null;
        if (id && id !== selectedId) {
          setSelectedId(id);
          return;
        }
        if (!id) {
          setScanDetail(null);
          setPackages([]);
          setFindings([]);
          return;
        }
        const [scanRes, pkgRes, findingRes] = await Promise.all([
          apiFetch<{ scan: ScanRunRecord }>(`/scans/${encodeURIComponent(id)}`),
          apiFetch<{ items: ScanPackageRow[] }>(`/scans/${encodeURIComponent(id)}/packages`),
          apiFetch<{ items: FindingWithAssessment[] }>('/findings?engine=vulntrace&limit=500'),
        ]);
        if (cancelled) return;
        setScanDetail(scanRes.scan);
        setPackages(pkgRes.items);
        const purls = new Set(pkgRes.items.map((p) => p.purl ?? p.packageId));
        setFindings(
          findingRes.items.filter((f) => f.affectedEntities.some((e) => e.kind === 'software_package' && purls.has(e.id))),
        );
      } catch (error) {
        if (cancelled) return;
        if (error instanceof ApiError && error.status === 401) {
          onSessionChange(false);
          setSession({ phase: 'unauthenticated' });
          return;
        }
        setDetailError(error instanceof ApiError ? error.message : 'Scan details could not be loaded.');
      } finally {
        if (!cancelled) setDetailLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session.phase, selectedId, tick, onSessionChange]);

  // Poll while the selected scan is queued or running.
  const isActive = scanDetail !== null && ACTIVE_STATUSES.includes(scanDetail.status);
  useEffect(() => {
    if (!isActive) return;
    const timer = setTimeout(() => setTick((value) => value + 1), 800);
    return () => clearTimeout(timer);
  }, [isActive, tick, scanDetail]);

  const handleFile = useCallback(
    async (file: File) => {
      setUploadError(null);
      setUploadIssues([]);
      const lower = file.name.toLowerCase();
      const extensionOk = ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext));
      if (!extensionOk) {
        setUploadError('Unsupported file type. Upload an npm package-lock.json, npm-shrinkwrap.json or package.json file.');
        return;
      }
      if (file.size === 0) {
        setUploadError('The selected file is empty.');
        return;
      }
      if (file.size > MAX_FILE_BYTES) {
        setUploadError(`The file is ${(file.size / (1024 * 1024)).toFixed(1)} MB. The maximum accepted manifest size is 2 MB.`);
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
          body: JSON.stringify({ filename: file.name, content }),
        });
        setTab('inventory');
        setSelectedId(res.scan.id);
        setScanDetail(res.scan);
        setTick((value) => value + 1);
      } catch (error) {
        if (error instanceof ApiError) {
          setUploadError(error.message);
          const details = error.details as { reason?: string; issues?: Array<{ path?: string; message?: string }> } | undefined;
          const issues: string[] = [];
          if (details?.reason) issues.push(`Reason: ${details.reason}`);
          if (details?.issues) issues.push(...details.issues.map((i) => `${i.path ? `${i.path}: ` : ''}${i.message ?? ''}`));
          setUploadIssues(issues);
          if (error.status === 409) setTick((value) => value + 1);
        } else {
          setUploadError('The upload failed. Check that the API is running and try again.');
        }
      } finally {
        setUploadBusy(false);
      }
    },
    [],
  );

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

  if (session.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Loading VULNTRACE" rows={4} />
      </Card>
    );
  }
  if (session.phase === 'error') {
    return <ErrorState title="VULNTRACE is not available" message={session.message} onRetry={() => void loadSession()} />;
  }
  if (session.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => void loadSession()} />;
  }

  const canUpload = session.me.role !== 'viewer';
  const summary = scanDetail?.summary ?? {};
  const coverage = summary.coverage;
  const warnings = summary.warnings ?? [];
  const errors = summary.errors ?? [];
  const stats = scanDetail?.stats ?? {};
  const severityCounts = findings.reduce<Record<string, number>>((acc, f) => {
    if (['resolved', 'accepted_risk', 'false_positive'].includes(f.status)) return acc;
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="flex flex-col gap-6">
      <EngineMasthead
        engine="vulntrace"
        description="Upload a package-lock.json (v1–v3) or a pinned package.json. VULNTRACE checks every exact package version against OSV.dev and keeps the manifest, dependency path and advisory evidence for each finding."
        meta={
          <>
            <span>
              Workspace <span className="text-foreground">{session.me.organization.name}</span>
            </span>
            <span className="text-border-strong" aria-hidden="true">/</span>
            <span>
              Source of truth <span className="text-foreground">OSV.dev</span>
            </span>
            <span className="text-border-strong" aria-hidden="true">/</span>
            <span>
              Runs <span className="tabular text-foreground">{scans.length}</span>
            </span>
          </>
        }
        action={
          <Button variant="secondary" size="sm" onClick={() => setTick((value) => value + 1)} disabled={detailLoading}>
            <RefreshCw className={cn(detailLoading && 'animate-spin')} aria-hidden="true" />
            Refresh
          </Button>
        }
      >
        <p className="text-[11px] text-subtle">
          Fictional sample manifest: <span className="font-mono text-muted-foreground">docs/examples/vulntrace-demo-package-lock.json</span>
        </p>
      </EngineMasthead>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        {/* Upload */}
        <Card className="surface-gradient">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UploadCloud className="size-4 text-info" aria-hidden="true" />
              Analyze an npm dependency manifest
            </CardTitle>
            <CardDescription>
              Upload a <span className="font-mono">package-lock.json</span> (lockfileVersion 1–3) for complete direct and transitive coverage, or a{' '}
              <span className="font-mono">package.json</span> with exact pinned versions. Every exact package version is queried against OSV.dev.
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
              data-testid="upload-dropzone"
            >
              <span className="flex size-10 items-center justify-center rounded-lg border border-border bg-surface-2 text-info">
                {uploadBusy ? <Spinner /> : <FileUp className="size-5" aria-hidden="true" />}
              </span>
              <p className="text-[13px] text-foreground">
                {uploadBusy ? 'Validating and starting the scan…' : 'Drop a .json or .lock manifest here, or choose a file'}
              </p>
              <p className="text-[11px] text-subtle">Max 2 MB · JSON only · files are parsed as data and never executed</p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.lock,application/json"
                className="sr-only"
                onChange={onFileInput}
                disabled={uploadBusy || !canUpload}
                data-testid="manifest-input"
                aria-label="Manifest file"
              />
              <Button size="sm" className="mt-1" onClick={() => fileInputRef.current?.click()} disabled={uploadBusy || !canUpload}>
                {uploadBusy ? <Spinner /> : <UploadCloud aria-hidden="true" />}
                Choose manifest
              </Button>
              {!canUpload ? <p className="text-[12px] text-warning">Your role is read-only. Ask an owner or analyst to run scans.</p> : null}
              {canUpload && isActive ? (
                <p className="text-[12px] text-info">A scan is already running for this workspace. It must finish before a new upload.</p>
              ) : null}
            </div>

            {uploadError ? (
              <Alert variant="danger" title="Scan was not started">
                {uploadError}
                {uploadIssues.length > 0 ? (
                  <ul className="mt-1 list-disc pl-4">
                    {uploadIssues.map((issue) => (
                      <li key={issue}>{issue}</li>
                    ))}
                  </ul>
                ) : null}
              </Alert>
            ) : null}

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-subtle">
              <span>Supported: package-lock.json v1/v2/v3 · npm-shrinkwrap.json · package.json</span>
              <span>Not supported: yarn.lock, pnpm-lock.yaml, remote URLs</span>
            </div>
          </CardContent>
        </Card>

        {/* Scan history */}
        <Card className="flex flex-col">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <History className="size-4 text-subtle" aria-hidden="true" />
              Scan history
            </CardTitle>
            <CardDescription>
              {scans.length === 0 ? 'No scans yet.' : `${scans.length} scan${scans.length === 1 ? '' : 's'} in this workspace.`}
            </CardDescription>
          </CardHeader>
          <CardContent className="max-h-[320px] overflow-y-auto px-3 pb-3">
            {scans.length === 0 ? (
              <p className="px-1 pb-2 text-[12px] text-subtle">Upload a manifest to create the first scan run.</p>
            ) : (
              <ul className="flex flex-col gap-1" data-testid="scan-history">
                {scans.map((scan) => {
                  const active = scan.id === selectedId;
                  return (
                    <li key={scan.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(scan.id)}
                        aria-current={active ? 'true' : undefined}
                        className={cn(
                          'flex w-full flex-col gap-1.5 rounded-md border px-2.5 py-2 text-left transition-colors',
                          active ? 'border-info/40 bg-info-soft/30' : 'border-transparent hover:border-border hover:bg-surface-2/60',
                        )}
                        data-testid="scan-history-item"
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[12px] text-foreground">{scan.sourceFile ?? 'manifest'}</span>
                          <ScanStatusBadge status={scan.status} />
                        </span>
                        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-subtle">
                          <span>{formatDateTime(scan.createdAt)}</span>
                          <span className="tabular">{scan.packageCount} pkg</span>
                          <span className="tabular">{scan.findingsProduced} findings</span>
                          {scan.durationMs !== null ? <span className="tabular">{scan.durationMs} ms</span> : null}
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

      {/* Scan detail */}
      {detailError ? (
        <ErrorState title="Scan details could not be loaded" message={detailError} onRetry={() => setTick((value) => value + 1)} />
      ) : !scanDetail && detailLoading ? (
        <Card>
          <LoadingState label="Loading scans" rows={4} />
        </Card>
      ) : !scanDetail ? (
        <EmptyState
          icon={<Layers aria-hidden="true" />}
          title="No scans yet"
          description="Upload an npm package-lock.json or pinned package.json above. VULNTRACE extracts every package, queries OSV.dev in batches, and stores evidence, findings, dependency relationships and risk assessments."
        />
      ) : (
        <Card data-testid="scan-detail">
          <CardHeader className="gap-2">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex min-w-0 flex-col gap-1">
                <div className="flex flex-wrap items-center gap-2">
                  <ScanStatusBadge status={scanDetail.status} />
                  <span className="font-mono text-[11px] text-subtle">{scanDetail.id}</span>
                  {summary.format ? <Badge variant="outline">{titleCase(String(summary.format))}</Badge> : null}
                </div>
                <CardTitle className="text-base">
                  {String(summary.rootName ?? summary.fileName ?? scanDetail.sourceFile ?? 'Manifest scan')}
                  {summary.rootVersion ? <span className="ml-1.5 font-mono text-[12px] font-normal text-subtle">v{String(summary.rootVersion)}</span> : null}
                </CardTitle>
                <CardDescription>
                  {scanDetail.sourceFile ?? 'manifest'} · {formatDateTime(scanDetail.createdAt)} ·{' '}
                  {scanDetail.durationMs !== null ? `${scanDetail.durationMs} ms` : 'in progress'}
                  {scanDetail.sourceHash ? (
                    <>
                      {' '}
                      · SHA-256 <span className="font-mono text-[11px]">{scanDetail.sourceHash.slice(0, 16)}…</span>
                    </>
                  ) : null}
                </CardDescription>
              </div>
              <Button size="sm" variant="secondary" onClick={onOpenExposure}>
                Open Exposure Center
                <ArrowRight aria-hidden="true" />
              </Button>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {isActive ? (
              <div className="flex items-center gap-3 rounded-lg border border-info/30 bg-info-soft/40 px-4 py-3 text-[13px] text-[#bfeaf4]" role="status">
                <Spinner className="text-info" />
                <div className="flex flex-col">
                  <span className="font-medium text-foreground">{scanDetail.status === 'queued' ? 'Scan queued' : 'Scan running'}</span>
                  <span className="text-[12px]">
                    Extracting packages, querying OSV.dev in batches, then building evidence, findings, relationships and risk assessments. This panel
                    updates automatically.
                  </span>
                </div>
              </div>
            ) : null}

            {scanDetail.status === 'failed' ? (
              <Alert variant="danger" title="Scan failed">
                {scanDetail.error ?? 'The scan did not complete.'}
                {stats.packagesQueryFailed ? (
                  <p className="mt-1">
                    {String(stats.packagesQueryFailed)} package(s) could not be checked against OSV. SURFACE does not report failed queries as clean
                    results.
                  </p>
                ) : null}
              </Alert>
            ) : null}

            {scanDetail.status === 'partial' || scanDetail.status === 'cancelled' ? (
              <Alert variant="warning" title="The scan completed with gaps">
                Some packages could not be checked against OSV. Findings come only from successfully retrieved advisory records; treat coverage as
                incomplete.
              </Alert>
            ) : null}

            {coverage && !coverage.complete ? (
              <Alert variant="warning" title="Incomplete dependency coverage">
                {coverage.note}
              </Alert>
            ) : null}

            {coverage && coverage.complete && scanDetail.status !== 'failed' && !isActive ? (
              <p className="flex items-center gap-1.5 text-[12px] text-[#6fe3ab]">
                <CheckCircle2 className="size-3.5" aria-hidden="true" />
                Complete coverage: {coverage.exact} exact package version(s) from {coverage.declared} declared dependenc
                {coverage.declared === 1 ? 'y' : 'ies'}, including transitive dependencies from the lockfile.
              </p>
            ) : null}

            {warnings.length > 0 && !isActive ? (
              <div className="flex flex-col gap-2">
                {findings.some((f) => (f.details as { severityAssumed?: boolean }).severityAssumed) ? (
                  <Alert variant="info" title="Severity assumed for at least one advisory">
                    An OSV record states no severity. SURFACE shows those findings as medium with confidence 80% and marks the assumption, instead of
                    inventing a rating.
                  </Alert>
                ) : null}
                <details className="rounded-lg border border-border bg-surface-2/40 px-3 py-2 text-[12px] text-muted-foreground">
                  <summary className="cursor-pointer text-foreground">Scan warnings ({warnings.length})</summary>
                  <ul className="mt-2 list-disc space-y-1 pl-5">
                    {warnings.slice(0, 30).map((warning) => (
                      <li key={warning}>{warning}</li>
                    ))}
                  </ul>
                </details>
              </div>
            ) : null}

            {errors.length > 0 ? (
              <div className="flex flex-col gap-1 rounded-lg border border-danger/30 bg-danger-soft/40 px-3 py-2 text-[12px] text-[#f6b3b5]">
                <span className="flex items-center gap-1.5 font-medium text-foreground">
                  <TriangleAlert className="size-3.5" aria-hidden="true" /> Scan errors ({errors.length})
                </span>
                <ul className="list-disc space-y-1 pl-5">
                  {errors.slice(0, 20).map((message) => (
                    <li key={message}>{message}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            {/* Metric tiles */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              <ScanStat label="Packages" value={scanDetail.packageCount} hint={`${String(stats.directPackages ?? 0)} direct · ${String(stats.transitivePackages ?? 0)} transitive`} />
              <ScanStat label="Queried OSV" value={String(stats.packagesQueried ?? 0)} hint={`${String(stats.packagesQueryFailed ?? 0)} failed`} />
              <ScanStat label="Vulnerable pkgs" value={String(stats.packagesVulnerable ?? 0)} hint={`${String(stats.packagesClean ?? 0)} no known match`} tone={(stats.packagesVulnerable ?? 0) > 0 ? 'danger' : 'neutral'} />
              <ScanStat label="Findings" value={scanDetail.findingsProduced} hint={`${String(stats.findingsDuplicateMerged ?? 0)} duplicate(s) merged`} tone={scanDetail.findingsProduced > 0 ? 'warning' : 'neutral'} />
              <ScanStat label="Chains" value={String(stats.chainsBuilt ?? stats.chains ?? 0)} hint="Built by the Intelligence Core" />
              <ScanStat label="OSV requests" value={String(stats.osvRequests ?? 0)} hint={`${String(stats.osvBatches ?? 0)} batch(es) · ${String(stats.osvDetailRequests ?? 0)} detail`} />
            </div>

            {/* Tabs */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border">
              <div role="tablist" aria-label="Scan results" className="-mb-px flex items-center gap-1">
                <TabButton active={tab === 'inventory'} onClick={() => setTab('inventory')} count={packages.length}>
                  <Boxes className="size-3.5" aria-hidden="true" />
                  <span className="sm:hidden">Inventory</span>
                  <span className="hidden sm:inline">Dependency inventory</span>
                </TabButton>
                <TabButton active={tab === 'graph'} onClick={() => setTab('graph')} count={packages.length}>
                  <GitBranch className="size-3.5" aria-hidden="true" />
                  <span className="sm:hidden">Graph</span>
                  <span className="hidden sm:inline">Dependency graph</span>
                </TabButton>
                <TabButton active={tab === 'findings'} onClick={() => setTab('findings')} count={findings.length}>
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                  <span className="sm:hidden">Findings</span>
                  <span className="hidden sm:inline">Vulnerability findings</span>
                </TabButton>
              </div>
              {tab === 'findings' && findings.length > 0 ? (
                <div className="flex flex-wrap items-center gap-1.5 pb-1.5">
                  {(['critical', 'high', 'medium', 'low', 'info'] as const)
                    .filter((sev) => (severityCounts[sev] ?? 0) > 0)
                    .map((sev) => (
                      <span key={sev} className="inline-flex items-center gap-1">
                        <SeverityBadge severity={sev} />
                        <span className="tabular text-[11px] text-muted-foreground">{severityCounts[sev]}</span>
                      </span>
                    ))}
                </div>
              ) : null}
            </div>

            {tab === 'inventory' ? (
              detailLoading && packages.length === 0 ? (
                <LoadingState label="Loading dependency inventory" rows={4} />
              ) : packages.length === 0 ? (
                <EmptyState title="No packages extracted" description={isActive ? 'The inventory appears when package extraction finishes.' : 'The manifest contained no packages with exact versions.'} />
              ) : (
                <div className="-mx-1 overflow-x-auto">
                  <table className="w-full min-w-[640px] border-separate border-spacing-0 text-left text-[12px]" data-testid="package-table">
                    <thead>
                      <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Package</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Version</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Dependency</th>
                        <th scope="col" className="border-b border-border px-2 py-2 font-medium">Path from application</th>
                        <th scope="col" className="border-b border-border px-2 py-2 text-right font-medium">Findings</th>
                      </tr>
                    </thead>
                    <tbody>
                      {packages.map((pkg) => (
                        <tr key={pkg.packageId} className="align-top hover:bg-surface-2/40">
                          <td className="border-b border-border/70 px-2 py-2 font-medium text-foreground">{pkg.name}</td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px] text-muted-foreground">{pkg.version ?? '—'}</td>
                          <td className="border-b border-border/70 px-2 py-2">
                            {pkg.direct ? (
                              <Badge variant="info">Direct</Badge>
                            ) : (
                              <Badge variant="outline" title={`Depth ${pkg.depth}`}>Transitive · d{pkg.depth}</Badge>
                            )}
                          </td>
                          <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px] text-subtle">
                            {pkg.dependencyPath.length > 0 ? pkg.dependencyPath.join(' → ') : '—'}
                          </td>
                          <td className="border-b border-border/70 px-2 py-2 text-right">
                            {pkg.findingCount > 0 ? (
                              <span className="inline-flex items-center gap-1.5">
                                {pkg.highestSeverity ? <SeverityBadge severity={pkg.highestSeverity} /> : null}
                                <span className="tabular text-muted-foreground">{pkg.findingCount}</span>
                              </span>
                            ) : (
                              <span className="text-subtle">0</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : tab === 'graph' ? (
              isActive ? (
                <LoadingState label="Waiting for the scan to finish before drawing the graph" rows={3} />
              ) : (
                <Suspense fallback={<LoadingState label="Loading dependency graph" rows={4} />}>
                  <DependencyGraph scanRunId={scanDetail.id} onOpenFinding={setSelectedFindingId} />
                </Suspense>
              )
            ) : detailLoading && findings.length === 0 && isActive ? (
              <LoadingState label="Waiting for findings" rows={3} />
            ) : findings.length === 0 ? (
              <EmptyState
                icon={<ShieldAlert aria-hidden="true" />}
                title={isActive ? 'Findings appear when the scan finishes' : 'No confirmed vulnerabilities in this scan'}
                description={
                  isActive
                    ? 'The scan is still querying OSV.dev.'
                    : scanDetail.status === 'failed'
                      ? 'OSV queries did not succeed, so SURFACE cannot say whether the packages are clean. Run the scan again.'
                      : 'OSV.dev returned no advisory for the exact package versions in this manifest. That is a true "no known match" result, not a failed query.'
                }
              />
            ) : (
              <div className="grid gap-3 lg:grid-cols-2" data-testid="scan-findings">
                {findings.map((finding) => (
                  <FindingCard
                    key={finding.id}
                    finding={finding}
                    score={finding.assessment?.score}
                    onSelect={(f) => setSelectedFindingId(f.id)}
                  />
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <FindingDetailDrawer
        findingId={selectedFindingId}
        onClose={() => setSelectedFindingId(null)}
        onChanged={() => setTick((value) => value + 1)}
        canTriage={session.me.role !== 'viewer'}
      />
    </div>
  );
}

function ScanStat({ label, value, hint, tone = 'neutral' }: { label: string; value: string | number; hint?: string; tone?: 'neutral' | 'danger' | 'warning' }) {
  return (
    <div className="rounded-lg border border-border bg-surface-2/40 px-3 py-2.5">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</p>
      <p
        className={cn(
          'tabular mt-0.5 font-mono text-xl font-semibold leading-none',
          tone === 'danger' ? 'text-[#ff8a8e]' : tone === 'warning' ? 'text-[#ffc56b]' : 'text-foreground',
        )}
      >
        {value}
      </p>
      {hint ? <p className="mt-1 truncate text-[11px] text-subtle" title={hint}>{hint}</p> : null}
    </div>
  );
}

function TabButton({ active, onClick, count, children }: { active: boolean; onClick: () => void; count: number; children: React.ReactNode }) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={cn(
        'inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-2 py-2 text-[12px] font-medium transition-colors sm:px-3 sm:text-[13px]',
        active ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground',
      )}
    >
      {children}
      <span className="tabular rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">{count}</span>
    </button>
  );
}
