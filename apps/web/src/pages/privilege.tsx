import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent } from 'react';
import {

  CheckCircle2,
  FileUp,
  History,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  TriangleAlert,
  UploadCloud,
  Users,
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
import { ScanStatusBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import type { FindingWithAssessment, MeResponse, PrivilegeModelResponse, ScanRunRecord } from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ALLOWED_EXTENSIONS = ['.json', '.csv'];
const ACTIVE_STATUSES = ['queued', 'running'];
const OPEN_EXCLUDED = ['resolved', 'accepted_risk', 'false_positive'];

type SessionState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready'; me: MeResponse };

type ModelTab = 'users' | 'roles' | 'permissions' | 'assignments';

const MODEL_TABS: Array<{ id: ModelTab; label: string }> = [
  { id: 'users', label: 'Users' },
  { id: 'roles', label: 'Roles' },
  { id: 'permissions', label: 'Permissions' },
  { id: 'assignments', label: 'Assignments' },
];

function daysSince(iso: string | null, referenceIso: string | null | undefined): number | null {
  if (!iso) return null;
  const then = new Date(iso).getTime();
  const ref = referenceIso ? new Date(referenceIso).getTime() : Date.now();
  if (Number.isNaN(then) || Number.isNaN(ref)) return null;
  return Math.floor((ref - then) / 86_400_000);
}

/**
 * PRIVILEGE workspace: upload an access snapshot (JSON bundle or CSV), inspect
 * import coverage and the normalized access model, and review inferred
 * least-privilege findings. No live identity provider connection is used.
 */
export function PrivilegePage({ onSessionChange }: { onSessionChange: (signedIn: boolean) => void }) {
  const [session, setSession] = useState<SessionState>({ phase: 'loading' });
  const [model, setModel] = useState<PrivilegeModelResponse | null>(null);
  const [modelError, setModelError] = useState<string | null>(null);
  const [scans, setScans] = useState<ScanRunRecord[]>([]);
  const [scansError, setScansError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [scanDetail, setScanDetail] = useState<ScanRunRecord | null>(null);
  const [findings, setFindings] = useState<FindingWithAssessment[]>([]);
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);
  const [modelTab, setModelTab] = useState<ModelTab>('users');
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadIssues, setUploadIssues] = useState<string[]>([]);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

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
      setSession({ phase: 'error', message: error instanceof Error ? error.message : 'PRIVILEGE could not be loaded.' });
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
    // Load import history, the access model and current snapshot findings.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoading(true);
    setScansError(null);
    setModelError(null);
    setFindingsError(null);
    (async () => {
      try {
        const [scansRes, modelRes, findingRes] = await Promise.all([
          apiFetch<{ items: ScanRunRecord[] }>('/scans?engine=privilege&limit=50'),
          apiFetch<PrivilegeModelResponse>('/privilege/model'),
          apiFetch<{ items: FindingWithAssessment[] }>('/findings?engine=privilege&limit=500'),
        ]);
        if (cancelled) return;
        setScans(scansRes.items);
        setModel(modelRes);
        setFindings(
          findingRes.items.sort((a, b) => (b.assessment?.score ?? -1) - (a.assessment?.score ?? -1) || a.title.localeCompare(b.title)),
        );
        const id = selectedId ?? scansRes.items[0]?.id ?? null;
        setScanDetail(scansRes.items.find((scan) => scan.id === id) ?? null);
      } catch (error) {
        if (cancelled) return;
        if (handleAuthError(error)) return;
        const message = error instanceof ApiError ? error.message : 'PRIVILEGE data could not be loaded.';
        setScansError(message);
        setModelError(message);
        setFindingsError(message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session.phase, selectedId, tick, handleAuthError]);

  const isActive = scanDetail !== null && ACTIVE_STATUSES.includes(scanDetail.status);
  useEffect(() => {
    if (!isActive) return;
    const timer = setTimeout(() => setTick((value) => value + 1), 800);
    return () => clearTimeout(timer);
  }, [isActive, tick, scanDetail]);

  const handleFile = useCallback(async (file: File) => {
    setUploadError(null);
    setUploadIssues([]);
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      setUploadError('Unsupported file type. Upload a .json bundle or a .csv access snapshot.');
      return;
    }
    if (file.size === 0) {
      setUploadError('The selected file is empty.');
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setUploadError(`The file is ${(file.size / (1024 * 1024)).toFixed(1)} MB. The maximum accepted snapshot size is 2 MB.`);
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
        body: JSON.stringify({ engine: 'privilege', filename: file.name, content }),
      });
      setSelectedId(res.scan.id);
      setScanDetail(res.scan);
      setTick((value) => value + 1);
    } catch (error) {
      if (error instanceof ApiError) {
        setUploadError(error.message);
        const details = error.details as { reason?: string; issues?: Array<{ path?: string; message?: string }> } | undefined;
        const issues: string[] = [];
        if (details?.reason && details.reason !== 'INVALID_ACCESS_IMPORT') issues.push(`Reason: ${details.reason}`);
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

  const openFindings = useMemo(() => findings.filter((finding) => !OPEN_EXCLUDED.includes(finding.status)), [findings]);
  const visibleFindings = showAllFindings ? findings : openFindings;
  const referenceIso = scanDetail?.summary.referenceDate ?? model?.latestImport?.summary.referenceDate ?? null;
  const dormantDays = model?.rules.dormantRoleDays ?? 90;

  if (session.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Loading PRIVILEGE" rows={4} />
      </Card>
    );
  }
  if (session.phase === 'error') {
    return <ErrorState title="PRIVILEGE is not available" message={session.message} onRetry={() => void loadSession()} />;
  }
  if (session.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => void loadSession()} />;
  }

  const canUpload = session.me.role !== 'viewer';
  const counts = model?.counts;
  const summary = scanDetail?.summary ?? {};
  const importWarnings = summary.warnings ?? [];
  const importErrors = summary.errors ?? [];
  const hasSnapshot = Boolean(counts && counts.users + counts.roles + counts.permissions + counts.assignments > 0);

  return (
    <div className="flex flex-col gap-6">
      <EngineMasthead
        engine="privilege"
        description="Upload a JSON bundle or a single CSV file with users, roles, permissions and assignments. Each import replaces the previous access snapshot for this workspace. SURFACE never connects to a live identity provider."
        meta={
          <>
            <span>
              Workspace <span className="text-foreground">{session.me.organization.name}</span>
            </span>
            <span className="text-border-strong" aria-hidden="true">/</span>
            <span>
              Source <span className="text-foreground">uploaded snapshot · no live IdP</span>
            </span>
            {model ? (
              <>
                <span className="text-border-strong" aria-hidden="true">/</span>
                <span>
                  Rules <span className="font-mono text-foreground">{model.rules.version}</span>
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
          Fictional sample snapshot: <span className="font-mono text-muted-foreground">docs/examples/privilege-demo.json</span>
        </p>
      </EngineMasthead>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        {/* Upload */}
        <Card className="surface-gradient">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="size-4 text-info" aria-hidden="true" />
              Analyze an access snapshot
            </CardTitle>
            <CardDescription>
              Upload a JSON bundle or a single CSV file with users, roles, permissions and assignments. Each import is a full point-in-time
              snapshot: it replaces the previous snapshot for this workspace. Files are validated as data and never executed.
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
              data-testid="privilege-dropzone"
            >
              <span className="flex size-10 items-center justify-center rounded-lg border border-border bg-surface-2 text-info">
                {uploadBusy ? <Spinner /> : <FileUp className="size-5" aria-hidden="true" />}
              </span>
              <p className="text-[13px] text-foreground">
                {uploadBusy ? 'Validating snapshot and evaluating rules…' : 'Drop a .json or .csv access snapshot here, or choose a file'}
              </p>
              <p className="text-[11px] text-subtle">Max 2 MB · JSON or CSV · uploaded files are never executed</p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.csv,application/json,text/csv"
                className="sr-only"
                onChange={onFileInput}
                disabled={uploadBusy || !canUpload}
                data-testid="privilege-input"
                aria-label="Access snapshot file"
              />
              <Button size="sm" className="mt-1" onClick={() => fileInputRef.current?.click()} disabled={uploadBusy || !canUpload}>
                {uploadBusy ? <Spinner /> : <UploadCloud aria-hidden="true" />}
                Choose snapshot
              </Button>
              {!canUpload ? <p className="text-[12px] text-warning">Your role is read-only. Ask an owner or analyst to import snapshots.</p> : null}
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
              <summary className="cursor-pointer text-[12px] font-medium text-foreground">Accepted snapshot formats</summary>
              <div className="mt-2 flex flex-col gap-2">
                <p>
                  <span className="font-medium text-foreground">JSON bundle:</span> object with <code className="font-mono">users</code>,{' '}
                  <code className="font-mono">roles</code>, <code className="font-mono">permissions</code>,{' '}
                  <code className="font-mono">assignments</code>, plus optional <code className="font-mono">reference_date</code> and{' '}
                  <code className="font-mono">asset_name</code>.
                </p>
                <ul className="list-disc space-y-0.5 pl-4 font-mono text-[11px] text-subtle">
                  <li>user: id, name?, email?, type?, department?, status?, last_active_at?</li>
                  <li>role: id, name?, description?, permissions? (permission ids), last_used_at?</li>
                  <li>permission: id, key ({'{resource}:{action}'}) or resource + action, description?</li>
                  <li>assignment: id, user, role, scope?, assigned_at?</li>
                </ul>
                <p>
                  <span className="font-medium text-foreground">CSV:</span> one header row with <code className="font-mono">record_type</code>{' '}
                  (<code className="font-mono">user</code>, <code className="font-mono">role</code>, <code className="font-mono">permission</code>,{' '}
                  <code className="font-mono">assignment</code>) and the same field names as JSON.
                </p>
                <p>Malformed, ambiguous or dangling records are rejected with a list of issues. Nothing is repaired silently.</p>
              </div>
            </details>
          </CardContent>
        </Card>

        {/* Import history */}
        <Card className="flex flex-col">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <History className="size-4 text-subtle" aria-hidden="true" />
              Import history
            </CardTitle>
            <CardDescription>
              {scans.length === 0 ? 'No access imports yet.' : `${scans.length} snapshot import${scans.length === 1 ? '' : 's'} in this workspace.`}
            </CardDescription>
          </CardHeader>
          <CardContent className="max-h-[360px] overflow-y-auto px-3 pb-3">
            {scansError ? (
              <p className="px-1 text-[12px] text-[#ff9a9d]">{scansError}</p>
            ) : scans.length === 0 ? (
              <p className="px-1 pb-2 text-[12px] text-subtle">Upload a snapshot to create the first import run.</p>
            ) : (
              <ul className="flex flex-col gap-1" data-testid="privilege-history">
                {scans.map((scan) => {
                  const active = scan.id === selectedId;
                  return (
                    <li key={scan.id}>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedId(scan.id);
                          setScanDetail(scan);
                        }}
                        aria-current={active ? 'true' : undefined}
                        className={cn(
                          'flex w-full flex-col gap-1.5 rounded-md border px-2.5 py-2 text-left transition-colors',
                          active ? 'border-info/40 bg-info-soft/30' : 'border-transparent hover:border-border hover:bg-surface-2/60',
                        )}
                        data-testid="privilege-history-item"
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[12px] text-foreground">
                            {String(scan.summary.fileName ?? scan.sourceFile ?? 'snapshot')}
                          </span>
                          <ScanStatusBadge status={scan.status} />
                        </span>
                        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-subtle">
                          <span>{formatDateTime(scan.createdAt)}</span>
                          {scan.summary.counts ? (
                            <span className="tabular">
                              {scan.summary.counts.users ?? 0} users · {scan.summary.counts.roles ?? 0} roles
                            </span>
                          ) : null}
                          <span className="tabular">{scan.findingsProduced} findings</span>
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

      {/* Selected import detail */}
      {scanDetail ? (
        <Card data-testid="privilege-import-detail">
          <CardHeader className="gap-2">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex min-w-0 flex-col gap-1">
                <div className="flex flex-wrap items-center gap-2">
                  <ScanStatusBadge status={scanDetail.status} />
                  <span className="font-mono text-[11px] text-subtle">{scanDetail.id}</span>
                  {summary.format ? <Badge variant="outline">{String(summary.format).toUpperCase()} snapshot</Badge> : null}
                  {referenceIso ? <Badge variant="outline">Reference date {formatDateTime(referenceIso)}</Badge> : null}
                </div>
                <CardTitle className="text-base">{String(summary.assetName ?? summary.fileName ?? scanDetail.sourceFile ?? 'Access snapshot')}</CardTitle>
                <CardDescription>
                  {String(summary.fileName ?? scanDetail.sourceFile ?? 'snapshot')} · {formatDateTime(scanDetail.createdAt)}
                  {scanDetail.sourceHash ? (
                    <>
                      {' '}
                      · SHA-256 <span className="font-mono text-[11px]">{scanDetail.sourceHash.slice(0, 16)}…</span>
                    </>
                  ) : null}
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {isActive ? (
              <div className="flex items-center gap-3 rounded-lg border border-info/30 bg-info-soft/40 px-4 py-3 text-[13px] text-[#bfeaf4]" role="status">
                <Spinner className="text-info" />
                <span>Validating the snapshot, evaluating rules and recalculating risk. This panel updates automatically.</span>
              </div>
            ) : null}

            {scanDetail.status === 'failed' ? (
              <Alert variant="danger" title="Import failed">
                {importErrors.length > 0 ? (
                  <ul className="list-disc space-y-0.5 pl-4">
                    {importErrors.map((issue) => (
                      <li key={issue} className="break-words [overflow-wrap:anywhere]">{issue}</li>
                    ))}
                  </ul>
                ) : (
                  (scanDetail.error ?? 'The snapshot could not be imported.')
                )}
                <p className="mt-1">The previous snapshot for this workspace was kept. Nothing from the failed import was stored.</p>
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

            {scanDetail.status === 'completed' ? (
              <>
                {summary.coverage ? (
                  summary.coverage.complete ? (
                    <p className="flex items-start gap-1.5 text-[12px] text-[#6fe3ab]">
                      <CheckCircle2 className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        Complete snapshot coverage: every record in the uploaded file was validated and evaluated. {summary.coverage.note}
                      </span>
                    </p>
                  ) : (
                    <Alert variant="warning" title="Incomplete snapshot coverage">{summary.coverage.note}</Alert>
                  )
                ) : null}
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-6">
                  <PrivilegeStat label="Users" value={summary.counts?.users ?? 0} />
                  <PrivilegeStat label="Roles" value={summary.counts?.roles ?? 0} />
                  <PrivilegeStat label="Permissions" value={summary.counts?.permissions ?? 0} />
                  <PrivilegeStat label="Assignments" value={summary.counts?.assignments ?? 0} />
                  <PrivilegeStat label="Findings" value={scanDetail.findingsProduced} hint={scanDetail.findingsProduced > 0 ? 'Inferred access risk' : 'No rule matched'} />
                  <PrivilegeStat
                    label="Stale resolved"
                    value={summary.staleFindingsResolved ?? 0}
                    hint="Prior findings no longer produced by rules"
                  />
                </div>
                {(summary.skippedChains ?? 0) > 0 ? (
                  <p className="text-[11px] text-subtle">
                    {summary.skippedChains} exposure chain(s) were not built because the per-organization chain limit was reached. Findings remain
                    available in the Exposure Center.
                  </p>
                ) : null}
              </>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {/* Access model */}
      <Card data-testid="privilege-model">
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 pb-3">
          <div className="flex min-w-0 flex-col gap-1">
            <CardTitle className="text-base">Current access model</CardTitle>
            <CardDescription>
              Normalized from the latest successful snapshot. Assignments and grants shown here are verified facts of the uploaded file.
            </CardDescription>
          </div>
          {model?.latestImport ? (
            <span className="text-[11px] text-subtle">
              Snapshot {formatDateTime(model.latestImport.createdAt)} ·{' '}
              <span className="font-mono">{String(model.latestImport.summary.fileName ?? model.latestImport.sourceFile ?? '')}</span>
            </span>
          ) : null}
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {modelError ? (
            <ErrorState title="Access model could not be loaded" message={modelError} onRetry={() => setTick((value) => value + 1)} />
          ) : !hasSnapshot ? (
            <EmptyState
              icon={<Users aria-hidden="true" />}
              title="No access snapshot yet"
              description="Upload a JSON bundle or CSV snapshot above. PRIVILEGE normalizes users, roles, permissions and assignments, then applies explicit rules to infer access risk. It does not connect to a live identity provider."
            />
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
                <PrivilegeStat label="Users" value={counts!.users} hint={`${counts!.disabledUsers} disabled · ${counts!.serviceAccounts} service`} />
                <PrivilegeStat label="Roles" value={counts!.roles} hint={`${counts!.unassignedRoles} unassigned`} />
                <PrivilegeStat label="Permissions" value={counts!.permissions} hint={`${counts!.wildcardPermissions} wildcard`} />
                <PrivilegeStat label="Assignments" value={counts!.assignments} hint="Verified in snapshot" />
              </div>

              <div className="flex flex-wrap gap-1 border-b border-border" role="tablist" aria-label="Access model views">
                {MODEL_TABS.map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={modelTab === tab.id}
                    onClick={() => setModelTab(tab.id)}
                    className={cn(
                      '-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-[12px] font-medium transition-colors',
                      modelTab === tab.id ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground',
                    )}
                  >
                    {tab.label}
                    <span className="tabular rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                      {tab.id === 'users'
                        ? model!.users.length
                        : tab.id === 'roles'
                          ? model!.roles.length
                          : tab.id === 'permissions'
                            ? model!.permissions.length
                            : model!.assignments.length}
                    </span>
                  </button>
                ))}
              </div>

              {modelTab === 'users' ? (
                model!.users.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">No users in this snapshot.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[720px] border-separate border-spacing-0 text-left text-[12px]">
                      <thead>
                        <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">User</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Type</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Status</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Department</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Roles</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Last active</th>
                        </tr>
                      </thead>
                      <tbody>
                        {model!.users.map((user) => (
                          <tr key={user.id} className="align-top hover:bg-surface-2/40">
                            <td className="border-b border-border/70 px-2 py-2">
                              <span className="block font-medium text-foreground">{user.displayName ?? user.principal}</span>
                              <span className="block font-mono text-[11px] text-subtle">
                                {user.principal}
                                {user.email ? ` · ${user.email}` : ''}
                              </span>
                            </td>
                            <td className="border-b border-border/70 px-2 py-2">
                              <Badge variant={user.type === 'service' ? 'warning' : 'outline'}>{titleCase(user.type)}</Badge>
                            </td>
                            <td className="border-b border-border/70 px-2 py-2">
                              <Badge variant={user.status === 'disabled' ? 'danger' : user.status === 'active' ? 'success' : 'outline'}>
                                {titleCase(user.status)}
                              </Badge>
                            </td>
                            <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">{user.department ?? '—'}</td>
                            <td className="border-b border-border/70 px-2 py-2">
                              {user.roles.length === 0 ? (
                                <span className="text-subtle">No roles assigned</span>
                              ) : (
                                <span className="flex flex-wrap gap-1">
                                  {user.roles.map((role) => (
                                    <Badge key={role.assignmentId} variant="secondary">
                                      {role.name}
                                    </Badge>
                                  ))}
                                </span>
                              )}
                            </td>
                            <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">
                              {user.lastActiveAt ? formatDateTime(user.lastActiveAt) : 'Not in snapshot'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              ) : null}

              {modelTab === 'roles' ? (
                model!.roles.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">No roles in this snapshot.</p>
                ) : (
                  <ul className="flex flex-col gap-2">
                    {model!.roles.map((role) => {
                      const dormant = daysSince(role.lastUsedAt, referenceIso);
                      const isDormant = dormant !== null && dormant > dormantDays;
                      return (
                        <li key={role.id} className="rounded-lg border border-border bg-surface-2/30 p-3">
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="flex min-w-0 flex-col gap-0.5">
                              <span className="text-[13px] font-medium text-foreground">{role.name}</span>
                              <span className="font-mono text-[11px] text-subtle">
                                {role.externalId ?? role.id}
                                {role.description ? ` · ${role.description}` : ''}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5">
                              {role.assignedUserCount === 0 ? <Badge variant="warning">Unassigned</Badge> : <Badge variant="outline">{role.assignedUserCount} assigned user(s)</Badge>}
                              {role.lastUsedAt ? (
                                isDormant ? (
                                  <Badge variant="warning">Dormant {dormant}d</Badge>
                                ) : (
                                  <span className="text-[11px] text-subtle">Last used {formatDateTime(role.lastUsedAt)}</span>
                                )
                              ) : (
                                <span className="text-[11px] text-subtle">No last-used date in snapshot</span>
                              )}
                            </div>
                          </div>
                          <div className="mt-2 flex flex-wrap items-center gap-1.5">
                            {role.permissions.length === 0 ? (
                              <span className="text-[11px] text-subtle">No permissions granted</span>
                            ) : (
                              role.permissions.map((permission) => {
                                const wildcard = permission.resource === '*' || permission.action === '*';
                                return (
                                  <Badge key={permission.id} variant={wildcard ? 'danger' : 'secondary'} className="normal-case tracking-normal">
                                    <span className="font-mono">{permission.key}</span>
                                  </Badge>
                                );
                              })
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )
              ) : null}

              {modelTab === 'permissions' ? (
                model!.permissions.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">No permissions in this snapshot.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[560px] border-separate border-spacing-0 text-left text-[12px]">
                      <thead>
                        <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Key</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Resource</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Action</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Description</th>
                        </tr>
                      </thead>
                      <tbody>
                        {model!.permissions.map((permission) => (
                          <tr key={permission.id} className="hover:bg-surface-2/40">
                            <td className="border-b border-border/70 px-2 py-2 font-mono text-foreground">{permission.key}</td>
                            <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">
                              {permission.resource === '*' ? <Badge variant="danger">Wildcard resource</Badge> : permission.resource}
                            </td>
                            <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">
                              {permission.action === '*' ? <Badge variant="danger">Wildcard action</Badge> : permission.action}
                            </td>
                            <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">{permission.description ?? '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              ) : null}

              {modelTab === 'assignments' ? (
                model!.assignments.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">No role assignments in this snapshot.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[600px] border-separate border-spacing-0 text-left text-[12px]">
                      <thead>
                        <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Assignment</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">User</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Role</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Scope</th>
                          <th scope="col" className="border-b border-border px-2 py-2 font-medium">Assigned at</th>
                        </tr>
                      </thead>
                      <tbody>
                        {model!.assignments.map((assignment) => {
                          const user = model!.users.find((item) => item.id === assignment.identityId);
                          const role = model!.roles.find((item) => item.id === assignment.roleId);
                          return (
                            <tr key={assignment.id} className="hover:bg-surface-2/40">
                              <td className="border-b border-border/70 px-2 py-2 font-mono text-[11px] text-subtle">{assignment.externalId}</td>
                              <td className="border-b border-border/70 px-2 py-2 text-foreground">{user?.displayName ?? user?.principal ?? assignment.identityId}</td>
                              <td className="border-b border-border/70 px-2 py-2 text-foreground">{role?.name ?? assignment.roleId}</td>
                              <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">{assignment.scope ?? 'Organization'}</td>
                              <td className="border-b border-border/70 px-2 py-2 text-muted-foreground">
                                {assignment.assignedAt ? formatDateTime(assignment.assignedAt) : 'Not in snapshot'}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )
              ) : null}
            </>
          )}
        </CardContent>
      </Card>

      {/* Findings */}
      <Card data-testid="privilege-findings">
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 pb-3">
          <div className="flex min-w-0 flex-col gap-1">
            <CardTitle className="text-base">Least-privilege findings</CardTitle>
            <CardDescription>
              Inferred by explicit rules ({model?.rules.version ?? 'privilege-rules-0.1'}) from the stored snapshot. Each finding cites the rule,
              the facts and the snapshot file. Recommendations ask the role or policy owner to confirm the business need.
            </CardDescription>
          </div>
          <div className="flex items-center gap-1.5">
            <Button size="sm" variant={showAllFindings ? 'outline' : 'secondary'} onClick={() => setShowAllFindings(false)} aria-pressed={!showAllFindings}>
              Open ({openFindings.length})
            </Button>
            <Button size="sm" variant={showAllFindings ? 'secondary' : 'outline'} onClick={() => setShowAllFindings(true)} aria-pressed={showAllFindings}>
              All ({findings.length})
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {findingsError ? (
            <ErrorState title="PRIVILEGE findings could not be loaded" message={findingsError} onRetry={() => setTick((value) => value + 1)} />
          ) : loading && findings.length === 0 ? (
            <LoadingState label="Loading PRIVILEGE findings" rows={3} />
          ) : visibleFindings.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert aria-hidden="true" />}
              title={hasSnapshot ? 'No matching access-risk findings' : 'Findings appear after a snapshot import'}
              description={
                hasSnapshot
                  ? showAllFindings
                    ? 'The current snapshot produced no PRIVILEGE findings. Import a new snapshot after access changes to evaluate the rules again.'
                    : 'No open PRIVILEGE findings. Closed findings are available under All.'
                  : 'Import an access snapshot above. Wildcard grants, sensitive permissions, separation-of-duties conflicts, disabled identities with access, unassigned roles and dormant roles are evaluated.'
              }
            />
          ) : (
            <div className="grid gap-3 lg:grid-cols-2">
              {visibleFindings.map((finding) => (
                <FindingCard
                  key={finding.id}
                  finding={finding}
                  score={finding.assessment?.score}
                  onSelect={(item) => setSelectedFindingId(item.id)}
                />
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Rules and limits */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <TriangleAlert className="size-4 text-warning" aria-hidden="true" />
            Rules, scope and limits
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-[12px] leading-relaxed text-muted-foreground">
          <p>
            <span className="font-medium text-foreground">Rules ({model?.rules.version ?? 'privilege-rules-0.1'}):</span> wildcard grant; sensitive
            permission; broad sensitive grant (≥{model?.rules.broadSensitiveGrantThreshold ?? 5} identities); separation-of-duties conflict
            (payment initiate + approve, access management + audit erase, access management + secret read); disabled identity with access;
            unassigned role; dormant role (&gt;{dormantDays} days before the snapshot reference date).
          </p>
          <p>
            <span className="font-medium text-foreground">What PRIVILEGE does not claim:</span> it never asserts that a permission is unnecessary.
            It does not know business context, compensating controls or access granted outside the uploaded snapshot. A snapshot import
            replaces the previous snapshot; findings no longer produced by the rules are resolved automatically.
          </p>
          <p className="text-[11px] text-subtle">
            Hard limits per import: 2000 users, 500 roles, 2000 permissions, 5000 assignments, 5000 role-permission links, 12000 CSV rows. Findings
            are capped at 1000 per import with a warning.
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

function PrivilegeStat({ label, value, hint }: { label: string; value: number; hint?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface-2/40 px-3 py-2.5">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</p>
      <p className="tabular mt-0.5 font-mono text-xl font-semibold leading-none text-foreground">{value}</p>
      {hint ? <p className="mt-1 truncate text-[11px] text-subtle" title={hint}>{hint}</p> : null}
    </div>
  );
}

