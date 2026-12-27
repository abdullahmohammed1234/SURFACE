import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  FileUp,
  History,
  RefreshCw,
  ScanSearch,
  UploadCloud,
  X,
} from 'lucide-react';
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
import { ScanStatusBadge, StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import type {
  FindingWithAssessment,
  GhostprintModelResponse,
  GhostprintObservationRecord,
  GhostprintObservationsResponse,
  GhostprintRulesResponse,
  MeResponse,
  ScanRunRecord,
} from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';
import { safeExternalUrl } from '@/lib/url';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ALLOWED_EXTENSIONS = ['.json', '.csv'];
const ACTIVE_STATUSES = ['queued', 'running'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

const CATEGORY_BY_TYPE: Record<string, string> = {
  public_contact: 'public_information',
  internal_metadata: 'public_information',
  public_document: 'public_information',
  information_disclosure: 'public_information',
  internal_system_reference: 'public_information',
  dns_observation: 'domain_email',
  document_metadata: 'metadata_documents',
  digital_footprint: 'digital_footprint',
  domain_identity: 'digital_footprint',
  obsolete_record: 'digital_footprint',
};
const CSV_REQUIRED_COLUMNS = ['record_type', 'domain', 'source', 'observed_at', 'description', 'evidence', 'collection_method'];
const EMAIL_TEXT_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PHONE_TEXT_PATTERN = /\+\d{1,3}[\s.-]?\(?\d{2,4}\)?(?:[\s.-]?\d{2,4}){2,3}/g;

/** Mask contact data in local preview samples (display only; uploaded content is unchanged). */
function maskPreviewText(text: string): string {
  return text
    .replace(EMAIL_TEXT_PATTERN, (match) => {
      const [local, domain] = match.split('@');
      return `${(local ?? '').slice(0, 1)}***@${domain ?? 'masked'}`;
    })
    .replace(PHONE_TEXT_PATTERN, '*** (phone masked)');
}

function categoryCounts(recordTypes: Array<{ type: string; count: number }>): Array<{ category: string; count: number }> {
  const counts = new Map<string, number>();
  for (const entry of recordTypes) {
    const category = CATEGORY_BY_TYPE[entry.type] ?? 'other';
    counts.set(category, (counts.get(category) ?? 0) + entry.count);
  }
  return [...counts.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([category, count]) => ({ category, count }));
}

const CATEGORY_MEANING: Record<string, string> = {
  public_information: 'Public organizational information exposure',
  domain_email: 'Domain and email configuration exposure',
  metadata_documents: 'Metadata and document exposure',
  digital_footprint: 'Organizational digital footprint',
};

const STATUS_LABEL: Record<string, string> = {
  observed: 'Verified observation',
  inferred_exposure: 'Inferred exposure',
  missing_evidence: 'Missing evidence',
  unverified_hypothesis: 'Unverified hypothesis',
};

type SessionState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'unauthenticated' }
  | { phase: 'ready'; me: MeResponse };

interface ImportPreview {
  filename: string;
  format: 'json' | 'csv';
  content: string;
  size: number;
  count: number;
  recordTypes: Array<{ type: string; count: number }>;
  categories: Array<{ category: string; count: number }>;
  sample: string[];
}

/**
 * GHOSTPRINT workspace: import authorized organizational exposure observations
 * (JSON/CSV), review the validated preview and completion summary, inspect
 * observed exposure evidence and inferred findings, and browse the documented
 * ruleset. No data is collected from the network by this page.
 */
export function GhostprintPage({ onSessionChange }: { onSessionChange: (signedIn: boolean) => void }) {
  const [session, setSession] = useState<SessionState>({ phase: 'loading' });
  const [model, setModel] = useState<GhostprintModelResponse | null>(null);
  const [rulesResp, setRulesResp] = useState<GhostprintRulesResponse | null>(null);
  const [scans, setScans] = useState<ScanRunRecord[]>([]);
  const [findings, setFindings] = useState<FindingWithAssessment[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  // Import workflow.
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadIssues, setUploadIssues] = useState<string[]>([]);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Finding filters.
  const [findingQuery, setFindingQuery] = useState('');
  const [findingSeverity, setFindingSeverity] = useState('all');
  const [findingStatus, setFindingStatus] = useState('open');

  // Exposure detail filters.
  const [domainFilter, setDomainFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [observationQuery, setObservationQuery] = useState('');
  const [observations, setObservations] = useState<GhostprintObservationRecord[]>([]);
  const [obsTotal, setObsTotal] = useState(0);
  const [obsLoading, setObsLoading] = useState(false);
  const [obsError, setObsError] = useState<string | null>(null);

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
      setSession({ phase: 'error', message: error instanceof Error ? error.message : 'GHOSTPRINT could not be loaded.' });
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
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoading(true);
    setLoadError(null);
    (async () => {
      try {
        const [modelRes, rulesRes, scansRes, findingsRes] = await Promise.all([
          apiFetch<GhostprintModelResponse>('/ghostprint/model'),
          apiFetch<GhostprintRulesResponse>('/ghostprint/rules'),
          apiFetch<{ items: ScanRunRecord[] }>('/scans?engine=ghostprint&limit=30'),
          apiFetch<{ items: FindingWithAssessment[] }>('/findings?engine=ghostprint&limit=500'),
        ]);
        if (cancelled) return;
        setModel(modelRes);
        setRulesResp(rulesRes);
        setScans(scansRes.items);
        setFindings(findingsRes.items);
      } catch (error) {
        if (cancelled) return;
        if (handleAuthError(error)) return;
        setLoadError(error instanceof ApiError ? error.message : 'GHOSTPRINT data could not be loaded.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session.phase, tick, handleAuthError]);

  useEffect(() => {
    if (session.phase !== 'ready') return;
    let cancelled = false;
    const timer = setTimeout(() => {
      setObsLoading(true);
      setObsError(null);
      const params = new URLSearchParams({ limit: '200' });
      if (domainFilter !== 'all') params.set('domain', domainFilter);
      if (categoryFilter !== 'all') params.set('category', categoryFilter);
      if (observationQuery.trim()) params.set('q', observationQuery.trim());
      apiFetch<GhostprintObservationsResponse>(`/ghostprint/observations?${params.toString()}`)
        .then((res) => {
          if (cancelled) return;
          setObservations(res.items);
          setObsTotal(res.total);
        })
        .catch((error) => {
          if (cancelled) return;
          if (handleAuthError(error)) return;
          setObsError(error instanceof ApiError ? error.message : 'Observations could not be loaded.');
        })
        .finally(() => {
          if (!cancelled) setObsLoading(false);
        });
    }, 250);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [session.phase, tick, domainFilter, categoryFilter, observationQuery, handleAuthError]);

  const latestImport = useMemo(() => {
    if (selectedScanId) return scans.find((scan) => scan.id === selectedScanId) ?? scans[0] ?? null;
    return scans[0] ?? null;
  }, [scans, selectedScanId]);
  const latestImportSummary = latestImport?.summary;
  const latestCoverage = latestImportSummary?.coverage;
  const isActive = latestImport !== null && ACTIVE_STATUSES.includes(latestImport.status);
  useEffect(() => {
    if (!isActive) return;
    const timer = setTimeout(() => setTick((value) => value + 1), 800);
    return () => clearTimeout(timer);
  }, [isActive, tick]);

  const resetPreview = () => {
    setPreview(null);
    setPreviewError(null);
    setUploadIssues([]);
  };

  const readFileForPreview = useCallback(async (file: File) => {
    setUploadError(null);
    setUploadIssues([]);
    setPreview(null);
    setPreviewError(null);
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      setPreviewError('Unsupported file type. Upload an exposure observation bundle as .json or .csv.');
      return;
    }
    if (file.size === 0) {
      setPreviewError('The selected file is empty. An empty file is not proof that no exposure exists; supply the observations you want analyzed.');
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setPreviewError(`The file is ${(file.size / (1024 * 1024)).toFixed(1)} MB. The maximum accepted import size is 2 MB.`);
      return;
    }
    let content: string;
    try {
      content = await file.text();
    } catch {
      setPreviewError('The file could not be read from disk.');
      return;
    }
    const format: 'json' | 'csv' = lower.endsWith('.json') ? 'json' : 'csv';
    if (format === 'json') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        setPreviewError('The JSON could not be parsed. Fix the syntax and select the file again.');
        return;
      }
      const record = parsed as { observations?: unknown };
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(record.observations)) {
        setPreviewError('The JSON must be an object with an "observations" array.');
        return;
      }
      if (record.observations.length === 0) {
        setPreviewError('The file contains no observations. An empty import is not proof that no exposure exists.');
        return;
      }
      const counts = new Map<string, number>();
      const schemaProblems: string[] = [];
      const required = ['record_type', 'domain', 'source', 'observed_at', 'description', 'evidence'];
      record.observations.forEach((item, index) => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          schemaProblems.push(`Observation ${index + 1} must be an object.`);
          counts.set('unknown', (counts.get('unknown') ?? 0) + 1);
          return;
        }
        const entry = item as Record<string, unknown>;
        const missing = required.filter((key) => typeof entry[key] !== 'string' || String(entry[key]).trim().length === 0);
        if (!entry.metadata || typeof entry.metadata !== 'object' || Array.isArray(entry.metadata)) missing.push('metadata');
        if (missing.length > 0) schemaProblems.push(`Observation ${index + 1} is missing or has an invalid ${missing.join(', ')} field.`);
        const type = typeof entry.record_type === 'string' ? entry.record_type.toLowerCase() : 'unknown';
        counts.set(type, (counts.get(type) ?? 0) + 1);
      });
      if (schemaProblems.length > 0) {
        setPreviewError(`The JSON observations are not valid. ${schemaProblems.slice(0, 3).join(' ')}${schemaProblems.length > 3 ? ` (+${schemaProblems.length - 3} more)` : ''}`);
        return;
      }
      const recordTypes = [...counts.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([type, count]) => ({ type, count }));
      setPreview({
        filename: file.name,
        format,
        content,
        size: file.size,
        count: record.observations.length,
        recordTypes,
        categories: categoryCounts(recordTypes),
        sample: record.observations.slice(0, 3).map((item) => maskPreviewText(JSON.stringify(item, null, 2).slice(0, 600))),
      });
      return;
    }
    const lines = content.split(/\r?\n/).filter((line) => line.trim().length > 0);
    const header = lines[0] ?? '';
    if (!/record_type/i.test(header)) {
      setPreviewError('The CSV header must include a record_type column. See docs/GHOSTPRINT.md for the supported columns.');
      return;
    }
    if (lines.length < 2) {
      setPreviewError('The CSV contains a header but no observation rows. An empty import is not proof that no exposure exists.');
      return;
    }
    const columns = header.split(',').map((cell) => cell.trim().replace(/^"|"$/g, '').toLowerCase());
    const missingColumns = CSV_REQUIRED_COLUMNS.filter((column) => !columns.includes(column));
    if (missingColumns.length > 0) {
      setPreviewError(`The CSV header is missing required column(s): ${missingColumns.join(', ')}. See docs/GHOSTPRINT.md for the supported columns.`);
      return;
    }
    const typeIndex = columns.indexOf('record_type');
    const counts = new Map<string, number>();
    for (const line of lines.slice(1)) {
      const cells = line.split(',');
      const type = (typeIndex >= 0 ? cells[typeIndex] : 'unknown')?.trim().replace(/^"|"$/g, '').toLowerCase() || 'unknown';
      counts.set(type, (counts.get(type) ?? 0) + 1);
    }
    const recordTypes = [...counts.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([type, count]) => ({ type, count }));
    setPreview({
      filename: file.name,
      format,
      content,
      size: file.size,
      count: lines.length - 1,
      recordTypes,
      categories: categoryCounts(recordTypes),
      sample: lines.slice(1, 4).map((line) => maskPreviewText(line.length > 600 ? `${line.slice(0, 600)}…` : line)),
    });
  }, []);

  const confirmImport = useCallback(async () => {
    if (!preview) return;
    setConfirming(true);
    setUploadError(null);
    setUploadIssues([]);
    try {
      const res = await apiFetch<{ scan: ScanRunRecord }>('/scans', {
        method: 'POST',
        body: JSON.stringify({ engine: 'ghostprint', filename: preview.filename, content: preview.content }),
      });
      setSelectedScanId(res.scan.id);
      setPreview(null);
      setTick((value) => value + 1);
    } catch (error) {
      if (error instanceof ApiError) {
        setUploadError(error.message);
        const details = error.details as { reason?: string; issues?: Array<{ path?: string; message?: string }> } | undefined;
        const issues: string[] = [];
        if (details?.reason && details.reason !== 'INVALID_GHOSTPRINT_IMPORT') issues.push(`Reason: ${details.reason}`);
        if (details?.issues) issues.push(...details.issues.map((issue) => `${issue.path ? `${issue.path}: ` : ''}${issue.message ?? ''}`));
        setUploadIssues(issues.slice(0, 12));
      } else {
        setUploadError('The import failed. Check that the API is running and try again.');
      }
    } finally {
      setConfirming(false);
    }
  }, [preview]);

  const onFileInput = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (file) void readFileForPreview(file);
  };
  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file && !confirming) void readFileForPreview(file);
  };

  const filteredFindings = useMemo(() => {
    const needle = findingQuery.trim().toLowerCase();
    return findings.filter((finding) => {
      if (findingSeverity !== 'all' && finding.severity !== findingSeverity) return false;
      if (findingStatus === 'open' && ['resolved', 'accepted_risk', 'false_positive'].includes(finding.status)) return false;
      if (findingStatus === 'closed' && !['resolved', 'accepted_risk', 'false_positive'].includes(finding.status)) return false;
      if (needle) {
        const haystack = `${finding.title} ${finding.description} ${finding.source.sourceRecordId ?? ''} ${finding.tags.join(' ')}`.toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [findings, findingQuery, findingSeverity, findingStatus]);

  if (session.phase === 'loading') {
    return (
      <Card>
        <LoadingState label="Loading GHOSTPRINT" rows={4} />
      </Card>
    );
  }
  if (session.phase === 'error') {
    return <ErrorState title="GHOSTPRINT is not available" message={session.message} onRetry={() => void loadSession()} />;
  }
  if (session.phase === 'unauthenticated') {
    return <AuthPanel onAuthenticated={() => void loadSession()} />;
  }

  const canUpload = session.me.role !== 'viewer';
  const counts = model?.observations.total ?? 0;
  const hasObservations = counts > 0;
  const importSummary = latestImport?.summary ?? {};
  const summaryCounts = importSummary.counts ?? {};
  const summaryCoverage = importSummary.coverage;
  const summaryWarnings = importSummary.warnings ?? [];
  const summaryErrors = importSummary.errors ?? [];
  const categoryEntries = Object.entries(model?.observations.byCategory ?? {}).sort(([, a], [, b]) => b - a);
  const severityEntries = SEVERITIES.map((severity) => ({ severity, count: model?.findings.bySeverity[severity] ?? 0 }));
  const severityMax = Math.max(1, ...severityEntries.map((entry) => entry.count));
  const confidenceEntries = Object.entries(model?.observations.confidenceDistribution ?? {});
  const confidenceTotal = Math.max(1, confidenceEntries.reduce((sum, [, value]) => sum + value, 0));

  return (
    <div className="flex min-w-0 flex-col gap-6" data-testid="ghostprint-page">
      <EngineMasthead
        engine="ghostprint"
        description="Import an authorized JSON or CSV observation bundle covering public information, domain and email configuration, document metadata and digital footprint. SURFACE stores masked observations, evaluates documented rules and shows what was not assessed. It never scans, crawls or collects externally."
        meta={
          <>
            <span>
              Workspace <span className="text-foreground">{session.me.organization.name}</span>
            </span>
            <span className="text-border-strong" aria-hidden="true">/</span>
            <span>
              Ruleset <span className="font-mono text-foreground">{model?.rules.version ?? 'ghostprint-rules-0.1'}</span>
            </span>
            <span className="text-border-strong" aria-hidden="true">/</span>
            <span>
              Source <span className="text-foreground">authorized observations · masked</span>
            </span>
          </>
        }
        action={
          <Button variant="secondary" size="sm" onClick={() => setTick((value) => value + 1)} disabled={loading}>
            <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} aria-hidden="true" />
            Refresh
          </Button>
        }
      >
        <p className="text-[11px] text-subtle">
          Fictional sample bundle: <span className="font-mono text-muted-foreground">docs/examples/ghostprint-demo.json</span> (or .csv)
        </p>
      </EngineMasthead>

      {loadError ? (
        <ErrorState title="GHOSTPRINT data could not be loaded" message={loadError} onRetry={() => setTick((value) => value + 1)} />
      ) : null}

      {model ? (
        <Alert variant="info" title="Authorized observations only">
          {model.disclaimer}
        </Alert>
      ) : null}

      {loading && !model ? (
        <Card>
          <LoadingState label="Loading GHOSTPRINT workspace" rows={5} />
        </Card>
      ) : null}

      {model ? (
        <>
          {/* Overview */}
          <section aria-labelledby="ghostprint-overview" className="flex flex-col gap-3">
            <h3 id="ghostprint-overview" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
              Exposure overview
            </h3>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6" data-testid="ghostprint-overview">
              <OverviewStat label="Observations" value={counts} hint={model.observations.latestObservedAt ? `Latest observed ${formatDateTime(model.observations.latestObservedAt)}` : 'No observations yet'} />
              <OverviewStat label="Domains" value={model.domains.length} hint={model.domains.slice(0, 2).join(', ') || 'Normalized organizational domains'} />
              <OverviewStat label="Open findings" value={model.findings.open} hint={`${model.findings.total} total stored`} tone={model.findings.open > 0 ? 'warning' : 'success'} />
              <OverviewStat label="Auto-resolved" value={model.findings.autoResolved} hint={`${model.findings.resolved} resolved (stale findings kept as history)`} />
              <OverviewStat
                label="Coverage"
                value={
                  latestImport
                    ? latestImport.status === 'failed'
                      ? 'Failed'
                      : latestCoverage?.complete === true
                        ? 'Complete'
                        : latestCoverage?.complete === false
                          ? 'Partial'
                          : 'Unknown'
                    : '—'
                }
                hint={
                  latestImport
                    ? latestImport.status === 'failed'
                      ? 'Previous snapshot kept'
                      : `${titleCase(String(latestCoverage?.mode ?? 'partial'))} · ${latestCoverage?.gaps?.length ?? 0} gap(s) reported`
                    : 'No import yet'
                }
                tone={latestImport && (latestCoverage?.complete === false || (latestCoverage?.mode && latestCoverage.mode !== 'snapshot') || latestImport.status === 'failed') ? 'warning' : 'neutral'}
              />
              <OverviewStat
                label="Reference date"
                value={latestImportSummary?.referenceDate ? formatDateTime(latestImportSummary.referenceDate).split(',')[0] ?? '—' : '—'}
                hint={latestImport ? `Latest import ${formatDateTime(latestImport.createdAt)}` : 'Source reference date'}
              />
            </div>

            <div className="grid gap-4 lg:grid-cols-3">
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm">Open findings by severity</CardTitle>
                  <CardDescription>Severity is technical; risk priority also uses the shared model.</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2.5">
                  {model.findings.open === 0 ? (
                    <p className="text-[12px] text-muted-foreground">No open GHOSTPRINT findings.</p>
                  ) : (
                    severityEntries.map((entry) => (
                      <div key={entry.severity} className="flex items-center gap-2.5 text-[12px]">
                        <span className="w-[72px] shrink-0">
                          <SeverityBadge severity={entry.severity} />
                        </span>
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                          <div className="h-full rounded-full bg-info" style={{ width: `${Math.round((entry.count / severityMax) * 100)}%` }} />
                        </div>
                        <span className="tabular w-8 shrink-0 text-right font-mono text-muted-foreground">{entry.count}</span>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm">Observation categories</CardTitle>
                  <CardDescription>Stored observations by exposure area.</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2 text-[12px]">
                  {categoryEntries.length === 0 ? (
                    <p className="text-muted-foreground">No observations stored.</p>
                  ) : (
                    categoryEntries.map(([category, count]) => (
                      <div key={category} className="flex items-center justify-between gap-2">
                        <span className="text-muted-foreground">{titleCase(category)}</span>
                        <span className="tabular font-mono text-foreground">{count}</span>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm">Confidence distribution</CardTitle>
                  <CardDescription>Observation confidence buckets. Confidence never changes a risk score.</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2 text-[12px]">
                  {counts === 0 ? (
                    <p className="text-muted-foreground">No observations stored.</p>
                  ) : (
                    confidenceEntries.map(([bucket, value]) => (
                      <div key={bucket} className="flex items-center gap-2.5">
                        <span className="w-20 shrink-0 text-muted-foreground">{titleCase(bucket)}</span>
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                          <div className="h-full rounded-full bg-[#6fe3ab]" style={{ width: `${Math.round((value / confidenceTotal) * 100)}%` }} />
                        </div>
                        <span className="tabular w-8 shrink-0 text-right font-mono text-muted-foreground">{value}</span>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>
            </div>
          </section>

          {/* Import workflow */}
          <section aria-labelledby="ghostprint-import" className="flex flex-col gap-3">
            <h3 id="ghostprint-import" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
              Import observations
            </h3>
            <Card>
              <CardContent className="flex flex-col gap-4 p-4">
                <div className="flex flex-col gap-1">
                  <p className="text-[13px] font-medium text-foreground">Upload an authorized exposure observation bundle (JSON or CSV)</p>
                  <p className="text-[12px] text-muted-foreground">
                    Up to 2 MB, at most {model.limits.maxObservations ?? 2000} observations. Selected files are previewed locally first; nothing is stored
                    until you confirm. A partial or incremental import keeps observations and findings outside its coverage scope; only an authoritative
                    snapshot resolves missing findings inside the assessed scope.
                  </p>
                </div>

                {!canUpload ? (
                  <Alert variant="warning" title="Read-only access">
                    Your role can review exposure data but cannot import observations. Ask an owner or analyst to run the import.
                  </Alert>
                ) : (
                  <div
                    onDragOver={(event) => {
                      event.preventDefault();
                      setDragging(true);
                    }}
                    onDragLeave={() => setDragging(false)}
                    onDrop={onDrop}
                    className={cn(
                      'flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-4 py-6 text-center transition-colors',
                      dragging ? 'border-info bg-info-soft/40' : 'border-border-strong bg-surface-2/30',
                    )}
                    data-testid="ghostprint-dropzone"
                  >
                    <UploadCloud className="size-6 text-info" aria-hidden="true" />
                    <p className="text-[13px] text-foreground">Drop a .json or .csv observation file here, or choose a file.</p>
                    <p className="text-[11px] text-subtle">See docs/examples/ghostprint-demo.json and docs/examples/ghostprint-demo.csv for fictional examples.</p>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".json,.csv,application/json,text/csv"
                      className="sr-only"
                      aria-label="GHOSTPRINT observation file"
                      data-testid="ghostprint-input"
                      onChange={onFileInput}
                      disabled={confirming}
                    />
                    <Button size="sm" variant="secondary" onClick={() => fileInputRef.current?.click()} disabled={confirming}>
                      <FileUp aria-hidden="true" />
                      Choose file
                    </Button>
                  </div>
                )}

                {previewError ? <Alert variant="danger" title="Validation error">{previewError}</Alert> : null}
                {uploadError ? (
                  <Alert variant="danger" title="Import rejected">
                    {uploadError}
                    {uploadIssues.length > 0 ? (
                      <ul className="mt-2 flex list-disc flex-col gap-1 pl-5 text-[12px]">
                        {uploadIssues.map((issue, index) => (
                          <li key={`${issue}-${index}`}>{issue}</li>
                        ))}
                      </ul>
                    ) : null}
                  </Alert>
                ) : null}

                {preview ? (
                  <div className="flex flex-col gap-3 rounded-lg border border-info/40 bg-info-soft/20 p-4" data-testid="ghostprint-preview">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[13px] font-medium text-foreground">Import preview · {preview.filename}</p>
                        <p className="text-[12px] text-muted-foreground">
                          Format <span className="font-mono uppercase">{preview.format}</span> · {(preview.size / 1024).toFixed(1)} KB ·{' '}
                          <span className="tabular font-medium text-foreground">{preview.count}</span> observation(s) detected locally. Server-side schema
                          validation runs when you confirm.
                        </p>
                      </div>
                      <Button size="sm" variant="ghost" onClick={resetPreview} disabled={confirming}>
                        <X aria-hidden="true" />
                        Cancel
                      </Button>
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Categories</p>
                      <div className="flex flex-wrap gap-1.5">
                        {preview.categories.map((entry) => (
                          <Badge key={entry.category} variant="secondary">
                            {titleCase(entry.category)} <span className="tabular">{entry.count}</span>
                          </Badge>
                        ))}
                      </div>
                      <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Record types</p>
                      <div className="flex flex-wrap gap-1.5">
                        {preview.recordTypes.map((entry) => (
                          <Badge key={entry.type} variant="outline">
                            <span className="font-mono">{entry.type}</span> <span className="tabular">{entry.count}</span>
                          </Badge>
                        ))}
                      </div>
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">
                        Sample records (first {preview.sample.length}) · contact data masked in preview
                      </p>
                      {preview.sample.map((sample, index) => (
                        <pre key={index} className="max-h-36 overflow-auto rounded-md border border-border bg-card/70 p-2 font-mono text-[10px] text-muted-foreground">
                          {sample}
                        </pre>
                      ))}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button size="sm" onClick={() => void confirmImport()} disabled={confirming || !canUpload} data-testid="ghostprint-confirm-import">
                        {confirming ? <Spinner /> : <CheckCircle2 aria-hidden="true" />}
                        {confirming ? 'Validating and importing…' : 'Confirm import'}
                      </Button>
                      <span className="text-[11px] text-muted-foreground">The previous observation set for this workspace is replaced only if the whole import succeeds.</span>
                    </div>
                  </div>
                ) : null}

                {latestImport ? (
                  <div className="flex flex-col gap-3 rounded-lg border border-border bg-surface-2/30 p-4" data-testid="ghostprint-import-summary">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[13px] font-medium text-foreground">
                          Latest import · <span className="break-all font-mono text-[12px]">{latestImport.sourceFile ?? 'unknown file'}</span>
                        </p>
                        <p className="text-[11px] text-subtle">
                          Started {formatDateTime(latestImport.createdAt)}
                          {latestImport.durationMs !== null ? ` · ${latestImport.durationMs} ms` : ''}
                          {importSummary.referenceDate ? ` · reference date ${formatDateTime(importSummary.referenceDate)}` : ''}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="outline">{titleCase(String(importSummary.format ?? 'import'))}</Badge>
                        <ScanStatusBadge status={latestImport.status} />
                      </div>
                    </div>
                    {latestImport.status === 'failed' ? (
                      <Alert variant="danger" title="Import failed">
                        {latestImport.error ?? 'The import did not complete. No partial observation set was kept.'}{' '}
                        The previous observation set and findings were kept unchanged; the overview below shows that earlier snapshot, not data from this failed
                        import.
                        {summaryErrors.length > 0 ? <ul className="mt-2 list-disc pl-5 text-[12px]">{summaryErrors.map((error) => <li key={error}>{error}</li>)}</ul> : null}
                      </Alert>
                    ) : ACTIVE_STATUSES.includes(latestImport.status) ? (
                      <p className="flex items-center gap-2 text-[12px] text-info">
                        <Spinner /> Import is being validated, stored and evaluated…
                      </p>
                    ) : (
                      <>
                        <div className="flex flex-wrap gap-x-6 gap-y-1 text-[12px] text-muted-foreground">
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.observations ?? 0}</span> observations</span>
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.domains ?? 0}</span> domains</span>
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.findings ?? 0}</span> findings produced</span>
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.inserted ?? 0}</span> new</span>
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.updated ?? 0}</span> updated</span>
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.reopened ?? 0}</span> reopened</span>
                          <span><span className="tabular font-medium text-foreground">{summaryCounts.staleResolved ?? 0}</span> auto-resolved</span>
                        </div>
                        {summaryCoverage ? (
                          <div className="flex flex-col gap-1 text-[12px]">
                            <p className={summaryCoverage.complete === false ? 'text-[#ffc56b]' : 'text-[#6fe3ab]'}>
                              {summaryCoverage.complete === false ? 'Partial coverage' : 'Complete coverage'} · {latestImport.findingsProduced} finding(s) stored
                              from this import
                            </p>
                            {summaryCoverage.mode ? (
                              <p className="text-muted-foreground">
                                Coverage mode: <span className="text-foreground">{titleCase(summaryCoverage.mode)}</span>
                                {summaryCoverage.fullOrganization ? ' (whole organization authoritative)' : null}
                                {Array.isArray(summaryCoverage.categories) && summaryCoverage.categories.length > 0
                                  ? ` · assessed categories: ${summaryCoverage.categories.join(', ')}`
                                  : ''}
                                {Array.isArray(summaryCoverage.domains) && summaryCoverage.domains.length > 0
                                  ? ` · assessed domains: ${summaryCoverage.domains.join(', ')}`
                                  : ''}
                              </p>
                            ) : null}
                            {typeof summaryCounts.preservedOutOfScope === 'number' && summaryCounts.preservedOutOfScope > 0 ? (
                              <p className="text-[#ffc56b]">
                                {summaryCounts.preservedOutOfScope} finding(s) outside the assessed coverage were preserved as unassessed and not auto-resolved.
                              </p>
                            ) : null}
                            {summaryCoverage.note ? <p className="text-muted-foreground">{summaryCoverage.note}</p> : null}
                            {Array.isArray(summaryCoverage.gaps) && summaryCoverage.gaps.length > 0 ? (
                              <details open className="rounded-md border border-border bg-card/60 px-2.5 py-2">
                                <summary className="cursor-pointer text-[11px] font-medium text-[#ffc56b]">
                                  Coverage gaps and unevaluated observations ({summaryCoverage.gaps.length})
                                </summary>
                                <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-5 text-[11px] text-muted-foreground">
                                  {summaryCoverage.gaps.map((gap, index) => (
                                    <li key={`${gap}-${index}`}>{gap}</li>
                                  ))}
                                </ul>
                              </details>
                            ) : null}
                          </div>
                        ) : null}
                        {summaryWarnings.length > 0 ? (
                          <ul className="flex list-disc flex-col gap-1 pl-5 text-[11px] text-[#ffc56b]">
                            {summaryWarnings.slice(0, 6).map((warning, index) => (
                              <li key={`${warning}-${index}`}>{warning}</li>
                            ))}
                          </ul>
                        ) : null}
                      </>
                    )}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          </section>

          {!hasObservations ? (
            <EmptyState
              icon={<ScanSearch aria-hidden="true" />}
              title="No exposure observations imported yet"
              description="Import an authorized JSON or CSV observation bundle to store observations and evaluate the documented GHOSTPRINT rules. No data is collected externally, and an empty workspace is not proof that no exposure exists."
            />
          ) : (
            <>
              {/* Findings */}
              <section aria-labelledby="ghostprint-findings-heading" className="flex flex-col gap-3">
                <div className="flex flex-wrap items-end justify-between gap-2">
                  <h3 id="ghostprint-findings-heading" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
                    Findings
                  </h3>
                  <span className="text-[11px] text-subtle">
                    {filteredFindings.length} of {findings.length} GHOSTPRINT finding(s) shown
                  </span>
                </div>
                <Card>
                  <CardContent className="flex flex-col gap-3 p-3">
                    <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_160px_160px]">
                      <Input
                        aria-label="Search GHOSTPRINT findings"
                        placeholder="Search title, rule, domain or tag…"
                        value={findingQuery}
                        onChange={(event) => setFindingQuery(event.target.value)}
                        className="h-8 text-[13px]"
                      />
                      <Select aria-label="Filter findings by severity" value={findingSeverity} onChange={(event) => setFindingSeverity(event.target.value)} className="h-8 text-[12px]">
                        <option value="all">All severities</option>
                        {SEVERITIES.map((severity) => (
                          <option key={severity} value={severity}>{titleCase(severity)}</option>
                        ))}
                      </Select>
                      <Select aria-label="Filter findings by triage" value={findingStatus} onChange={(event) => setFindingStatus(event.target.value)} className="h-8 text-[12px]">
                        <option value="all">All statuses</option>
                        <option value="open">Open (active)</option>
                        <option value="closed">Closed (history)</option>
                      </Select>
                    </div>
                    {findings.length === 0 ? (
                      <p className="text-[13px] text-muted-foreground">
                        No GHOSTPRINT findings are stored. Observations without a matching rule stay stored as coverage evidence.
                      </p>
                    ) : filteredFindings.length === 0 ? (
                      <p className="text-[13px] text-muted-foreground">No findings match these filters.</p>
                    ) : (
                      <ul className="flex flex-col gap-2" data-testid="ghostprint-findings">
                        {filteredFindings.map((finding) => {
                          const ruleCode = Array.isArray(finding.tags) ? finding.tags.find((tag) => tag.startsWith('GP-')) : undefined;
                          return (
                            <li key={finding.id}>
                              <button
                                type="button"
                                onClick={() => setSelectedFindingId(finding.id)}
                                className="w-full rounded-lg border border-border bg-card p-3 text-left transition-colors hover:border-border-strong hover:bg-surface-2/40"
                                data-testid={`ghostprint-finding-${finding.id}`}
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <SeverityBadge severity={finding.severity} />
                                  {ruleCode ? <Badge variant="outline" className="font-mono">{ruleCode}</Badge> : null}
                                  <VerificationBadge status={finding.verification} />
                                  <StatusIndicator status={finding.status} />
                                  {finding.assessment ? (
                                    <Badge variant="info">risk {finding.assessment.score} · {titleCase(String(finding.assessment.severity ?? ''))}</Badge>
                                  ) : null}
                                  <span className="ml-auto text-[11px] text-subtle">confidence {Math.round(finding.confidence * 100)}%</span>
                                </div>
                                <p className="mt-2 text-[13px] font-medium text-foreground">{finding.title}</p>
                                <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">{finding.description.split('\n\nRecommendation:')[0]}</p>
                                <p className="mt-1.5 flex flex-wrap gap-x-4 gap-y-0.5 text-[11px] text-subtle">
                                  <span>First observed {String((finding.details as { firstObservedAt?: string }).firstObservedAt ?? '') ? formatDateTime(String((finding.details as { firstObservedAt?: string }).firstObservedAt)) : '—'}</span>
                                  <span>Last observed {String((finding.details as { lastObservedAt?: string }).lastObservedAt ?? '') ? formatDateTime(String((finding.details as { lastObservedAt?: string }).lastObservedAt)) : '—'}</span>
                                  <span>Observations counted {String((finding.details as { observationCount?: number }).observationCount ?? 1)}</span>
                                  <span className="font-mono">{finding.id}</span>
                                </p>
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </CardContent>
                </Card>
              </section>

              {/* Exposure details */}
              <section aria-labelledby="ghostprint-observations-heading" className="flex flex-col gap-3">
                <div className="flex flex-wrap items-end justify-between gap-2">
                  <h3 id="ghostprint-observations-heading" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
                    Exposure details · stored observations
                  </h3>
                  <span className="text-[11px] text-subtle">
                    Showing {observations.length} of {obsTotal} matching observation(s){obsLoading ? ' · updating…' : ''}
                  </span>
                </div>
                <Card>
                  <CardContent className="flex flex-col gap-3 p-3">
                    <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_180px_200px]">
                      <Input
                        aria-label="Search observations"
                        placeholder="Search description, evidence, domain or source…"
                        value={observationQuery}
                        onChange={(event) => setObservationQuery(event.target.value)}
                        className="h-8 text-[13px]"
                      />
                      <Select aria-label="Filter observations by domain" value={domainFilter} onChange={(event) => setDomainFilter(event.target.value)} className="h-8 text-[12px]">
                        <option value="all">All domains</option>
                        {model.domains.map((domain) => (
                          <option key={domain} value={domain}>{domain}</option>
                        ))}
                      </Select>
                      <Select aria-label="Filter observations by category" value={categoryFilter} onChange={(event) => setCategoryFilter(event.target.value)} className="h-8 text-[12px]">
                        <option value="all">All categories</option>
                        {Object.keys(model.observations.byCategory).map((category) => (
                          <option key={category} value={category}>{titleCase(category)}</option>
                        ))}
                      </Select>
                    </div>
                    {obsError ? (
                      <ErrorState title="Observations could not be loaded" message={obsError} onRetry={() => setTick((value) => value + 1)} />
                    ) : obsLoading && observations.length === 0 ? (
                      <LoadingState label="Loading observations" rows={3} />
                    ) : observations.length === 0 ? (
                      <p className="text-[13px] text-muted-foreground">No observations match these filters. Clearing filters shows the stored observation set.</p>
                    ) : (
                      <ul className="flex flex-col gap-2.5" data-testid="ghostprint-observation-list">
                        {observations.map((obs) => {
                          const linked = obs.findingId ? findings.find((finding) => finding.id === obs.findingId) : undefined;
                          const linkedRecommendation = linked?.description.split('\n\nRecommendation:')[1]?.trim();
                          const sourceUrl = safeExternalUrl(obs.sourceUrl);
                          return (
                            <li key={obs.id} className="rounded-lg border border-border bg-card p-3" data-testid={`ghostprint-observation-${obs.id}`}>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Badge variant="outline">{titleCase(obs.recordType)}</Badge>
                                <Badge variant="secondary">{titleCase(obs.category)}</Badge>
                                <span className="font-mono text-[11px] text-muted-foreground">{obs.domain}</span>
                                <VerificationBadge status="verified" />
                                <Badge variant={obs.findingId ? 'info' : 'outline'}>
                                  {obs.findingId ? 'Inferred finding linked' : 'No finding · stored as gap/context'}
                                </Badge>
                                <span className="ml-auto text-[11px] text-subtle">
                                  confidence {obs.confidence === null ? 'not supplied' : `${Math.round(obs.confidence * 100)}%`}
                                </span>
                              </div>
                              <p className="mt-2 text-[13px] font-medium text-foreground">{obs.description}</p>
                              <div className="mt-2 grid gap-2 text-[12px] text-muted-foreground lg:grid-cols-2">
                                <div className="flex flex-col gap-1 rounded-md border border-border bg-surface-2/30 p-2.5">
                                  <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">What was observed</p>
                                  <p>{obs.evidence}</p>
                                  {Object.keys(obs.metadata).length > 0 ? (
                                    <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[10px] text-subtle [overflow-wrap:anywhere]">
                                      {JSON.stringify(obs.metadata, null, 2)}
                                    </pre>
                                  ) : null}
                                </div>
                                <div className="flex flex-col gap-1.5 rounded-md border border-border bg-surface-2/30 p-2.5">
                                  <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">Why it matters</p>
                                  <p>{CATEGORY_MEANING[obs.category] ?? titleCase(obs.category)}. {obs.findingId ? 'A documented rule matched this observation and produced an inferred finding.' : 'No rule matched this observation; it remains stored as coverage and context.'}</p>
                                  <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">Known</p>
                                  <p>
                                    Source <span className="text-foreground">{obs.source}</span> · method{' '}
                                    <span className="text-foreground">{titleCase(obs.collectionMethod)}</span> · observed{' '}
                                    {formatDateTime(obs.observedAt)} · reference date {formatDateTime(obs.referenceDate)}
                                    {sourceUrl ? (
                                      <>
                                        {' '}·{' '}
                                        <a href={sourceUrl} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-info underline-offset-2 hover:underline">
                                          provided URL <ExternalLink className="size-3" aria-hidden="true" />
                                        </a>
                                      </>
                                    ) : null}
                                  </p>
                                  <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">Uncertain</p>
                                  <p>
                                    {obs.findingId
                                      ? `Finding state: ${STATUS_LABEL[linked?.details && typeof linked.details === 'object' && 'observationStatus' in linked.details ? String((linked.details as { observationStatus?: unknown }).observationStatus ?? '') : ''] ?? 'Inferred exposure'}. This finding is inferred from the supplied record; unobserved domains, hosts and records were not assessed, and public exposure alone is not proof of compromise.`
                                      : 'No inferred finding is attached. Missing or uncollected records are not proof that no exposure exists.'}
                                  </p>
                                  <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">Recommended action</p>
                                  <p>
                                    {linkedRecommendation ??
                                      (obs.findingId
                                        ? 'Open the linked finding to review its documented recommendation and limitations.'
                                        : 'Keep this observation for coverage. Confirm the source and collect the missing record if the exposure area matters.')}
                                  </p>
                                  {obs.findingId ? (
                                    <Button size="sm" variant="outline" className="mt-1 w-fit" onClick={() => setSelectedFindingId(obs.findingId)}>
                                      Open linked finding
                                      <ArrowRight aria-hidden="true" />
                                    </Button>
                                  ) : null}
                                </div>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </CardContent>
                </Card>
              </section>
            </>
          )}

          {/* Ruleset */}
          <section aria-labelledby="ghostprint-rules-heading" className="flex flex-col gap-3">
            <h3 id="ghostprint-rules-heading" className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
              Detection ruleset · {rulesResp?.version ?? model.rules.version}
            </h3>
            <Card>
              <CardContent className="flex flex-col gap-2 p-3">
                <p className="text-[12px] text-muted-foreground">
                  {rulesResp?.rules.length ?? model.rules.count} documented deterministic rules. Each rule requires explicit supporting evidence; a missing
                  record is a coverage gap, not a vulnerability.
                </p>
                {(rulesResp?.rules ?? []).map((rule) => (
                  <details key={rule.id} className="rounded-md border border-border bg-card px-3 py-2">
                    <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-[12px]">
                      <span className="font-mono font-medium text-foreground">{rule.code}</span>
                      <span className="text-foreground">{rule.name}</span>
                      <SeverityBadge severity={rule.severity} />
                    </summary>
                    <dl className="mt-2 grid gap-2 text-[12px] text-muted-foreground">
                      <div><dt className="inline font-medium text-foreground">Description: </dt><dd className="inline">{rule.description}</dd></div>
                      <div><dt className="inline font-medium text-foreground">Required evidence: </dt><dd className="inline">{rule.requiredEvidence}</dd></div>
                      <div><dt className="inline font-medium text-foreground">Conditions: </dt><dd className="inline">{rule.conditions}</dd></div>
                      <div><dt className="inline font-medium text-foreground">Severity: </dt><dd className="inline">{rule.severityNote}</dd></div>
                      <div><dt className="inline font-medium text-foreground">Confidence: </dt><dd className="inline">{rule.confidenceCalculation}</dd></div>
                      <div><dt className="inline font-medium text-foreground">Remediation: </dt><dd className="inline">{rule.remediation}</dd></div>
                      <div>
                        <dt className="font-medium text-foreground">Known limitations:</dt>
                        <dd>
                          <ul className="mt-1 list-disc pl-5">
                            {rule.limitations.map((limitation) => (
                              <li key={limitation}>{limitation}</li>
                            ))}
                          </ul>
                        </dd>
                      </div>
                    </dl>
                  </details>
                ))}
              </CardContent>
            </Card>
          </section>

          {/* Import history */}
          <section aria-labelledby="ghostprint-history-heading" className="flex flex-col gap-3">
            <h3 id="ghostprint-history-heading" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
              <History className="size-3.5" aria-hidden="true" /> Import history
            </h3>
            <Card>
              {scans.length === 0 ? (
                <CardContent className="text-[13px] text-muted-foreground">No GHOSTPRINT imports are stored for this workspace.</CardContent>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[720px] border-separate border-spacing-0 text-left text-[12px]" data-testid="ghostprint-history">
                    <thead>
                      <tr className="text-[10px] uppercase tracking-[0.08em] text-subtle">
                        <th scope="col" className="border-b border-border px-4 py-2.5 font-medium">File</th>
                        <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Status</th>
                        <th scope="col" className="border-b border-border px-2 py-2.5 text-right font-medium">Observations</th>
                        <th scope="col" className="border-b border-border px-2 py-2.5 text-right font-medium">Findings</th>
                        <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Coverage</th>
                        <th scope="col" className="border-b border-border px-2 py-2.5 font-medium">Started</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scans.map((scan) => {
                        const summary = scan.summary ?? {};
                        const countsForRun = summary.counts ?? {};
                        const coverage = summary.coverage;
                        return (
                          <tr
                            key={scan.id}
                            className={cn('align-top hover:bg-surface-2/40', latestImport?.id === scan.id && 'bg-surface-2/30')}
                          >
                            <td className="border-b border-border/70 px-4 py-2.5">
                              <button type="button" className="text-left font-mono text-[11px] text-info underline-offset-2 hover:underline" onClick={() => setSelectedScanId(scan.id)}>
                                {scan.sourceFile ?? 'unknown file'}
                              </button>
                              <span className="block font-mono text-[10px] text-subtle">{scan.id}</span>
                            </td>
                            <td className="border-b border-border/70 px-2 py-2.5"><ScanStatusBadge status={scan.status} /></td>
                            <td className="tabular border-b border-border/70 px-2 py-2.5 text-right font-mono">{countsForRun.observations ?? '—'}</td>
                            <td className="tabular border-b border-border/70 px-2 py-2.5 text-right font-mono">{scan.findingsProduced}</td>
                            <td className="border-b border-border/70 px-2 py-2.5 text-[11px]">
                              {coverage ? (
                                <span className={coverage.complete === false ? 'text-[#ffc56b]' : 'text-[#6fe3ab]'}>
                                  {coverage.complete === false ? 'Partial' : 'Complete'}
                                </span>
                              ) : (
                                <span className="text-subtle">—</span>
                              )}
                            </td>
                            <td className="border-b border-border/70 px-2 py-2.5 text-[11px] text-muted-foreground">{formatDateTime(scan.createdAt)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </section>
        </>
      ) : null}

      <FindingDetailDrawer findingId={selectedFindingId} onClose={() => setSelectedFindingId(null)} />
    </div>
  );
}

function OverviewStat({
  label,
  value,
  hint,
  tone = 'neutral',
}: {
  label: string;
  value: number | string;
  hint: string;
  tone?: 'neutral' | 'warning' | 'success';
}) {
  return (
    <Card className="min-w-0 p-3.5">
      <p className="truncate text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</p>
      <p
        className={cn(
          'tabular mt-1.5 font-mono text-[22px] font-semibold leading-none tracking-[-0.02em]',
          tone === 'warning' ? 'text-[#ffc56b]' : tone === 'success' ? 'text-[#6fe3ab]' : 'text-foreground',
        )}
      >
        {value}
      </p>
      <p className="mt-2 break-words text-[11px] leading-snug text-muted-foreground [overflow-wrap:anywhere]">{hint}</p>
    </Card>
  );
}
