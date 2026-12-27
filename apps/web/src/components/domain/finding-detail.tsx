import { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  Boxes,
  Calculator,
  ExternalLink,
  FileText,
  GitBranch,
  KeyRound,
  Layers,
  Pencil,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import type { RemediationStatus, Severity } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Select } from '@/components/ui/input';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { AssetContextDialog } from '@/components/domain/asset-context-dialog';
import { ConfidenceMeter } from '@/components/domain/confidence-meter';
import { EvidencePanel } from '@/components/domain/evidence-panel';
import { RiskPanel } from '@/components/domain/risk-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { apiFetch, ApiError } from '@/lib/api';
import type { FindingDetailResponse, WhatIfResponse } from '@/lib/api-types';
import { formatDateTime, titleCase } from '@/lib/utils';
import { safeExternalUrl } from '@/lib/url';

const TRIAGE_OPTIONS: RemediationStatus[] = ['open', 'triaged', 'in_remediation', 'resolved', 'accepted_risk', 'false_positive'];

interface VtPackageDetails {
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  direct: boolean;
  depth: number;
  path: string[];
}

interface VtRemediation {
  summary?: string;
  fixedVersion?: string | null;
  steps?: string[];
}

interface PrivilegeRuleInfo {
  code?: string;
  name?: string;
  description?: string;
}

function formatFactValue(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export interface FindingDetailDrawerProps {
  findingId: string | null;
  onClose: () => void;
  /** Called after a triage change so lists can reload. */
  onChanged?: () => void;
  canTriage?: boolean;
}

/**
 * Full Risk Details view for one finding: why it exists, the evidence behind it,
 * which contextual factors set its priority, connected entities and remediation.
 */
export function FindingDetailDrawer({ findingId, onClose, onChanged, canTriage = true }: FindingDetailDrawerProps) {
  const [detail, setDetail] = useState<FindingDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [triageBusy, setTriageBusy] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [whatIf, setWhatIf] = useState<WhatIfResponse | null>(null);
  const [whatIfBusy, setWhatIfBusy] = useState(false);
  const [whatIfError, setWhatIfError] = useState<string | null>(null);
  const [assetDialogOpen, setAssetDialogOpen] = useState(false);

  useEffect(() => {
    // Reset drawer-local state when a different finding is selected.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setDetail(null);
    setError(null);
    setTriageError(null);
    setWhatIf(null);
    setWhatIfError(null);
    setAssetDialogOpen(false);
    if (!findingId) return;
    let cancelled = false;
    setLoading(true);
    apiFetch<FindingDetailResponse>(`/findings/${encodeURIComponent(findingId)}`)
      .then((res) => {
        if (!cancelled) setDetail(res);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof ApiError ? err.message : 'Finding detail could not be loaded.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId, reloadKey]);

  const changeTriage = useCallback(
    async (status: RemediationStatus) => {
      if (!findingId || !detail) return;
      setTriageBusy(true);
      setTriageError(null);
      try {
        const res = await apiFetch<{ finding: FindingDetailResponse['finding']; assessment: FindingDetailResponse['assessment'] }>(
          `/findings/${encodeURIComponent(findingId)}/triage`,
          { method: 'PATCH', body: JSON.stringify({ status }) },
        );
        setDetail((prev) => (prev ? { ...prev, finding: res.finding, assessment: res.assessment } : prev));
        setWhatIf(null);
        onChanged?.();
      } catch (err) {
        setTriageError(err instanceof ApiError ? err.message : 'Triage status could not be updated.');
      } finally {
        setTriageBusy(false);
      }
    },
    [detail, findingId, onChanged],
  );

  const simulateFix = useCallback(async () => {
    const pkg = (detail?.finding.details as { package?: VtPackageDetails } | undefined)?.package;
    if (!pkg?.purl) return;
    setWhatIfBusy(true);
    setWhatIfError(null);
    try {
      const res = await apiFetch<WhatIfResponse>('/prioritization/what-if', {
        method: 'POST',
        body: JSON.stringify({ packageIds: [pkg.purl] }),
      });
      setWhatIf(res);
    } catch (err) {
      setWhatIfError(err instanceof ApiError ? err.message : 'The simulation could not be completed.');
    } finally {
      setWhatIfBusy(false);
    }
  }, [detail]);

  const finding = detail?.finding ?? null;
  const details = (finding?.details ?? {}) as {
    package?: VtPackageDetails;
    remediation?: VtRemediation;
    fixedVersion?: string | null;
    cveIds?: string[];
    cvss?: { baseScore: number; vector: string; version: string } | null;
    severitySource?: string;
    severityAssumed?: boolean;
    rule?: PrivilegeRuleInfo;
    recommendation?: string;
    facts?: Record<string, unknown>;
    rulesVersion?: string;
    snapshot?: { format?: string; referenceDate?: string; fileHash?: string };
    pathId?: string;
    pathType?: string;
    pathRulesVersion?: string;
    status?: 'potential' | 'incomplete';
    disclaimer?: string;
    entry?: { kind: string; id: string; label?: string };
    destination?: { kind: string; id: string; label?: string };
    nodes?: Array<{ kind: string; id: string; label?: string }>;
    edges?: Array<{
      type: string;
      fromLabel: string;
      toLabel: string;
      verification?: string;
      confidence?: number;
      provenance?: string;
      assumption?: string;
      evidenceIds?: string[];
      relationshipId?: string | null;
      relationshipKey?: string;
    }>;
    missingConditions?: string[];
    assumptions?: string[];
    supportingFindings?: Array<{
      findingId: string;
      title: string;
      engine: string;
      severity: string;
      advisoryIds?: string[];
      cveIds?: string[];
      packageName?: string | null;
      packageVersion?: string | null;
      fixedVersion?: string | null;
    }>;
    pathState?: string;
    autoResolved?: boolean;
    staleReason?: string;
  };
  const pkg = details.package;
  const isActive = finding ? !['resolved', 'accepted_risk', 'false_positive'].includes(finding.status) : false;
  const isAttackPath = finding?.category === 'attack_path' && finding.source.engine === 'attackmap';
  const isPrivilege = finding?.source.engine === 'privilege';
  const isGhostprint = finding?.source.engine === 'ghostprint';
  const ghostprint = (finding?.details ?? {}) as unknown as {
    observationStatus?: string;
    firstObservedAt?: string;
    lastObservedAt?: string;
    observationCount?: number;
    limitations?: string[];
    observation?: {
      recordType?: string;
      category?: string;
      domain?: string;
      source?: string;
      sourceUrl?: string | null;
      observedAt?: string;
      referenceDate?: string;
      description?: string;
      evidence?: string;
      metadata?: Record<string, unknown>;
      collectionMethod?: string;
    };
  };
  const ghostprintFacts = Array.isArray(details.facts) ? (details.facts as unknown as string[]) : [];
  const ghostprintObservation = ghostprint.observation;
  const ghostprintStatusLabel: Record<string, string> = {
    observed: 'Verified observation',
    inferred_exposure: 'Inferred exposure',
    missing_evidence: 'Missing evidence',
    unverified_hypothesis: 'Unverified hypothesis',
  };
  const pathActions: Array<{ action: string; targetId: string; label: string; description: string }> =
    isAttackPath && Array.isArray(details.remediation)
      ? (details.remediation as unknown as Array<{ action: string; targetId: string; label: string; description: string }>)
      : [];
  const sourceUrl = safeExternalUrl(finding?.source.sourceUrl);
  const principalEntities = finding ? finding.affectedEntities.filter((entity) => entity.kind !== 'asset') : [];
  const asset = detail?.asset ?? null;
  const assetScore = detail?.assetAssessment?.score ?? null;
  const assetPreviousScore = detail?.assetAssessment && typeof detail.assetAssessment.previousScore === 'number' ? detail.assetAssessment.previousScore : null;

  return (
    <Dialog open={findingId !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[90vh] w-[calc(100vw-1.5rem)] max-w-3xl overflow-y-auto p-4 sm:p-6" data-testid="finding-drawer">
        {loading && !detail ? (
          <LoadingState label="Loading finding details" rows={5} />
        ) : error ? (
          <Alert variant="danger" title="Finding could not be loaded">
            {error}
            <div className="mt-2">
              <Button size="sm" variant="secondary" onClick={() => setReloadKey((k) => k + 1)}>
                Try again
              </Button>
            </div>
          </Alert>
        ) : finding && detail ? (
          <div className="flex min-w-0 flex-col gap-5">
            <DialogHeader>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={finding.severity} />
                <VerificationBadge status={finding.verification} />
                <StatusIndicator status={finding.status} />
                {pkg ? <Badge variant="outline">{pkg.direct ? 'Direct dependency' : `Transitive · depth ${pkg.depth}`}</Badge> : null}
              </div>
              <DialogTitle className="mt-1 text-base leading-snug">{finding.title}</DialogTitle>
              <DialogDescription className="sr-only">Risk details, evidence and remediation for this finding</DialogDescription>
              <p className="break-words font-mono text-[11px] text-subtle [overflow-wrap:anywhere]">
                {finding.id} · detected {formatDateTime(finding.detectedAt)} · confidence {Math.round(finding.confidence * 100)}%
              </p>
            </DialogHeader>

            {/* At a glance: the four concepts stay separate. */}
            <dl className="grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4" data-testid="finding-glance">
              <div className="bg-surface-2/70 px-3 py-2.5">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-subtle">Severity (impact)</dt>
                <dd className="mt-1.5 text-[12px] font-medium text-foreground">{titleCase(finding.severity)}</dd>
              </div>
              <div className="bg-surface-2/70 px-3 py-2.5">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-subtle">Verification</dt>
                <dd className="mt-1.5 text-[12px] font-medium text-foreground">{titleCase(finding.verification)}</dd>
              </div>
              <div className="bg-surface-2/70 px-3 py-2.5">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-subtle">Confidence (evidence)</dt>
                <dd className="tabular mt-1.5 font-mono text-[12px] font-medium text-foreground">{Math.round(finding.confidence * 100)}%</dd>
              </div>
              <div className="bg-surface-2/70 px-3 py-2.5">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-subtle">Risk priority</dt>
                <dd className="tabular mt-1.5 font-mono text-[12px] font-medium text-foreground">
                  {detail.assessment ? `${detail.assessment.score} / 100` : 'Not active'}
                </dd>
              </div>
            </dl>
            <p className="-mt-2 text-[11px] leading-relaxed text-subtle">
              Severity, verification, confidence and risk priority are separate concepts. Confidence never changes the score, and the score ranks
              remediation priority — it is not a probability of compromise.
            </p>

            {/* Triage */}
            <section className="flex flex-col gap-2 rounded-lg border border-border bg-surface-2/40 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-[13px] font-semibold text-foreground">Triage status</h3>
                  <p className="text-[12px] text-muted-foreground">
                    Resolved, accepted-risk and false-positive findings leave the open priority list and the asset score is recalculated.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {triageBusy ? <Spinner /> : null}
                  <Select
                    aria-label="Triage status"
                    className="w-[190px]"
                    value={finding.status}
                    disabled={!canTriage || triageBusy}
                    onChange={(event) => void changeTriage(event.target.value as RemediationStatus)}
                  >
                    {TRIAGE_OPTIONS.map((status) => (
                      <option key={status} value={status}>
                        {titleCase(status)}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>
              {!canTriage ? <p className="text-[12px] text-warning">Your role is read-only. Ask an owner or analyst to change triage.</p> : null}
              {triageError ? <Alert variant="danger" title="Triage was not updated">{triageError}</Alert> : null}
            </section>

            {/* 1. Why this finding exists */}
            <section className="flex flex-col gap-3">
              <SectionHeading index="01" icon={<ShieldAlert aria-hidden="true" />} title="Why this finding exists" />
              <div className="flex min-w-0 flex-col gap-3 break-words rounded-lg border border-border bg-card p-4 text-[13px]">
                {isGhostprint ? (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      <span className="font-medium text-engine-ghostprint">GHOSTPRINT</span> inferred this exposure from an authorized imported observation with rule{' '}
                      <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[12px] text-foreground">{details.rule?.code ?? 'unknown'}</code>{' '}
                      ({details.rule?.name ?? 'GHOSTPRINT rule'}) under ruleset{' '}
                      <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[12px] text-foreground">{details.rulesVersion ?? 'ghostprint-rules-0.1'}</code>.
                      It is not proof of compromise, breach or unauthorized access.
                    </p>
                    <p className="whitespace-pre-line leading-relaxed text-muted-foreground">{finding.description}</p>
                    <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 border-t border-border pt-3 text-[12px] sm:grid-cols-2">
                      <Meta label="Observation status" value={ghostprintStatusLabel[ghostprint.observationStatus ?? ''] ?? titleCase(ghostprint.observationStatus ?? 'unknown')} />
                      <Meta label="Record type" value={titleCase(ghostprintObservation?.recordType ?? 'unknown')} />
                      <Meta label="Domain" value={ghostprintObservation?.domain ?? 'not recorded'} mono />
                      <Meta label="Source" value={ghostprintObservation?.source ?? 'not recorded'} />
                      <Meta label="Collection method" value={titleCase(ghostprintObservation?.collectionMethod ?? 'not recorded')} />
                      <Meta label="Observed" value={ghostprintObservation?.observedAt ? formatDateTime(ghostprintObservation.observedAt) : 'not recorded'} />
                      <Meta label="Reference date" value={ghostprintObservation?.referenceDate ? formatDateTime(ghostprintObservation.referenceDate) : 'not recorded'} />
                      <Meta label="First observed" value={ghostprint.firstObservedAt ? formatDateTime(ghostprint.firstObservedAt) : 'not recorded'} />
                      <Meta label="Last observed" value={ghostprint.lastObservedAt ? formatDateTime(ghostprint.lastObservedAt) : 'not recorded'} />
                      <Meta label="Observations counted" value={String(ghostprint.observationCount ?? 1)} />
                    </dl>
                    {ghostprintFacts.length > 0 ? (
                      <div className="border-t border-border pt-3">
                        <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">What triggered the rule</p>
                        <ul className="flex list-disc flex-col gap-1 pl-5 text-[12px] text-muted-foreground">
                          {ghostprintFacts.map((fact) => (
                            <li key={fact}>{fact}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {ghostprintObservation ? (
                      <div className="border-t border-border pt-3">
                        <p className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Supplied observation</p>
                        <div className="flex flex-col gap-1.5 text-[12px] text-muted-foreground">
                          {ghostprintObservation.description ? <p>{ghostprintObservation.description}</p> : null}
                          {ghostprintObservation.evidence ? (
                            <p className="rounded-md border border-border bg-surface-2/30 px-2.5 py-2">
                              <span className="text-foreground">Evidence:</span> {ghostprintObservation.evidence}
                            </p>
                          ) : null}
                          {ghostprintObservation.metadata && Object.keys(ghostprintObservation.metadata).length > 0 ? (
                            <pre className="overflow-x-auto rounded-md border border-border bg-surface-2/30 p-2 font-mono text-[11px] text-muted-foreground [overflow-wrap:anywhere]">
                              {JSON.stringify(ghostprintObservation.metadata, null, 2)}
                            </pre>
                          ) : null}
                          <p className="text-[11px] text-subtle">
                            Contact values in observations are masked. The supplied record describes what was observed; it does not establish that
                            anything was accessed, exploited or compromised.
                          </p>
                        </div>
                      </div>
                    ) : null}
                  </>
                ) : isAttackPath ? (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      <span className="font-medium text-engine-attackmap">ATTACKMAP</span> modeled this as a potential attack path with path rules{' '}
                      <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[12px] text-foreground">{details.pathRulesVersion ?? 'attackmap-paths-0.1'}</code>{' '}
                      from the imported infrastructure model and linked findings. It was collected {formatDateTime(finding.source.collectedAt)}.
                    </p>
                    <p className="whitespace-pre-line leading-relaxed text-muted-foreground">{finding.description}</p>
                    {details.pathState === 'stale' ? (
                      <p className="rounded-md border border-border bg-surface-2/40 px-3 py-2 text-[12px] text-muted-foreground">
                        Historical record: this persisted path finding was automatically resolved because the path no longer qualifies under the current model and supporting findings. It is not a current attack path. If the supporting evidence becomes eligible again, the path is reopened.
                      </p>
                    ) : details.pathState === 'current' ? (
                      <p className="text-[11px] text-subtle">
                        Reconciled with the live bounded path analysis. The live path and this persisted record describe the same current path.
                      </p>
                    ) : null}
                    <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 border-t border-border pt-3 text-[12px] sm:grid-cols-2">
                      <Meta label="Path id" value={details.pathId ?? 'not recorded'} mono />
                      <Meta label="Path type" value={titleCase(details.pathType ?? 'attack path')} />
                      <Meta label="Path status" value={details.status === 'potential' ? 'Potential (all modeled conditions present)' : 'Incomplete (missing conditions)'} />
                      <Meta label="Path rules version" value={details.pathRulesVersion ?? 'attackmap-paths-0.1'} mono />
                      <Meta label="Entry" value={`${details.entry?.label ?? details.entry?.id ?? '—'} (${details.entry?.kind ?? '—'})`} />
                      <Meta label="Destination" value={`${details.destination?.label ?? details.destination?.id ?? '—'} (${details.destination?.kind ?? '—'})`} />
                    </dl>
                    {Array.isArray(details.edges) && details.edges.length > 0 ? (
                      <div className="border-t border-border pt-3">
                        <p className="mb-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Modeled transitions ({details.edges.length})</p>
                        <ol className="flex flex-col gap-2 text-[12px] text-muted-foreground">
                          {details.edges.map((edge, index) => (
                            <li key={`${edge.type}-${index}-${edge.relationshipKey ?? index}`} className="rounded-md border border-border bg-surface-2/30 px-2.5 py-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="tabular font-mono text-[10px] text-subtle">{index + 1}.</span>
                                <span className="font-medium text-foreground">{edge.fromLabel}</span>
                                <span className="font-mono text-[11px] text-info">{edge.type}</span>
                                <ArrowRight className="size-3 text-subtle" aria-hidden="true" />
                                <span className="font-medium text-foreground">{edge.toLabel}</span>
                                {edge.verification ? <VerificationBadge status={edge.verification as 'verified' | 'inferred' | 'unverified' | 'hypothetical'} /> : null}
                              </div>
                              <p className="mt-1">Provenance: <span className="text-foreground">{edge.provenance ?? 'not recorded'}</span></p>
                              {edge.assumption ? <p className="mt-0.5">{edge.assumption}</p> : null}
                              <p className="mt-0.5 break-all font-mono text-[10px] text-subtle">
                                {edge.relationshipId ?? edge.relationshipKey ?? 'relationship'} · {edge.evidenceIds?.length ?? 0} evidence record(s)
                              </p>
                            </li>
                          ))}
                        </ol>
                      </div>
                    ) : null}
                    {Array.isArray(details.supportingFindings) && details.supportingFindings.length > 0 ? (
                      <div className="border-t border-border pt-3">
                        <p className="mb-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Supporting findings ({details.supportingFindings.length})</p>
                        <ul className="flex flex-col gap-1.5 text-[12px] text-muted-foreground">
                          {details.supportingFindings.map((support) => (
                            <li key={support.findingId} className="rounded-md border border-border bg-surface-2/30 px-2.5 py-2">
                              <span className="font-medium text-foreground">[{support.engine.toUpperCase()} · {support.severity}] {support.title}</span>
                              {support.findingId !== finding.id ? (
                                <button
                                  type="button"
                                  className="ml-2 text-[11px] text-info underline-offset-2 hover:underline"
                                  onClick={() => {
                                    onClose();
                                    window.location.hash = `#/exposure?finding=${encodeURIComponent(support.findingId)}`;
                                  }}
                                >
                                  Open finding
                                </button>
                              ) : null}
                              {support.advisoryIds && support.advisoryIds.length > 0 ? <p className="mt-0.5 font-mono text-[11px]">Advisories: {[...support.advisoryIds, ...(support.cveIds ?? [])].join(', ')}</p> : null}
                              {support.packageName ? (
                                <p className="mt-0.5 font-mono text-[11px]">
                                  {support.packageName}@{support.packageVersion ?? 'unknown'}{support.fixedVersion ? ` → fixed in ${support.fixedVersion}` : ''}
                                </p>
                              ) : null}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {Array.isArray(details.missingConditions) && details.missingConditions.length > 0 ? (
                      <div className="border-t border-border pt-3">
                        <p className="mb-1 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Missing conditions</p>
                        <ul className="list-disc space-y-0.5 pl-4 text-[12px] text-[#ffd28d]">
                          {details.missingConditions.map((condition) => (
                            <li key={condition}>{condition}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    <Alert variant="warning" title="Potential attack path, not proof of compromise">
                      {details.disclaimer ??
                        'A modeled path is a potential attack path from imported data and linked findings. It does not prove compromise, exploitation, attacker control of an identity or network reachability.'}
                    </Alert>
                  </>
                ) : isPrivilege ? (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      <span className="font-medium text-engine-privilege">PRIVILEGE</span> evaluated the uploaded access snapshot with rule{' '}
                      <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[12px] text-foreground [overflow-wrap:anywhere]">
                        {details.rule?.code ?? 'unknown'}
                      </code>{' '}
                      ({details.rule?.name ?? 'access risk rule'}). The finding was collected {formatDateTime(finding.source.collectedAt)}.
                    </p>
                    <p className="whitespace-pre-line leading-relaxed text-muted-foreground">{finding.description}</p>
                    <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 border-t border-border pt-3 text-[12px] sm:grid-cols-2">
                      <Meta label="Rule" value={`${details.rule?.code ?? 'unknown'} · ${details.rule?.name ?? 'Access risk'}`} mono />
                      <Meta label="Rules version" value={details.rulesVersion ?? 'privilege-rules'} mono />
                      <Meta label="Snapshot format" value={details.snapshot?.format ? titleCase(details.snapshot.format) : 'Uploaded snapshot'} />
                      <Meta
                        label="Reference date"
                        value={details.snapshot?.referenceDate ? formatDateTime(details.snapshot.referenceDate) : 'Not stated in the import'}
                      />
                      <Meta
                        label="Snapshot file hash"
                        value={details.snapshot?.fileHash ? `${details.snapshot.fileHash.slice(0, 16)}…` : 'Not stored'}
                        mono
                      />
                      {details.rule?.description ? <Meta label="What the rule checks" value={details.rule.description} /> : null}
                    </dl>
                    {details.facts && Object.keys(details.facts).length > 0 ? (
                      <div className="border-t border-border pt-3">
                        <p className="mb-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Rule facts from the snapshot</p>
                        <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 text-[12px] sm:grid-cols-2">
                          {Object.entries(details.facts).map(([key, value]) => (
                            <Meta key={key} label={titleCase(key)} value={formatFactValue(value)} mono />
                          ))}
                        </dl>
                      </div>
                    ) : null}
                    <Alert variant="info" title="Inferred risk from a snapshot">
                      Assignments and grants in the uploaded file are verified facts. This finding is an inferred risk, not proof of misuse.
                      SURFACE does not connect to a live identity provider and cannot see access that is not in the snapshot.
                    </Alert>
                  </>
                ) : (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      <span className="font-medium text-engine-vulntrace">VULNTRACE</span> matched{' '}
                  <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[12px] text-foreground [overflow-wrap:anywhere]">
                    {pkg ? `${pkg.name}@${pkg.version}` : 'the affected package'}
                  </code>{' '}
                  against the OSV.dev advisory{' '}
                  <span className="font-mono text-[12px] text-foreground">{finding.source.sourceRecordId ?? '—'}</span> from{' '}
                  {formatDateTime(finding.source.collectedAt)}.
                  {pkg ? (pkg.direct ? ' The package is declared directly by the application.' : ' The package is pulled in transitively.') : ''}
                </p>
                <p className="whitespace-pre-line leading-relaxed text-muted-foreground">{finding.description}</p>

                {detail.vulnerability ? (
                  <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 border-t border-border pt-3 text-[12px] sm:grid-cols-2">
                    <Meta label="Advisory" value={detail.vulnerability.primaryId} mono />
                    <Meta
                      label="CVE identifiers"
                      value={detail.vulnerability.externalIds.cve.length > 0 ? detail.vulnerability.externalIds.cve.join(', ') : 'None listed by the source'}
                      mono={detail.vulnerability.externalIds.cve.length > 0}
                    />
                    <Meta
                      label="CVSS"
                      value={
                        detail.vulnerability.cvss
                          ? `${detail.vulnerability.cvss.baseScore} · ${detail.vulnerability.cvss.vector}`
                          : 'Not stated by the source'
                      }
                      mono={Boolean(detail.vulnerability.cvss)}
                    />
                    <Meta
                      label="Severity source"
                      value={
                        details.severityAssumed
                          ? 'Assumed medium: the advisory states no severity'
                          : `${titleCase(finding.severity)} from ${details.severitySource ?? 'advisory'}`
                      }
                    />
                    {pkg ? <Meta label="Dependency path" value={pkg.path.join(' → ')} /> : null}
                    <Meta
                      label="Source link"
                      value={
                        sourceUrl ? (
                          <a
                            href={sourceUrl}
                            target="_blank"
                            rel="noreferrer noopener"
                            className="inline-flex items-center gap-1 text-info hover:underline"
                          >
                            {sourceUrl.replace(/^https?:\/\//, '')}
                            <ExternalLink className="size-3" aria-hidden="true" />
                          </a>
                        ) : finding.source.sourceUrl ? (
                          'Link omitted: source URL is not an http or https address'
                        ) : (
                          'No source URL'
                        )
                      }
                    />
                  </dl>
                ) : (
                  <p className="text-[12px] text-subtle">No stored vulnerability record is associated with this finding.</p>
                )}
                {details.severityAssumed ? (
                  <Alert variant="warning" title="Severity was assumed">
                    The advisory record contains no severity. SURFACE uses a conservative medium rating and lowers confidence to 80% so the
                    assumption stays visible.
                  </Alert>
                ) : null}
                  </>
                )}
              </div>
            </section>

            {/* 2. Risk assessment */}
            <section className="flex flex-col gap-3">
              <SectionHeading index="02" icon={<Calculator aria-hidden="true" />} title="Why this priority" />
              {detail.assessment ? (
                <>
                  <RiskPanel assessment={detail.assessment} previousScore={detail.assessment.previousScore} title="Risk assessment (finding)" />
                  <p className="text-[12px] leading-relaxed text-muted-foreground">
                    Severity ({titleCase(finding.severity)}) describes the weakness. Confidence ({Math.round(detail.assessment.confidence * 100)}%)
                    describes the reliability of the evidence. Risk priority is this explainable score; a high severity alone does not make an
                    asset critical.
                  </p>
                </>
              ) : (
                <Alert variant="info" title="Not part of open risk priority">
                  This finding is {titleCase(finding.status)}. It no longer contributes to open risk priority, so no current assessment is
                  attached. Earlier assessments remain stored as history.
                </Alert>
              )}
            </section>

            {/* 3. Connected entities */}
            <section className="flex flex-col gap-3">
              <SectionHeading index="03" icon={<GitBranch aria-hidden="true" />} title="Connected entities" />
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-lg border border-border bg-card p-4 text-[13px]">
                  <div className="mb-2 flex items-center gap-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">
                    <Boxes className="size-3.5" aria-hidden="true" /> Affected asset
                  </div>
                  {asset ? (
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-col gap-1">
                        <span className="font-medium text-foreground">{asset.name}</span>
                        <span className="font-mono text-[11px] text-subtle">{asset.id}</span>
                        <span className="text-[12px] text-muted-foreground">
                          Type {titleCase(asset.type)} · criticality {titleCase(asset.criticality)}
                          {asset.environment ? ` · ${asset.environment}` : ''}
                          {asset.owner ? ` · owner ${asset.owner}` : ''}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        <Badge variant="outline">Criticality {titleCase(asset.criticality)}</Badge>
                        {asset.context?.internetExposed ? <Badge variant="warning">Internet exposed</Badge> : null}
                        {asset.context?.privileged ? <Badge variant="danger">Privileged</Badge> : null}
                      </div>
                      {asset.context?.businessImpact ? <p className="text-[12px] text-muted-foreground">Impact: {asset.context.businessImpact}</p> : null}
                      {asset.context?.notes ? <p className="text-[12px] text-muted-foreground">Notes: {asset.context.notes}</p> : null}
                      {assetScore !== null ? (
                        <p className="tabular text-[12px] text-muted-foreground">
                          Asset risk <span className="font-mono font-semibold text-foreground">{assetScore}</span>
                          {assetPreviousScore !== null ? (
                            <>
                              {' '}
                              · previous <span className="font-mono">{assetPreviousScore}</span> ({assetScore - assetPreviousScore > 0 ? '+' : ''}
                              {assetScore - assetPreviousScore})
                            </>
                          ) : null}
                        </p>
                      ) : null}
                      {detail.assetHistory.length > 1 ? (
                        <p className="text-[11px] text-subtle">
                          {detail.assetHistory.length} stored assessments · latest {formatDateTime(detail.assetHistory[0]?.calculatedAt)}
                        </p>
                      ) : null}
                      <div>
                        <Button variant="outline" size="sm" onClick={() => setAssetDialogOpen(true)}>
                          <Pencil aria-hidden="true" />
                          {canTriage ? 'Edit criticality & context' : 'View asset risk history'}
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <p className="text-[12px] text-subtle">No asset is linked to this finding.</p>
                  )}
                </div>
                <div className="rounded-lg border border-border bg-card p-4 text-[13px]">
                  <div className="mb-2 flex items-center gap-2 text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">
                    {isPrivilege ? <KeyRound className="size-3.5" aria-hidden="true" /> : isAttackPath ? <GitBranch className="size-3.5" aria-hidden="true" /> : <Layers className="size-3.5" aria-hidden="true" />}
                    {isPrivilege ? 'Affected access entities' : isAttackPath ? 'Path entities (entry, destination and nodes)' : 'Affected package'}
                  </div>
                  {pkg ? (
                    <div className="flex flex-col gap-1">
                      <span className="font-medium text-foreground">
                        {pkg.name}@{pkg.version}
                      </span>
                      <span className="break-all font-mono text-[11px] text-subtle">{pkg.purl}</span>
                      <span className="text-[12px] text-muted-foreground">
                        {pkg.direct ? 'Direct dependency' : `Transitive dependency · depth ${pkg.depth}`} · path: {pkg.path.join(' → ')}
                      </span>
                    </div>
                  ) : principalEntities.length > 0 ? (
                    <ul className="flex flex-col gap-1.5 text-[12px]">
                      {principalEntities.map((entity) => (
                        <li key={`${entity.kind}-${entity.id}`} className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline">{titleCase(entity.kind)}</Badge>
                          <span className="min-w-0 break-words text-foreground [overflow-wrap:anywhere]">{entity.label ?? entity.id}</span>
                          <span className="break-all font-mono text-[10px] text-subtle">{entity.id}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-[12px] text-subtle">Not a package finding.</p>
                  )}
                </div>
              </div>

              {detail.chains.length > 0 ? (
                <div className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4">
                  <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">Exposure chains ({detail.chains.length})</p>
                  <p className="text-[12px] text-muted-foreground">
                    Connected components of stored relationships, not confirmed attack paths.
                  </p>
                  {detail.chains.map((chain) => (
                    <div key={chain.id} className="flex flex-col gap-1.5 border-t border-border pt-2.5 first:border-t-0 first:pt-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[13px] font-medium text-foreground">{chain.title}</span>
                        <div className="flex items-center gap-2">
                          <Badge variant={chain.status === 'resolved' ? 'success' : 'outline'}>Chain {titleCase(chain.status)}</Badge>
                          <VerificationBadge status={chain.verification} />
                          {chain.assessment ? (
                            <span className="tabular rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-foreground">
                              risk {chain.assessment.score}
                            </span>
                          ) : null}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[12px] text-muted-foreground">
                        {chain.nodes.map((node, index) => (
                          <span key={`${chain.id}-${node.id}`} className="flex items-center gap-1.5">
                            {index > 0 ? <ArrowRight className="size-3 text-subtle" aria-hidden="true" /> : null}
                            <span className="rounded border border-border bg-surface-2 px-1.5 py-0.5">{node.label ?? node.id}</span>
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              ) : null}

              {detail.relationships.length > 0 ? (
                <div className="flex flex-col gap-1.5 rounded-lg border border-border bg-card p-4">
                  <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">
                    Relationships ({detail.relationships.length})
                  </p>
                  <ul className="flex flex-col divide-y divide-border text-[12px]">
                    {detail.relationships.map((rel) => (
                      <li key={rel.id} className="flex flex-wrap items-center gap-1.5 py-1.5 text-muted-foreground">
                        <span className="rounded border border-border bg-surface-2 px-1.5 py-0.5 text-foreground">{rel.from.label ?? rel.from.id}</span>
                        <span className="font-mono text-[11px] text-info">{rel.type}</span>
                        <span className="rounded border border-border bg-surface-2 px-1.5 py-0.5 text-foreground">{rel.to.label ?? rel.to.id}</span>
                        <span className="ml-auto text-[11px] text-subtle">
                          {titleCase(rel.verification)} · confidence {Math.round(rel.confidence * 100)}%
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </section>

            {/* 4. Remediation guidance */}
            <section className="flex flex-col gap-3">
              <SectionHeading index="04" icon={<Wrench aria-hidden="true" />} title="Recommended remediation" />
              <div className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4 text-[13px]">
                {isAttackPath ? (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      Potential attack path — not proof of compromise. Confirm each modeled relationship with the infrastructure model owner before a
                      real change. Defensive options recorded for this path:
                    </p>
                    {pathActions.length > 0 ? (
                      <ul className="flex list-disc flex-col gap-1 pl-5 text-[12px] text-muted-foreground">
                        {pathActions.map((action) => (
                          <li key={`${action.action}-${action.targetId}`}>
                            <span className="font-medium text-foreground">{action.label}</span> <span className="font-mono text-[11px]">({action.action})</span>
                            {action.description ? <span className="block text-[11px] text-subtle">{action.description}</span> : null}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-[12px] text-muted-foreground">{details.recommendation ?? 'Review the modeled path with the model owner.'}</p>
                    )}
                    <p className="text-[12px] leading-relaxed text-muted-foreground">
                      Open the ATTACKMAP workspace to run a read-only what-if simulation of these actions. Stored findings, the model and assessments
                      are not changed by a simulation.
                    </p>
                  </>
                ) : isGhostprint ? (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      {details.recommendation ??
                        'Review this exposure with the owner of the affected domain and confirm whether the supplied observation still applies.'}
                    </p>
                    {Array.isArray(ghostprint.limitations) && ghostprint.limitations.length > 0 ? (
                      <ul className="flex list-disc flex-col gap-1 pl-5 text-[12px] text-muted-foreground">
                        {ghostprint.limitations.map((limitation) => (
                          <li key={limitation}>{limitation}</li>
                        ))}
                      </ul>
                    ) : null}
                    <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-subtle">
                      {details.rule?.code ?? 'unknown rule'} · {details.rulesVersion ?? 'ghostprint-rules-0.1'}
                    </p>
                  </>
                ) : isPrivilege ? (
                  <>
                    <p className="leading-relaxed text-muted-foreground">
                      {details.recommendation ??
                        'Review this access with the role or policy owner. SURFACE does not assume that a permission is unnecessary without business context.'}
                    </p>
                    <p className="text-[12px] leading-relaxed text-muted-foreground">
                      Least-privilege recommendation inferred from the snapshot. Confirm the business need with the role or policy owner before you
                      remove access.
                    </p>
                    <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-subtle">
                      {details.rule?.code ?? 'unknown rule'} · {details.rulesVersion ?? 'privilege-rules'}
                    </p>
                  </>
                ) : (
                  <>
                    {details.remediation?.summary ? (
                      <p className="leading-relaxed text-muted-foreground">{details.remediation.summary}</p>
                    ) : (
                      <p className="leading-relaxed text-muted-foreground">
                        No specific remediation text is stored. Check the advisory link and upgrade the affected package.
                      </p>
                    )}
                    {Array.isArray(details.remediation?.steps) && details.remediation.steps.length > 0 ? (
                      <ol className="list-decimal space-y-1 pl-5 text-muted-foreground">
                        {details.remediation.steps.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ol>
                    ) : null}
                    {pkg && (details.fixedVersion ?? details.remediation?.fixedVersion) ? (
                      <div className="mt-1 rounded-md border border-success/30 bg-success-soft px-3 py-2 text-[12px] text-[#a9ecc9]">
                        Fixed in{' '}
                        <span className="font-mono font-semibold text-foreground">
                          {pkg.name}@{details.fixedVersion ?? details.remediation?.fixedVersion}
                        </span>
                        . Upgrade from {pkg.version} and regenerate the lockfile.
                      </div>
                    ) : (
                      <div className="mt-1 rounded-md border border-warning/30 bg-warning-soft px-3 py-2 text-[12px] text-[#f6d49a]">
                        The advisory lists no fixed version. Consider removing or replacing the package, or apply a documented workaround.
                      </div>
                    )}
                  </>
                )}
              </div>
            </section>

            {/* 5. What-if simulation (VULNTRACE package findings only) */}
            {!isPrivilege && !isAttackPath && !isGhostprint ? (
            <section className="flex flex-col gap-3">
              <SectionHeading index="05" icon={<Sparkles aria-hidden="true" />} title="Simulate remediation (what-if)" />
              <div className="flex flex-col gap-3 rounded-lg border border-dashed border-border-strong bg-surface-2/40 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="max-w-md text-[12px] leading-relaxed text-muted-foreground">
                    Recalculates risk as if {pkg ? `${pkg.name}@${pkg.version}` : 'this package'} were fixed. Simulation only: stored findings,
                    assessments and chains are not modified.
                  </p>
                  <Button variant="secondary" size="sm" onClick={() => void simulateFix()} disabled={!pkg?.purl || whatIfBusy}>
                    {whatIfBusy ? <Spinner /> : <Sparkles aria-hidden="true" />}
                    Simulate fixing {pkg ? pkg.name : 'package'}
                  </Button>
                </div>
                {whatIfError ? <Alert variant="danger" title="Simulation failed">{whatIfError}</Alert> : null}
                {whatIf ? (
                  <div className="flex flex-col gap-3" data-testid="whatif-result">
                    <div className="grid gap-2 sm:grid-cols-3">
                      <WhatIfStat label="Findings removed" value={`${whatIf.removedFindings.length}`} />
                      <WhatIfStat label="Chains resolved" value={`${whatIf.resolvedChains.length} of ${whatIf.resolvedChains.length + whatIf.remainingChains.length}`} />
                      <WhatIfStat label="Total priority score" value={`${whatIf.before.totalScore} → ${whatIf.after.totalScore}`} delta={whatIf.totalScoreDelta} />
                    </div>
                    {whatIf.assetImpact.map((asset) => (
                      <div key={asset.assetId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-card px-3 py-2 text-[12px]">
                        <span className="text-muted-foreground">
                          Asset <span className="font-medium text-foreground">{asset.name}</span>
                        </span>
                        <span className="tabular font-mono text-foreground">
                          {asset.beforeScore} → {asset.afterScore}{' '}
                          <span className={asset.delta < 0 ? 'text-[#6fe3ab]' : 'text-muted-foreground'}>({asset.delta > 0 ? '+' : ''}{asset.delta})</span>
                        </span>
                      </div>
                    ))}
                    {whatIf.changed.length > 0 ? (
                      <div className="flex flex-col gap-2">
                        <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-subtle">What changed</p>
                        {whatIf.changed.map((item) => (
                          <div key={`${item.subjectType}-${item.subjectId}`} className="rounded-md border border-border bg-card px-3 py-2 text-[12px]">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-medium text-foreground">{item.title}</span>
                              <span className="tabular font-mono text-foreground">
                                {item.beforeScore} → {item.afterScore} ({item.delta > 0 ? '+' : ''}{item.delta})
                              </span>
                            </div>
                            <ul className="mt-1 flex flex-col gap-0.5 text-muted-foreground">
                              {item.changedFactors.map((factor) => (
                                <li key={factor.code}>
                                  <span className="text-foreground">{factor.label}:</span> {factor.beforeValue} → {factor.afterValue} — {factor.explanation}
                                </li>
                              ))}
                            </ul>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[12px] text-muted-foreground">No remaining item changed its score by more than the rounding tolerance.</p>
                    )}
                    {whatIf.removedFindings.length > 0 ? (
                      <p className="text-[12px] text-muted-foreground">
                        Removed in simulation: {whatIf.removedFindings.map((f) => f.title).join('; ')}.
                      </p>
                    ) : null}
                    <p className="text-[12px] text-muted-foreground">
                      Remaining unresolved exposure after the simulated fix: <span className="text-foreground">{whatIf.remainingExposure.openFindings}</span> open
                      finding(s) and <span className="text-foreground">{whatIf.remainingExposure.remainingChains}</span> chain(s).
                    </p>
                    {whatIf.notes.map((note) => (
                      <p key={note} className="text-[11px] italic text-subtle">{note}</p>
                    ))}
                  </div>
                ) : null}
              </div>
            </section>
            ) : null}

            {/* 6. Evidence */}
            <section className="flex flex-col gap-3">
              <SectionHeading index="06" icon={<FileText aria-hidden="true" />} title={`Supporting evidence (${detail.evidence.length})`} />
              <EvidencePanel evidence={detail.evidence} />
            </section>

            <div className="flex items-center justify-between border-t border-border pt-3 text-[11px] text-subtle">
              <span className="inline-flex items-center gap-1.5">
                <ConfidenceMeter value={finding.confidence} compact /> · confidence is separate from severity
              </span>
              {isActive ? null : <Badge variant="secondary">Closed · not in open priority</Badge>}
            </div>
            <AssetContextDialog
              open={assetDialogOpen}
              assetId={detail.asset?.id ?? null}
              canEdit={canTriage}
              onClose={() => setAssetDialogOpen(false)}
              onChanged={() => {
                setReloadKey((k) => k + 1);
                onChanged?.();
              }}
            />
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

function SectionHeading({ icon, title, index }: { icon: React.ReactNode; title: string; index?: string }) {
  return (
    <div className="flex items-center gap-2 border-b border-rule pb-2">
      {index ? <span aria-hidden="true" className="tabular font-mono text-[10px] font-medium text-primary">{index}</span> : null}
      <h3 className="flex items-center gap-2 font-mono text-[10px] font-medium uppercase tracking-[0.14em] text-muted-foreground [&_svg]:size-3.5 [&_svg]:text-primary">
        {icon}
        {title}
      </h3>
    </div>
  );
}

function Meta({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] uppercase tracking-[0.06em] text-subtle">{label}</dt>
      <dd className={mono ? 'mt-0.5 break-words font-mono text-[12px] text-foreground [overflow-wrap:anywhere]' : 'mt-0.5 break-words text-foreground [overflow-wrap:anywhere]'}>{value}</dd>
    </div>
  );
}

function WhatIfStat({ label, value, delta }: { label: string; value: string; delta?: number }) {
  return (
    <div className="rounded-md border border-border bg-card px-3 py-2">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-subtle">{label}</p>
      <p className="tabular mt-0.5 font-mono text-sm font-semibold text-foreground">
        {value}
        {delta !== undefined ? <span className={delta < 0 ? 'ml-1.5 text-[11px] text-[#6fe3ab]' : 'ml-1.5 text-[11px] text-muted-foreground'}>({delta > 0 ? '+' : ''}{delta})</span> : null}
      </p>
    </div>
  );
}

export type { Severity };
