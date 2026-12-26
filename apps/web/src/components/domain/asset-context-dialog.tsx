import { useCallback, useEffect, useState } from 'react';
import { Building2, Save, SlidersHorizontal } from 'lucide-react';
import type { Asset, AssetCriticality } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input, Label, Select, Textarea } from '@/components/ui/input';
import { Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { RiskPanel } from '@/components/domain/risk-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { apiFetch, ApiError } from '@/lib/api';
import type { AssetRiskResponse, AssetUpdateResponse } from '@/lib/api-types';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

const CRITICALITIES: AssetCriticality[] = ['critical', 'high', 'medium', 'low'];

export interface AssetContextDialogProps {
  open: boolean;
  /** Asset to edit. When null, the dialog shows an asset picker first. */
  assetId: string | null;
  canEdit?: boolean;
  onClose: () => void;
  /** Called after a successful save with the asset id and whether risk was recalculated. */
  onChanged?: (assetId: string, riskRecalculated: boolean) => void;
}

interface FormState {
  criticality: AssetCriticality;
  environment: string;
  owner: string;
  internetExposed: boolean;
  privileged: boolean;
  businessImpact: string;
  notes: string;
}

function formFromAsset(asset: Asset): FormState {
  return {
    criticality: asset.criticality,
    environment: asset.environment ?? '',
    owner: asset.owner ?? '',
    internetExposed: asset.context?.internetExposed ?? false,
    privileged: asset.context?.privileged ?? false,
    businessImpact: asset.context?.businessImpact ?? '',
    notes: asset.context?.notes ?? '',
  };
}

/**
 * Editable asset criticality and persisted context. Saving calls PATCH /assets/:id;
 * when criticality or context changes the API recalculates risk and appends a new
 * assessment, so the dialog shows the new score, previous-score comparison and history.
 */
export function AssetContextDialog({ open, assetId, canEdit = true, onClose, onChanged }: AssetContextDialogProps) {
  const [currentId, setCurrentId] = useState<string | null>(assetId);
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [pickerError, setPickerError] = useState<string | null>(null);
  const [data, setData] = useState<AssetRiskResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedNote, setSavedNote] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    if (!open) return;
    // Reset dialog state each time it opens or the requested asset changes.
    /* eslint-disable react-hooks/set-state-in-effect */
    setCurrentId(assetId);
    setData(null);
    setForm(null);
    setLoadError(null);
    setSaveError(null);
    setSavedNote(null);
    /* eslint-enable react-hooks/set-state-in-effect */
  }, [open, assetId]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    if (currentId === null) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setLoading(true);
      setPickerError(null);
      apiFetch<{ items: Asset[] }>('/assets?limit=200')
        .then((res) => {
          if (!cancelled) setAssets(res.items);
        })
        .catch((err: unknown) => {
          if (!cancelled) setPickerError(err instanceof ApiError ? err.message : 'Assets could not be loaded.');
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
      return () => {
        cancelled = true;
      };
    }
    setLoading(true);
    setLoadError(null);
    apiFetch<AssetRiskResponse>(`/assets/${encodeURIComponent(currentId)}/risk`)
      .then((res) => {
        if (cancelled) return;
        setData(res);
        setForm(formFromAsset(res.asset));
      })
      .catch((err: unknown) => {
        if (!cancelled) setLoadError(err instanceof ApiError ? err.message : 'Asset details could not be loaded.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, currentId, reloadKey]);

  const save = useCallback(async () => {
    if (!currentId || !form || !data) return;
    setSaving(true);
    setSaveError(null);
    setSavedNote(null);
    try {
      const res = await apiFetch<AssetUpdateResponse>(`/assets/${encodeURIComponent(currentId)}`, {
        method: 'PATCH',
        body: JSON.stringify({
          criticality: form.criticality,
          environment: form.environment.trim() === '' ? null : form.environment.trim(),
          owner: form.owner.trim() === '' ? null : form.owner.trim(),
          context: {
            internetExposed: form.internetExposed,
            privileged: form.privileged,
            businessImpact: form.businessImpact.trim() === '' ? null : form.businessImpact.trim(),
            notes: form.notes.trim() === '' ? null : form.notes.trim(),
          },
        }),
      });
      setData((prev) => (prev ? { ...prev, asset: res.asset, assessment: res.assessment, history: res.history } : prev));
      setForm(formFromAsset(res.asset));
      if (res.changed.length === 0) {
        setSavedNote('No fields changed. The stored asset was not modified.');
      } else if (res.riskRecalculated && res.assessment && res.previousAssessment && res.previousAssessment.score !== res.assessment.score) {
        setSavedNote(
          `Saved. Risk recalculated: ${res.previousAssessment.score} → ${res.assessment.score}. The previous assessment is kept in history.`,
        );
      } else if (res.riskRecalculated) {
        setSavedNote('Saved. Risk was recalculated; the score did not change.');
      } else {
        setSavedNote('Saved. Owner and environment do not change the risk score, so no recalculation was needed.');
      }
      onChanged?.(currentId, res.riskRecalculated);
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.message : 'The asset could not be updated.');
    } finally {
      setSaving(false);
    }
  }, [currentId, data, form, onChanged]);

  const prevScore = data?.assessment && typeof data.assessment.previousScore === 'number' ? data.assessment.previousScore : null;

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-h-[90vh] w-[calc(100vw-1.5rem)] max-w-3xl overflow-y-auto p-4 sm:p-6" data-testid="asset-context-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <SlidersHorizontal className="size-4 text-subtle" aria-hidden="true" />
            {currentId === null ? 'Asset context' : data ? `Asset context · ${data.asset.name}` : 'Asset context'}
          </DialogTitle>
          <DialogDescription>
            Criticality and context are persisted inputs to the transparent risk model. Editing them recalculates risk and keeps earlier
            assessments as history. Context changes priority only; findings from your scans and imports do not change.
          </DialogDescription>
        </DialogHeader>

        {currentId === null ? (
          pickerError ? (
            <ErrorState title="Assets could not be loaded" message={pickerError} onRetry={() => setReloadKey((k) => k + 1)} />
          ) : loading && !assets ? (
            <div className="flex items-center gap-2 py-6 text-[13px] text-muted-foreground">
              <Spinner /> Loading assets…
            </div>
          ) : !assets || assets.length === 0 ? (
            <EmptyState
              icon={<Building2 aria-hidden="true" />}
              title="No assets yet"
              description="Assets are created when a scan or access import completes, or can be added through the API."
            />
          ) : (
            <div className="flex flex-col gap-2">
              <p className="text-[12px] text-muted-foreground">Select an asset to view its risk history or edit its criticality and context.</p>
              <ul className="flex max-h-[50vh] flex-col gap-2 overflow-y-auto pr-1">
                {assets.map((asset) => (
                  <li key={asset.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSavedNote(null);
                        setCurrentId(asset.id);
                      }}
                      className="flex w-full items-center justify-between gap-3 rounded-lg border border-border bg-surface-2/40 px-3 py-2.5 text-left transition-colors hover:border-border-strong hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      data-testid="asset-pick"
                    >
                      <span className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate text-[13px] font-medium text-foreground">{asset.name}</span>
                        <span className="text-[11px] text-subtle">
                          {titleCase(asset.type)} · criticality {titleCase(asset.criticality)}
                          {asset.context?.internetExposed ? ' · internet exposed' : ''}
                          {asset.context?.privileged ? ' · privileged' : ''}
                        </span>
                      </span>
                      <span className="text-[11px] text-info">Open</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )
        ) : loadError ? (
          <ErrorState title="Asset details could not be loaded" message={loadError} onRetry={() => setReloadKey((k) => k + 1)} />
        ) : loading && !data ? (
          <div className="flex items-center gap-2 py-6 text-[13px] text-muted-foreground">
            <Spinner /> Loading asset risk view…
          </div>
        ) : data && form ? (
          <div className="flex flex-col gap-5">
            {!canEdit ? (
              <Alert variant="info" title="Read-only view">
                Your role is read-only. Ask an owner or analyst to change asset criticality or context.
              </Alert>
            ) : null}

            <div className="flex flex-wrap items-center gap-2 text-[11px] text-subtle">
              <span className="font-mono">{data.asset.id}</span>
              <span>·</span>
              <span>{titleCase(data.asset.type)}</span>
              <span>·</span>
              <span>{data.openFindings} open finding(s)</span>
              {currentId !== assetId ? (
                <Button variant="ghost" size="sm" className="ml-auto h-7" onClick={() => setCurrentId(null)}>
                  Choose another asset
                </Button>
              ) : null}
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex flex-col gap-1.5">
                <Label htmlFor="asset-criticality">Criticality</Label>
                <Select
                  id="asset-criticality"
                  value={form.criticality}
                  disabled={!canEdit || saving}
                  onChange={(event) => setForm({ ...form, criticality: event.target.value as AssetCriticality })}
                >
                  {CRITICALITIES.map((value) => (
                    <option key={value} value={value}>
                      {titleCase(value)}
                    </option>
                  ))}
                </Select>
                <span className="text-[11px] text-subtle">Multiplies finding scores: critical ×1.25, high ×1.15, medium ×1, low ×0.9.</span>
              </label>
              <label className="flex flex-col gap-1.5">
                <Label htmlFor="asset-environment">Environment</Label>
                <Input
                  id="asset-environment"
                  value={form.environment}
                  disabled={!canEdit || saving}
                  placeholder="production, staging…"
                  onChange={(event) => setForm({ ...form, environment: event.target.value })}
                />
                <span className="text-[11px] text-subtle">Descriptive only; environment does not change the score.</span>
              </label>
              <label className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="asset-owner">Owner</Label>
                <Input
                  id="asset-owner"
                  value={form.owner}
                  disabled={!canEdit || saving}
                  placeholder="Team or person responsible for remediation"
                  onChange={(event) => setForm({ ...form, owner: event.target.value })}
                />
              </label>
            </div>

            <fieldset className="flex flex-col gap-3 rounded-lg border border-border bg-surface-2/40 p-4">
              <legend className="px-1 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Persisted context</legend>
              <label className="flex items-start gap-2.5 text-[13px] text-foreground">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-[#e5484d]"
                  checked={form.internetExposed}
                  disabled={!canEdit || saving}
                  onChange={(event) => setForm({ ...form, internetExposed: event.target.checked })}
                />
                <span>
                  Internet exposed
                  <span className="block text-[12px] text-muted-foreground">The asset is reachable from the internet. Adds a ×1.15 finding multiplier.</span>
                </span>
              </label>
              <label className="flex items-start gap-2.5 text-[13px] text-foreground">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-[#e5484d]"
                  checked={form.privileged}
                  disabled={!canEdit || saving}
                  onChange={(event) => setForm({ ...form, privileged: event.target.checked })}
                />
                <span>
                  Privileged
                  <span className="block text-[12px] text-muted-foreground">The asset holds elevated access. Adds a ×1.15 finding multiplier.</span>
                </span>
              </label>
              <label className="flex flex-col gap-1.5">
                <Label htmlFor="asset-impact">Business impact</Label>
                <Input
                  id="asset-impact"
                  value={form.businessImpact}
                  disabled={!canEdit || saving}
                  maxLength={200}
                  placeholder="Short statement of what breaks if this asset is compromised"
                  onChange={(event) => setForm({ ...form, businessImpact: event.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1.5">
                <Label htmlFor="asset-notes">Notes</Label>
                <Textarea
                  id="asset-notes"
                  value={form.notes}
                  disabled={!canEdit || saving}
                  maxLength={1000}
                  placeholder="Analyst notes shown in the asset risk view"
                  onChange={(event) => setForm({ ...form, notes: event.target.value })}
                />
              </label>
            </fieldset>

            {saveError ? <Alert variant="danger" title="Asset was not updated">{saveError}</Alert> : null}
            {savedNote ? (
              <Alert variant="success" title="Asset context saved">
                {savedNote}
              </Alert>
            ) : null}

            {data.assessment ? (
              <RiskPanel assessment={data.assessment} previousScore={prevScore} title="Asset risk assessment" />
            ) : (
              <Alert variant="info" title="No assessment stored">
                This asset has no stored risk assessment yet.
              </Alert>
            )}

            {data.history.length > 0 ? (
              <div className="rounded-lg border border-border bg-card">
                <p className="border-b border-border px-4 py-2.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
                  Assessment history ({data.history.length})
                </p>
                <ul className="flex flex-col divide-y divide-border">
                  {data.history.slice(0, 8).map((entry) => (
                    <li key={entry.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-[12px]">
                      <span className="flex items-center gap-2">
                        <SeverityBadge severity={entry.severity} />
                        <span className="tabular font-mono text-foreground">{entry.score}</span>
                        <span className="text-muted-foreground">
                          {typeof entry.previousScore === 'number' ? `previous ${entry.previousScore}` : 'first assessment'}
                        </span>
                      </span>
                      <span className="text-[11px] text-subtle">
                        {formatDateTime(entry.calculatedAt)} · {entry.algorithmVersion}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {data.findings.length > 0 ? (
              <div className="rounded-lg border border-border bg-card">
                <p className="border-b border-border px-4 py-2.5 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">
                  Findings linked to this asset ({data.findings.length})
                </p>
                <ul className="flex flex-col divide-y divide-border">
                  {data.findings.slice(0, 6).map((finding) => (
                    <li key={finding.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-[12px]">
                      <span className="flex min-w-0 items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="truncate text-foreground">{finding.title}</span>
                      </span>
                      <span className="flex items-center gap-2">
                        <Badge variant="outline">{titleCase(finding.source.engine)}</Badge>
                        <span className="tabular font-mono text-foreground">{finding.assessment ? finding.assessment.score : '—'}</span>
                      </span>
                    </li>
                  ))}
                </ul>
                {data.findings.length > 6 ? (
                  <p className="border-t border-border px-4 py-2 text-[11px] text-subtle">Showing 6 of {data.findings.length} linked findings.</p>
                ) : null}
              </div>
            ) : null}

            <DialogFooter className={cn('border-t border-border pt-4')}>
              <Button variant="ghost" onClick={onClose}>
                Close
              </Button>
              {canEdit ? (
                <Button onClick={() => void save()} disabled={saving}>
                  {saving ? <Spinner /> : <Save aria-hidden="true" />}
                  {saving ? 'Saving…' : 'Save asset context'}
                </Button>
              ) : null}
            </DialogFooter>
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
