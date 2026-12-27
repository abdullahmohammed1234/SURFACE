import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowRight, FlaskConical, Plus, RotateCcw, Trash2 } from 'lucide-react';
import type { AttackmapPathsResponse, AttackmapRemediation } from '@/lib/api-types';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Select } from '@/components/ui/input';
import { LoadingState, Spinner } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { apiFetch, ApiError } from '@/lib/api';

interface FindingRow {
  id: string;
  title: string;
  status: string;
  severity: string;
  source: { engine: string };
}
interface AssetRow {
  id: string;
  name: string;
  type: string;
  context: { internetExposed: boolean };
}
interface StudioActionOption {
  action: string;
  targetId: string;
  label: string;
  group: string;
}
interface StudioRisk {
  algorithmVersion: string;
  before: { items: unknown[]; maxScore: number; totalScore: number };
  after: { items: unknown[]; maxScore: number; totalScore: number };
  removedFindings: Array<{ findingId: string; title: string; score: number }>;
  resolvedChains: Array<{ chainId: string; title: string }>;
  remainingChains: Array<{ chainId: string; title: string }>;
  changed: Array<{ subjectId: string; title: string; beforeScore: number; afterScore: number; delta: number; changedFactors: Array<{ code: string; label: string; beforeValue: number; afterValue: number; explanation: string }> }>;
  assetImpact: Array<{ assetId: string; name: string; beforeScore: number; afterScore: number; delta: number }>;
  remainingExposure: { openFindings: number; remainingChains: number };
  maxScoreDelta: number;
  totalScoreDelta: number;
  notes: string[];
}
interface StudioPaths {
  before: { paths: unknown[] };
  after: { paths: unknown[] };
  eliminated: Array<{ pathId: string; title: string; assessment: { score: number } }>;
  addedCount: number;
  scoreChanges: Array<{ pathId: string; title: string; beforeScore: number; afterScore: number; delta: number }>;
  unresolvedFindings: Array<{ findingId: string; title: string; engine: string; severity: string; reason: string }>;
  note: string;
}
interface StudioResponse {
  simulatedOnly: true;
  generatedAt: string;
  actions: Array<{ action: string; targetId: string; label: string; description: string }>;
  risk: StudioRisk | null;
  paths: StudioPaths | null;
  explanations: string[];
  notes: string[];
}
interface ScenarioAction {
  action: string;
  targetId: string;
  label: string;
}

const ACTION_LABEL: Record<string, string> = {
  remediate_finding: 'Remediate finding',
  fix_vulnerability: 'Fix vulnerability',
  remove_exposure: 'Remove internet exposure',
  isolate_service: 'Isolate service',
  remove_relationship: 'Remove imported relationship',
  restrict_assignment: 'Restrict role assignment',
};

export function WhatIfPage() {
  const [options, setOptions] = useState<StudioActionOption[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedOption, setSelectedOption] = useState('');
  const [scenario, setScenario] = useState<ScenarioAction[]>([]);
  const [result, setResult] = useState<StudioResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [findings, assets, paths] = await Promise.all([
        apiFetch<{ items: FindingRow[] }>('/findings?limit=500'),
        apiFetch<{ items: AssetRow[] }>('/assets?limit=200'),
        apiFetch<AttackmapPathsResponse>('/attackmap/paths').catch(() => null),
      ]);
      const list: StudioActionOption[] = [];
      const seen = new Set<string>();
      for (const f of findings.items) {
        if (!['open', 'triaged', 'in_remediation'].includes(f.status)) continue;
        const key = `remediate_finding|${f.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        list.push({ action: 'remediate_finding', targetId: f.id, label: `Remediate ${f.source.engine}: ${f.title}`, group: 'Findings' });
      }
      for (const a of assets.items) {
        if (!a.context?.internetExposed) continue;
        const key = `remove_exposure|${a.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        list.push({ action: 'remove_exposure', targetId: a.id, label: `Remove internet exposure from ${a.name}`, group: 'Asset context' });
      }
      const pathActions = new Map<string, AttackmapRemediation>();
      for (const path of paths?.paths ?? []) for (const rem of path.remediation) pathActions.set(`${rem.action}|${rem.targetId}`, rem);
      for (const rem of pathActions.values()) {
        const key = `${rem.action}|${rem.targetId}`;
        if (seen.has(key)) continue;
        seen.add(key);
        list.push({ action: rem.action, targetId: rem.targetId, label: rem.label, group: 'Infrastructure (ATTACKMAP)' });
      }
      setOptions(list);
      if (list.length > 0) setSelectedOption(`${list[0]!.action}|${list[0]!.targetId}`);
    } catch (error) {
      setLoadError(error instanceof ApiError ? error.message : 'Simulation targets could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Load supported targets once on mount.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  const groupedOptions = useMemo(() => {
    const map = new Map<string, StudioActionOption[]>();
    for (const opt of options) {
      const list = map.get(opt.group) ?? [];
      list.push(opt);
      map.set(opt.group, list);
    }
    return [...map.entries()];
  }, [options]);

  function addAction() {
    const chosen = options.find((o) => `${o.action}|${o.targetId}` === selectedOption);
    if (!chosen) return;
    if (scenario.some((a) => a.action === chosen.action && a.targetId === chosen.targetId)) return;
    setScenario((prev) => [...prev, { action: chosen.action, targetId: chosen.targetId, label: chosen.label }]);
    setResult(null);
    setRunError(null);
  }

  async function runSimulation() {
    if (scenario.length === 0) return;
    setRunning(true);
    setRunError(null);
    try {
      const res = await apiFetch<StudioResponse>('/what-if/studio', {
        method: 'POST',
        body: JSON.stringify({ actions: scenario.map(({ action, targetId }) => ({ action, targetId })) }),
      });
      setResult(res);
    } catch (error) {
      setRunError(error instanceof ApiError ? error.message : 'The simulation could not be run.');
      setResult(null);
    } finally {
      setRunning(false);
    }
  }

  if (loading) return <Card><LoadingState label="Loading simulation targets" rows={5} /></Card>;
  if (loadError) return <ErrorState title="What-If Studio is not available" message={loadError} onRetry={() => void load()} />;

  return (
    <div className="flex flex-col gap-6" data-testid="whatif-page">
      <ol className="grid gap-px border border-border bg-border sm:grid-cols-3" aria-label="What-If workflow">
        {[
          ['01', 'Current state', 'The workspace as stored today. Nothing on this page changes it.'],
          ['02', 'Proposed actions', 'Stack up to 20 supported remediation actions from findings, assets and modeled paths.'],
          ['03', 'Simulated outcome', 'Compare before and after risk, chains, assets and potential paths.'],
        ].map(([step, title, copy]) => (
          <li key={step} className="flex flex-col gap-1 bg-card px-4 py-3.5">
            <span className="flex items-baseline gap-2">
              <span className="figure-display text-xl leading-none text-primary">{step}</span>
              <span className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted-foreground">{title}</span>
            </span>
            <span className="text-[11px] leading-relaxed text-subtle">{copy}</span>
          </li>
        ))}
      </ol>

      <Alert variant="warning" title="Read-only simulation">
        Scenarios are session-scoped and never persisted. Running a simulation does not change findings, assets, relationships, evidence history or risk
        assessments, does not mark anything resolved and does not trigger ATTACKMAP reconciliation.
      </Alert>

      <section className="flex flex-col gap-3">
        <div className="flex items-baseline gap-2.5 border-b border-rule pb-2.5">
          <span aria-hidden="true" className="tabular font-mono text-[10px] font-medium text-primary">01–02</span>
          <h2 className="font-display text-2xl font-medium leading-tight">Scenario workspace</h2>
        </div>
        <p className="max-w-3xl text-[12px] leading-relaxed text-muted-foreground">
          Add one or more supported remediation actions, then compare the current state with the simulated state.
        </p>
        <Card className="flex flex-col gap-3 p-4">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
            <label className="flex min-w-0 flex-1 flex-col gap-1">
              <span className="text-[10px] uppercase tracking-[0.08em] text-subtle">Add remediation action</span>
              <Select aria-label="Add remediation action" value={selectedOption} onChange={(e) => setSelectedOption(e.target.value)} disabled={options.length === 0}>
                {options.length === 0 ? <option value="">No simulatable actions available</option> : null}
                {groupedOptions.map(([group, list]) => (
                  <optgroup key={group} label={group}>
                    {list.map((o) => <option key={`${o.action}|${o.targetId}`} value={`${o.action}|${o.targetId}`}>{o.label}</option>)}
                  </optgroup>
                ))}
              </Select>
            </label>
            <Button size="sm" variant="secondary" onClick={addAction} disabled={!selectedOption || scenario.length >= 20}>
              <Plus aria-hidden="true" />
              Add action
            </Button>
          </div>
          {scenario.length === 0 ? (
            <p className="border border-dashed border-border-strong px-3 py-4 text-center text-[12px] text-muted-foreground">
              No actions in this scenario. Choose a supported action above. Only changes the current risk and path models can represent are offered.
            </p>
          ) : (
            <ol className="flex flex-col divide-y divide-border border border-border" aria-label="Scenario actions">
              {scenario.map((a, index) => (
                <li key={`${a.action}|${a.targetId}`} className="flex items-start gap-3 px-3 py-2.5">
                  <span className="font-mono text-[11px] text-primary">{String(index + 1).padStart(2, '0')}</span>
                  <span className="min-w-0 flex-1">
                    <Badge variant="outline" className="mb-1 font-mono text-[10px]">{ACTION_LABEL[a.action] ?? a.action}</Badge>
                    <span className="block text-[12px] font-medium leading-snug text-foreground">{a.label}</span>
                    <span className="block truncate font-mono text-[10px] text-subtle">{a.targetId}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => { setScenario((prev) => prev.filter((_, i) => i !== index)); setResult(null); }}
                    aria-label={`Remove ${a.label}`}
                    className="flex size-8 shrink-0 items-center justify-center rounded border border-border-strong text-subtle hover:bg-surface-2 hover:text-foreground"
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ol>
          )}
          {runError ? <Alert variant="danger" title="Simulation failed">{runError}</Alert> : null}
          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={() => void runSimulation()} disabled={scenario.length === 0 || running}>
              {running ? <Spinner /> : <FlaskConical aria-hidden="true" />}
              Run simulation
            </Button>
            <Button
              variant="outline"
              onClick={() => { setScenario([]); setResult(null); setRunError(null); }}
              disabled={scenario.length === 0 || running}
            >
              <RotateCcw aria-hidden="true" />
              Reset scenario
            </Button>
            <span className="text-[11px] text-subtle">{scenario.length} / 20 action(s) · session-scoped only</span>
          </div>
        </Card>
      </section>

      {result ? (
        <section className="flex flex-col gap-4" data-testid="whatif-results">
          <div className="flex flex-wrap items-center gap-2 border-b border-rule pb-2.5">
            <span aria-hidden="true" className="tabular font-mono text-[10px] font-medium text-primary">03</span>
            <Badge variant="warning">Simulated result</Badge>
            <span className="font-mono text-[10px] text-subtle">generated {result.generatedAt} · no stored data changed</span>
          </div>

          <div className="grid gap-px border border-border bg-border sm:grid-cols-2 lg:grid-cols-4">
            <Figure label="Actions simulated" value={result.actions.length} />
            <Figure label="Findings + chains" value={result.risk ? `${result.risk.before.items.length} → ${result.risk.after.items.length}` : 'Not modeled for these actions'} />
            <Figure label="Total priority score" value={result.risk ? `${result.risk.before.totalScore} → ${result.risk.after.totalScore}` : 'Unchanged by model'} />
            <Figure label="Potential paths" value={result.paths ? `${result.paths.before.paths.length} → ${result.paths.after.paths.length}` : 'Not simulated'} />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card className="flex flex-col gap-3 p-4">
              <h3 className="font-display text-lg font-medium">What changed and why</h3>
              <ul className="flex list-disc flex-col gap-1.5 pl-4 text-[12px] leading-relaxed text-muted-foreground">
                {result.explanations.map((line, i) => <li key={`${i}-${line}`}>{line}</li>)}
              </ul>
              {result.risk && result.risk.changed.length > 0 ? (
                <div>
                  <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">Changed item factors</p>
                  <ul className="mt-1.5 flex flex-col gap-1.5">
                    {result.risk.changed.slice(0, 8).map((c) => (
                      <li key={c.subjectId} className="border border-border bg-surface-2 p-2.5 text-[12px]">
                        <span className="font-medium text-foreground">{c.title}</span>
                        <span className="ml-2 font-mono text-[10px] text-subtle">{c.beforeScore} → {c.afterScore} ({c.delta >= 0 ? '+' : ''}{c.delta})</span>
                        {c.changedFactors.length > 0 ? (
                          <ul className="mt-1 flex list-disc flex-col gap-0.5 pl-4 text-[11px] text-muted-foreground">
                            {c.changedFactors.slice(0, 4).map((f) => <li key={f.code}>{f.label}: {f.beforeValue} → {f.afterValue}. {f.explanation}</li>)}
                          </ul>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {result.paths ? <p className="text-[11px] leading-relaxed text-subtle">{result.paths.note}</p> : null}
            </Card>

            <div className="flex flex-col gap-4">
              {result.risk ? (
                <Card className="flex flex-col gap-3 p-4">
                  <h3 className="font-display text-lg font-medium">Risk and chain impact</h3>
                  <div>
                    <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">Findings removed from open priority ({result.risk.removedFindings.length})</p>
                    {result.risk.removedFindings.length === 0 ? <p className="mt-1 text-[12px] text-muted-foreground">None.</p> : (
                      <ul className="mt-1.5 flex flex-col gap-1">
                        {result.risk.removedFindings.slice(0, 8).map((f) => (
                          <li key={f.findingId} className="flex items-center justify-between gap-2 border border-border bg-surface-2 px-2.5 py-1.5 text-[12px]">
                            <span className="min-w-0 truncate text-foreground">{f.title}</span>
                            <span className="font-mono text-[10px] text-subtle">was {f.score}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div>
                    <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">Chains resolved ({result.risk.resolvedChains.length})</p>
                    {result.risk.resolvedChains.length === 0 ? <p className="mt-1 text-[12px] text-muted-foreground">None.</p> : (
                      <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-4 text-[12px] text-muted-foreground">
                        {result.risk.resolvedChains.map((c) => <li key={c.chainId}>{c.title}</li>)}
                      </ul>
                    )}
                  </div>
                  {result.risk.assetImpact.length > 0 ? (
                    <div>
                      <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">Affected assets</p>
                      <ul className="mt-1.5 flex flex-col gap-1">
                        {result.risk.assetImpact.slice(0, 8).map((a) => (
                          <li key={a.assetId} className="flex items-center justify-between gap-2 border border-border bg-surface-2 px-2.5 py-1.5 text-[12px]">
                            <span className="min-w-0 truncate text-foreground">{a.name}</span>
                            <span className="font-mono text-[10px] text-subtle">{a.beforeScore} → {a.afterScore} ({a.delta >= 0 ? '+' : ''}{a.delta})</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </Card>
              ) : (
                <Card className="p-4 text-[12px] leading-relaxed text-muted-foreground">The existing risk model does not recalculate finding priority for these actions. Only the modeled infrastructure/path impact is shown.</Card>
              )}

              {result.paths ? (
                <Card className="flex flex-col gap-3 p-4">
                  <h3 className="font-display text-lg font-medium">Potential attack-path impact</h3>
                  <p className="text-[12px] text-muted-foreground">
                    Before {result.paths.before.paths.length}, after {result.paths.after.paths.length}; {result.paths.eliminated.length} eliminated, {result.paths.addedCount} added. Potential paths are not confirmed attacks.
                  </p>
                  {result.paths.eliminated.length > 0 ? (
                    <ul className="flex flex-col gap-1">
                      {result.paths.eliminated.slice(0, 8).map((p) => (
                        <li key={p.pathId} className="flex items-center justify-between gap-2 border border-border bg-surface-2 px-2.5 py-1.5 text-[12px]">
                          <span className="min-w-0 truncate text-foreground">{p.title}</span>
                          <span className="font-mono text-[10px] text-success">eliminated · was {p.assessment.score}</span>
                        </li>
                      ))}
                    </ul>
                  ) : <p className="text-[12px] text-muted-foreground">No potential path would be eliminated.</p>}
                  {result.paths.scoreChanges.length > 0 ? (
                    <div>
                      <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">Path score changes</p>
                      <ul className="mt-1.5 flex flex-col gap-1">
                        {result.paths.scoreChanges.slice(0, 8).map((p) => (
                          <li key={p.pathId} className="flex items-center justify-between gap-2 text-[12px]">
                            <span className="min-w-0 truncate text-muted-foreground">{p.title}</span>
                            <span className="font-mono text-[10px] text-subtle">{p.beforeScore} → {p.afterScore} ({p.delta >= 0 ? '+' : ''}{p.delta})</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                  {result.paths.unresolvedFindings.length > 0 ? (
                    <div>
                      <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">Findings that remain unresolved</p>
                      <ul className="mt-1.5 flex flex-col gap-1 text-[12px] text-muted-foreground">
                        {result.paths.unresolvedFindings.slice(0, 8).map((f) => (
                          <li key={f.findingId} className="border border-border bg-surface-2 px-2.5 py-1.5">
                            <span className="text-foreground">{f.title}</span>
                            <span className="block text-[11px] text-subtle">{f.reason}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </Card>
              ) : null}
            </div>
          </div>

          <div className="border border-border bg-surface-2 p-4">
            <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-subtle">Simulation integrity notes</p>
            <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-4 text-[11px] leading-relaxed text-muted-foreground">
              {[...result.notes, ...(result.risk?.notes ?? [])].map((n, i) => <li key={`${i}-${n}`}>{n}</li>)}
            </ul>
          </div>
        </section>
      ) : (
        <EmptyState
          icon={<ArrowRight aria-hidden="true" />}
          title="No simulation run yet"
          description="Add at least one supported action and run the simulation to compare current and simulated risk, chains, assets and potential paths."
        />
      )}
    </div>
  );
}

function Figure({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="bg-card p-4">
      <p className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">{label}</p>
      <p className="tabular mt-1.5 font-mono text-xl font-medium leading-tight text-foreground">{value}</p>
    </div>
  );
}
