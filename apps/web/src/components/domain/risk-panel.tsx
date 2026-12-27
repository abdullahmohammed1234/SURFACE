import { buildRiskBreakdown } from '@surface/shared';
import type { RiskAssessment } from '@surface/shared';
import { Card } from '@/components/ui/card';
import { ConfidenceMeter } from '@/components/domain/confidence-meter';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { VerificationBadge } from '@/components/domain/status-indicator';
import { cn } from '@/lib/utils';

export interface RiskPanelProps {
  assessment: Pick<RiskAssessment, 'score' | 'severity' | 'confidence' | 'factors' | 'explanation' | 'algorithmVersion' | 'verification'> & {
    /** Required for the calculation breakdown. Simulated fixtures may omit it. */
    subject?: RiskAssessment['subject'];
  };
  /** Score of the assessment before the latest recalculation, when known. */
  previousScore?: number | null;
  title?: string;
  className?: string;
}

const STEP_SYMBOL: Record<string, string> = {
  add: '+',
  multiply: '×',
  cap: 'cap',
  info: 'i',
};

/**
 * Explainable risk score: the score, the band, every factor, and the exact
 * step-by-step calculation. The score estimates remediation priority; it is
 * not a probability of compromise.
 */
export function RiskPanel({ assessment, previousScore, title = 'Risk assessment', className }: RiskPanelProps) {
  const breakdown = assessment.subject ? buildRiskBreakdown({ ...assessment, subject: assessment.subject }) : null;
  const hasPrevious = typeof previousScore === 'number';
  const delta = hasPrevious ? assessment.score - previousScore : 0;

  return (
    <Card className={cn('overflow-hidden', className)}>
      <div className="surface-gradient flex flex-wrap items-start justify-between gap-4 border-b border-border px-5 py-4">
        <div className="flex flex-col gap-1.5">
          <p className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">{title}</p>
          <div className="flex flex-wrap items-baseline gap-2">
            <span className="tabular font-mono text-3xl font-semibold leading-none text-foreground">{assessment.score}</span>
            <span className="text-xs text-subtle">/ 100</span>
            {hasPrevious ? (
              <span
                className={cn(
                  'tabular rounded border px-1.5 py-0.5 font-mono text-[10px]',
                  delta === 0
                    ? 'border-border bg-surface-2 text-muted-foreground'
                    : delta > 0
                      ? 'border-danger/35 bg-danger-soft text-danger-text'
                      : 'border-success/35 bg-success-soft text-success-text',
                )}
                title="Comparison with the previous stored assessment for this subject"
              >
                previous {previousScore} · {delta > 0 ? '+' : ''}
                {delta}
              </span>
            ) : null}
          </div>
          <p className="text-[13px] leading-relaxed text-muted-foreground">{assessment.explanation}</p>
        </div>
        <div className="flex flex-col items-end gap-2">
          <SeverityBadge severity={assessment.severity} />
          <VerificationBadge status={assessment.verification} />
          <ConfidenceMeter value={assessment.confidence} compact />
        </div>
      </div>
      <div className="px-5 py-4">
        <p className="mb-2 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Factors</p>
        <ul className="flex flex-col divide-y divide-border">
          {assessment.factors.map((factor) => (
            <li key={factor.code} className="flex items-start justify-between gap-4 py-2.5 text-[13px]">
              <div className="flex min-w-0 flex-col gap-0.5">
                <span className="font-medium text-foreground">{factor.label}</span>
                <span className="leading-relaxed text-muted-foreground">{factor.explanation}</span>
              </div>
              <span
                className={cn(
                  'tabular shrink-0 rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px]',
                  factor.kind === 'multiplicative' ? 'text-info' : factor.value < 0 ? 'text-severity-high' : 'text-muted-foreground',
                )}
              >
                {factor.kind === 'multiplicative' ? `×${factor.value}` : factor.kind === 'cap' ? 'cap' : factor.value > 0 ? `+${factor.value}` : factor.value}
              </span>
            </li>
          ))}
        </ul>

        {breakdown ? (
        <div className="mt-4 rounded-md border border-border bg-surface-2/40">
          <p className="border-b border-border px-3 py-2 text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Calculation breakdown</p>
          <ol className="flex flex-col divide-y divide-border/70">
            {breakdown.steps.map((step, index) => (
              <li key={`${step.code}-${index}`} className="flex items-start justify-between gap-3 px-3 py-2 text-[12px]">
                <div className="flex min-w-0 items-start gap-2.5">
                  <span
                    className={cn(
                      'tabular mt-px inline-flex h-5 min-w-7 shrink-0 items-center justify-center rounded border px-1 font-mono text-[10px]',
                      step.operation === 'add' && step.value < 0
                        ? 'border-warning/35 bg-warning-soft text-warning-text'
                        : step.operation === 'multiply'
                          ? 'border-info/35 bg-info-soft text-info-text'
                          : 'border-border bg-surface-3 text-muted-foreground',
                    )}
                    title={STEP_SYMBOL[step.operation]}
                  >
                    {step.operation === 'cap' ? 'min(100)' : `${STEP_SYMBOL[step.operation] ?? ''}${step.operation === 'info' ? '' : step.value}`}
                  </span>
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-foreground">{step.label}</span>
                    <span className="leading-relaxed text-muted-foreground">{step.explanation}</span>
                  </div>
                </div>
                <span className="tabular shrink-0 font-mono text-[11px] text-muted-foreground">
                  {step.runningTotal === null ? '—' : step.runningTotal}
                </span>
              </li>
            ))}
          </ol>
          <p className="border-t border-border px-3 py-2 text-[12px] leading-relaxed text-muted-foreground">{breakdown.note}</p>
        </div>
        ) : null}
        <p className="mt-3 font-mono text-[10px] uppercase tracking-[0.08em] text-subtle">Deterministic heuristic · {assessment.algorithmVersion}</p>
      </div>
    </Card>
  );
}
