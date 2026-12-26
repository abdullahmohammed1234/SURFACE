import { cn } from '@/lib/utils';
import { formatPercent } from '@/lib/utils';

/** Confidence meter. Confidence is separate from severity and never colored as danger. */
export function ConfidenceMeter({ value, className, compact = false }: { value: number; className?: string; compact?: boolean }) {
  const clamped = Math.min(1, Math.max(0, value));
  return (
    <div className={cn('flex items-center gap-2', className)} title={`Confidence ${formatPercent(clamped)}`}>
      <div className="h-1 w-16 overflow-hidden rounded-full bg-surface-3" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(clamped * 100)} aria-label="Confidence">
        <div className="h-full rounded-full bg-info/80" style={{ width: `${clamped * 100}%` }} />
      </div>
      <span className="tabular font-mono text-[11px] text-muted-foreground">{formatPercent(clamped)}</span>
      {compact ? null : <span className="text-[11px] text-subtle">confidence</span>}
    </div>
  );
}
