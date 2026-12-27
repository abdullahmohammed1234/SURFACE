import { CircleAlert, Info, OctagonAlert, ShieldAlert, TriangleAlert } from 'lucide-react';
import type { Severity } from '@surface/shared';
import { cn } from '@/lib/utils';

const SEVERITY_STYLE: Record<Severity, { label: string; className: string; Icon: typeof Info }> = {
  critical: { label: 'Critical', className: 'border-danger/50 bg-danger/15 text-danger-text', Icon: OctagonAlert },
  high: { label: 'High', className: 'border-severity-high/50 bg-severity-high/12 text-severity-high', Icon: ShieldAlert },
  medium: { label: 'Medium', className: 'border-warning/40 bg-warning-soft text-warning-text', Icon: TriangleAlert },
  low: { label: 'Low', className: 'border-info/40 bg-info-soft text-info-text', Icon: CircleAlert },
  info: { label: 'Info', className: 'border-border-strong bg-surface-2 text-muted-foreground', Icon: Info },
};

export interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
  /** Optional score shown after the label, for example `82`. */
  score?: number;
}

/** Severity indicator. Color is always paired with a label and icon. */
export function SeverityBadge({ severity, className, score }: SeverityBadgeProps) {
  const style = SEVERITY_STYLE[severity];
  const Icon = style.Icon;
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.08em]',
        style.className,
        className,
      )}
      data-severity={severity}
    >
      <Icon className="size-3" aria-hidden="true" />
      {style.label}
      {typeof score === 'number' ? <span className="tabular font-mono text-[10px] opacity-85">{score}</span> : null}
    </span>
  );
}

export function severityAccent(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return 'before:bg-danger';
    case 'high':
      return 'before:bg-severity-high';
    case 'medium':
      return 'before:bg-warning';
    case 'low':
      return 'before:bg-info';
    case 'info':
      return 'before:bg-subtle';
  }
}
