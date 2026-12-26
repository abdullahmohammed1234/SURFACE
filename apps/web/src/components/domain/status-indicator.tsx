import { BadgeCheck, CircleDashed, FlaskConical, HelpCircle, ShieldQuestion } from 'lucide-react';
import type { RemediationStatus, VerificationStatus } from '@surface/shared';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

/**
 * Verification indicator. Verified facts, inferred relationships and
 * hypothetical attack paths look different on purpose.
 */
const VERIFICATION_STYLE: Record<
  VerificationStatus,
  { label: string; hint: string; variant: 'success' | 'info' | 'warning' | 'secondary'; className?: string; Icon: typeof BadgeCheck }
> = {
  verified: {
    label: 'Verified',
    hint: 'Proven by direct evidence',
    variant: 'success',
    Icon: BadgeCheck,
  },
  inferred: {
    label: 'Inferred',
    hint: 'Derived from correlation; not directly observed',
    variant: 'info',
    Icon: FlaskConical,
  },
  hypothetical: {
    label: 'Hypothetical',
    hint: 'Modeled path with no observed exploitation',
    variant: 'warning',
    className: 'border-dashed',
    Icon: CircleDashed,
  },
  unverified: {
    label: 'Unverified',
    hint: 'Reported by a source but not yet checked',
    variant: 'secondary',
    Icon: ShieldQuestion,
  },
};

export function VerificationBadge({ status, className, showHint = false }: { status: VerificationStatus; className?: string; showHint?: boolean }) {
  const style = VERIFICATION_STYLE[status];
  const Icon = style.Icon;
  return (
    <Badge
      variant={style.variant}
      className={cn(style.className, className)}
      title={style.hint}
      data-verification={status}
    >
      {status === 'unverified' ? <HelpCircle className="size-3" aria-hidden="true" /> : <Icon aria-hidden="true" />}
      {style.label}
      {showHint ? <span className="normal-case tracking-normal opacity-75">· {style.hint}</span> : null}
    </Badge>
  );
}

const REMEDIATION_STYLE: Record<RemediationStatus, { label: string; dot: string }> = {
  open: { label: 'Open', dot: 'bg-danger' },
  triaged: { label: 'Triaged', dot: 'bg-warning' },
  in_remediation: { label: 'In remediation', dot: 'bg-info' },
  resolved: { label: 'Resolved', dot: 'bg-success' },
  accepted_risk: { label: 'Accepted risk', dot: 'bg-subtle' },
  false_positive: { label: 'False positive', dot: 'bg-subtle' },
};

export function StatusIndicator({ status, className }: { status: RemediationStatus; className?: string }) {
  const style = REMEDIATION_STYLE[status];
  return (
    <span className={cn('inline-flex items-center gap-1.5 text-xs text-muted-foreground', className)} data-status={status}>
      <span className={cn('size-1.5 rounded-full', style.dot)} aria-hidden="true" />
      {style.label}
    </span>
  );
}

export type Tone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

const SCAN_STATUS_STYLE: Record<string, { label: string; tone: Tone }> = {
  queued: { label: 'Queued', tone: 'neutral' },
  running: { label: 'Running', tone: 'info' },
  completed: { label: 'Completed', tone: 'success' },
  partial: { label: 'Completed with gaps', tone: 'warning' },
  failed: { label: 'Failed', tone: 'danger' },
  cancelled: { label: 'Cancelled', tone: 'neutral' },
};

/** Scan run status badge. "partial" is shown as a warning, never as success. */
export function ScanStatusBadge({ status, className }: { status: string; className?: string }) {
  const style = SCAN_STATUS_STYLE[status] ?? { label: status, tone: 'neutral' as Tone };
  const toneClass: Record<Tone, string> = {
    neutral: 'border-border-strong bg-surface-2 text-muted-foreground',
    success: 'border-success/35 bg-success-soft text-[#6fe3ab]',
    warning: 'border-warning/35 bg-warning-soft text-[#ffc56b]',
    danger: 'border-danger/35 bg-danger-soft text-[#ff8a8e]',
    info: 'border-info/35 bg-info-soft text-[#7fdcf0]',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-[0.06em] whitespace-nowrap',
        toneClass[style.tone],
        className,
      )}
      data-scan-status={status}
    >
      <span className={cn('size-1.5 rounded-full', TONE_DOT[style.tone])} aria-hidden="true" />
      {style.label}
    </span>
  );
}

const TONE_DOT: Record<Tone, string> = {
  neutral: 'bg-subtle',
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-danger',
  info: 'bg-info',
};

/** Generic dot + label indicator, for example live API status. */
export function ToneIndicator({ tone, label, className }: { tone: Tone; label: string; className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5 text-xs text-muted-foreground', className)}>
      <span className={cn('relative flex size-2', tone === 'success' ? '' : '')} aria-hidden="true">
        <span className={cn('absolute inline-flex size-2 rounded-full opacity-40', TONE_DOT[tone], tone === 'success' && 'animate-ping')} />
        <span className={cn('relative inline-flex size-2 rounded-full', TONE_DOT[tone])} />
      </span>
      {label}
    </span>
  );
}
