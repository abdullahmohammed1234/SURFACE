import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

/**
 * Editorial section header: mono overline, display-serif title and optional
 * supporting copy or trailing action. Used instead of repeating the same
 * bordered card header on every page.
 */
export function SectionHeading({
  overline,
  title,
  description,
  action,
  id,
  className,
}: {
  overline: string;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  id?: string;
  className?: string;
}) {
  return (
    <div className={cn('flex flex-wrap items-end justify-between gap-3 border-b border-rule pb-3', className)}>
      <div className="min-w-0">
        <p className="section-overline">{overline}</p>
        <h2 id={id} className="mt-1.5 font-display text-2xl font-medium leading-tight text-foreground">
          {title}
        </h2>
        {description ? <p className="mt-1.5 max-w-3xl text-[12px] leading-relaxed text-muted-foreground sm:text-[13px]">{description}</p> : null}
      </div>
      {action ? <div className="flex shrink-0 flex-wrap items-center gap-2">{action}</div> : null}
    </div>
  );
}

/**
 * Inline statistic used in ruled strips (no card chrome). Figures can use the
 * display serif for hero-level numbers or mono for technical values.
 */
export function InlineStat({
  label,
  value,
  hint,
  tone = 'default',
  emphasis = false,
  className,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: 'default' | 'primary' | 'warning' | 'danger' | 'info' | 'success';
  emphasis?: boolean;
  className?: string;
}) {
  const toneClass: Record<string, string> = {
    default: 'text-foreground',
    primary: 'text-primary',
    warning: 'text-warning',
    danger: 'text-danger-text',
    info: 'text-info-text',
    success: 'text-success-text',
  };
  return (
    <div className={cn('min-w-0 bg-card px-4 py-3.5', className)}>
      <p className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-subtle">{label}</p>
      <p
        className={cn(
          'mt-1.5 leading-none',
          emphasis ? 'figure-display text-4xl sm:text-[42px]' : 'tabular font-mono text-2xl font-medium',
          toneClass[tone] ?? toneClass.default,
        )}
      >
        {value}
      </p>
      {hint ? <p className="mt-2 text-[11px] leading-relaxed text-muted-foreground">{hint}</p> : null}
    </div>
  );
}
