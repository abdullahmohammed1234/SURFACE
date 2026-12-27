import type { ReactNode } from 'react';
import { GitBranch, KeyRound, Layers, ScanSearch } from 'lucide-react';
import { ENGINE_META, isEngineId } from '@/lib/engines';
import type { EngineId } from '@/lib/engines';
import { cn } from '@/lib/utils';

const ENGINE_ICON: Record<EngineId, typeof Layers> = {
  vulntrace: Layers,
  privilege: KeyRound,
  attackmap: GitBranch,
  ghostprint: ScanSearch,
};

/**
 * Editorial masthead shared by the four engine workspaces. It states what the
 * engine reads, what its evidence means, and carries the engine's accent rule.
 */
export function EngineMasthead({
  engine,
  description,
  meta,
  action,
  children,
}: {
  engine: string;
  description: ReactNode;
  meta?: ReactNode;
  action?: ReactNode;
  children?: ReactNode;
}) {
  const id: EngineId = isEngineId(engine) ? engine : 'vulntrace';
  const info = ENGINE_META[id];
  const Icon = ENGINE_ICON[id];
  return (
    <section className={cn('relative overflow-hidden border border-border bg-card shadow-panel', 'surface-gradient')} aria-label={`${info.label} overview`}>
      <span className={cn('absolute inset-y-0 left-0 w-[3px]', info.solid)} aria-hidden="true" />
      <div className="flex flex-col gap-4 p-5 pl-6 sm:p-6 sm:pl-7">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex min-w-0 flex-col gap-2">
            <span className={cn('inline-flex items-center gap-2 font-mono text-[10px] font-medium uppercase tracking-[0.18em]', info.text)}>
              <Icon className="size-3.5" aria-hidden="true" />
              Engine {info.number} · {info.domain}
            </span>
            <h2 className="max-w-2xl text-balance font-display text-2xl font-medium leading-tight text-foreground sm:text-[28px]">
              {info.tagline}
            </h2>
            <p className="max-w-3xl text-[13px] leading-relaxed text-muted-foreground">{description}</p>
          </div>
          {action ? <div className="flex shrink-0 items-center gap-2">{action}</div> : null}
        </div>
        {meta ? <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-border pt-3 text-[11px] text-subtle">{meta}</div> : null}
        {children}
        <p className="flex items-start gap-2 text-[11px] leading-relaxed text-subtle">
          <span className={cn('mt-1.5 size-1.5 shrink-0 rounded-full', info.solid)} aria-hidden="true" />
          <span>
            <span className="font-medium text-muted-foreground">Evidence model:</span> {info.evidence}
          </span>
        </p>
      </div>
    </section>
  );
}
