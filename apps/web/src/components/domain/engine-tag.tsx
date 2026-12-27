import { ENGINE_META, isEngineId } from '@/lib/engines';
import { cn } from '@/lib/utils';

/**
 * Compact engine label with the shared engine accent dot. Always prints the
 * engine name, so the color is never the only signal.
 */
export function EngineTag({ engine, className }: { engine: string; className?: string }) {
  const meta = isEngineId(engine) ? ENGINE_META[engine] : null;
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-sm border border-border bg-surface-2/70 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-muted-foreground',
        className,
      )}
    >
      <span className={cn('size-1.5 rounded-full', meta ? meta.solid : 'bg-subtle')} aria-hidden="true" />
      {meta ? meta.label : engine.toUpperCase()}
    </span>
  );
}
