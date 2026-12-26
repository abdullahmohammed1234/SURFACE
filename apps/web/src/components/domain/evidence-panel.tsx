import { FileSearch, Fingerprint, Link2 } from 'lucide-react';
import type { Evidence } from '@surface/shared';
import { EmptyState } from '@/components/ui/states';
import { VerificationBadge } from '@/components/domain/status-indicator';
import { cn, formatDateTime, titleCase } from '@/lib/utils';
import { safeExternalUrl } from '@/lib/url';

export interface EvidencePanelProps {
  evidence: Evidence[];
  simulated?: boolean;
  className?: string;
}

/** Evidence panel: shows the provenance of each piece of evidence. */
export function EvidencePanel({ evidence, simulated = false, className }: EvidencePanelProps) {
  if (evidence.length === 0) {
    return (
      <EmptyState
        className={className}
        icon={<FileSearch aria-hidden="true" />}
        title="No evidence attached"
        description="This item has no evidence records. SURFACE does not treat unsupported claims as verified."
      />
    );
  }
  return (
    <div className={cn('flex flex-col gap-2', className)}>
      {simulated ? (
        <p className="text-[11px] font-semibold uppercase tracking-[0.08em] text-warning">Simulated fixture — not collected from a real source</p>
      ) : null}
      {evidence.map((item) => (
        <article key={item.id} className="rounded-lg border border-border bg-surface-2/50">
          <header className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
            <div className="flex min-w-0 items-center gap-2">
              <span className="font-mono text-[11px] text-subtle">{item.id}</span>
              <h4 className="truncate text-[13px] font-medium text-foreground">{item.title}</h4>
            </div>
            <div className="flex items-center gap-2">
              <span className="rounded border border-border px-1.5 py-0.5 text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                {titleCase(item.kind)}
              </span>
              <VerificationBadge status={item.verification} />
            </div>
          </header>
          <div className="flex flex-col gap-2 px-4 py-3">
            <p className="text-[13px] leading-relaxed text-muted-foreground">{item.summary}</p>
            <dl className="grid grid-cols-1 gap-x-6 gap-y-1.5 text-[11px] sm:grid-cols-2">
              <div className="flex items-center gap-1.5 text-subtle">
                <Link2 className="size-3 shrink-0" aria-hidden="true" />
                <dt className="shrink-0">Source:</dt>
                <dd className="truncate text-muted-foreground">
                  {safeExternalUrl(item.provenance.sourceUrl) ? (
                    <a
                      href={safeExternalUrl(item.provenance.sourceUrl) ?? undefined}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-info hover:underline"
                    >
                      {item.provenance.source}
                    </a>
                  ) : (
                    <>
                      {item.provenance.source}
                      {item.provenance.sourceUrl ? <span className="ml-1 text-subtle">(link omitted: not an http or https URL)</span> : null}
                    </>
                  )}
                  {item.provenance.sourceRecordId ? ` · ${item.provenance.sourceRecordId}` : ''}
                </dd>
              </div>
              <div className="flex items-center gap-1.5 text-subtle">
                <Fingerprint className="size-3 shrink-0" aria-hidden="true" />
                <dt className="shrink-0">SHA-256:</dt>
                <dd className="truncate font-mono text-muted-foreground" title={item.contentHash}>
                  {item.contentHash.slice(0, 16)}…
                </dd>
              </div>
              <div className="flex items-center gap-1.5 text-subtle sm:col-span-2">
                <dt className="shrink-0">Collected:</dt>
                <dd className="text-muted-foreground">{formatDateTime(item.collectedAt)}</dd>
              </div>
            </dl>
          </div>
        </article>
      ))}
    </div>
  );
}
