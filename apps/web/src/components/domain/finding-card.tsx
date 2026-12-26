import { motion } from 'framer-motion';
import { Boxes, Clock, Cpu, Tag } from 'lucide-react';
import type { Finding } from '@surface/shared';
import { Card } from '@/components/ui/card';
import { ConfidenceMeter } from '@/components/domain/confidence-meter';
import { SeverityBadge, severityAccent } from '@/components/domain/severity-badge';
import { StatusIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { ENGINE_NAMES } from '@surface/shared';
import { cn, formatDateTime, titleCase } from '@/lib/utils';

export interface FindingCardProps {
  finding: Finding;
  /** Priority score from the prioritization engine, when available. */
  score?: number;
  /** True when this card shows demo fixture data, not a real finding. */
  simulated?: boolean;
  onSelect?: (finding: Finding) => void;
  className?: string;
}

export function FindingCard({ finding, score, simulated = false, onSelect, className }: FindingCardProps) {
  const interactive = Boolean(onSelect);
  return (
    <motion.div whileHover={interactive ? { y: -1 } : undefined} transition={{ duration: 0.15 }} className={className}>
      <Card
        role={interactive ? 'button' : undefined}
        tabIndex={interactive ? 0 : undefined}
        onClick={onSelect ? () => onSelect(finding) : undefined}
        onKeyDown={
          onSelect
            ? (event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  onSelect(finding);
                }
              }
            : undefined
        }
        className={cn(
          'relative overflow-hidden pl-1 transition-colors',
          'before:absolute before:inset-y-0 before:left-0 before:w-[3px]',
          severityAccent(finding.severity),
          interactive && 'cursor-pointer hover:border-border-strong',
        )}
      >
        <div className="flex flex-col gap-3 p-4 pl-5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex min-w-0 flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={finding.severity} />
                {typeof score === 'number' ? (
                  <span
                    className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-border-strong bg-surface-2 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-muted-foreground"
                    title="Explainable risk priority score (0–100). Risk priority is separate from advisory severity."
                  >
                    Risk <span className="tabular font-mono text-foreground">{score}</span>
                  </span>
                ) : null}
                <VerificationBadge status={finding.verification} />
                {simulated ? (
                  <span className="rounded-md border border-dashed border-warning/50 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-warning">
                    Simulated
                  </span>
                ) : null}
                <span className="text-[11px] uppercase tracking-[0.08em] text-subtle">{titleCase(finding.category)}</span>
              </div>
              <h3 className="mt-1 text-[15px] font-semibold leading-snug tracking-[-0.01em] text-foreground">{finding.title}</h3>
            </div>
            <StatusIndicator status={finding.status} />
          </div>

          <p className="line-clamp-2 text-[13px] leading-relaxed text-muted-foreground">{finding.description}</p>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-border pt-3 text-[11px] text-subtle">
            <span className="inline-flex items-center gap-1.5">
              <Cpu className="size-3" aria-hidden="true" />
              {ENGINE_NAMES[finding.source.engine]} · {finding.source.source}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Boxes className="size-3" aria-hidden="true" />
              {finding.affectedEntities.map((e) => e.label ?? e.id).join(', ') || 'No entities'}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Tag className="size-3" aria-hidden="true" />
              {finding.evidenceIds.length} evidence
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Clock className="size-3" aria-hidden="true" />
              {formatDateTime(finding.detectedAt)}
            </span>
            <ConfidenceMeter value={finding.confidence} className="ml-auto" compact />
          </div>
        </div>
      </Card>
    </motion.div>
  );
}
