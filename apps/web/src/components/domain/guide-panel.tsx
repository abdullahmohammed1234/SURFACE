import { ArrowUpRight, Compass } from 'lucide-react';
import type { PageId } from '@/components/domain/app-shell';

const STOPS: Array<{ page: PageId; step: string; title: string; detail: string; cue: string }> = [
  { page: 'vulntrace', step: '01', title: 'Vulnerable dependency', detail: 'Find a package, its advisory, the fix version and the lockfile evidence.', cue: 'Vulnerability finding' },
  { page: 'privilege', step: '02', title: 'Risky access', detail: 'See which role grants a risky permission and which identity holds it.', cue: 'Access configuration' },
  { page: 'attackmap', step: '03', title: 'Modeled path', detail: 'Follow an internet-exposed service to a privileged identity or finding.', cue: 'Potential path' },
  { page: 'ghostprint', step: '04', title: 'Digital exposure', detail: 'Review an authorized observation with masked values and its inferred finding.', cue: 'Exposure observation' },
  { page: 'narratives', step: '05', title: 'Cross-engine story', detail: 'Read a deterministic correlation built only from stored shared entities.', cue: 'Exposure narrative' },
  { page: 'whatif', step: '06', title: 'What-if scenario', detail: 'Add remediation actions and compare simulated risk without changing data.', cue: 'Read-only simulation' },
];

/**
 * Compact, contextual investigation path shown on the Command Center once a
 * workspace has data. It never forces a tour and never calls extra APIs; each
 * stop simply opens the workspace where the evidence lives.
 */
export function GuidedInvestigation({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  return (
    <section aria-labelledby="guide-heading" className="border border-border bg-card/60">
      <div className="flex flex-wrap items-end justify-between gap-2 border-b border-rule px-4 py-3.5 sm:px-5">
        <div>
          <p className="section-overline flex items-center gap-1.5">
            <Compass className="size-3.5" aria-hidden="true" />
            Guided investigation
          </p>
          <h2 id="guide-heading" className="mt-1 font-display text-xl font-medium leading-snug text-foreground">
            Six stops through your stored evidence
          </h2>
        </div>
        <p className="max-w-sm text-[11px] leading-relaxed text-subtle">
          Open each stop in any order. Every view reads the same organization-scoped data you already imported.
        </p>
      </div>
      <ol className="grid sm:grid-cols-2 xl:grid-cols-3">
        {STOPS.map((stop) => (
          <li key={stop.page} className="border-b border-rule last:border-b-0 sm:border-r sm:[&:nth-child(2n)]:border-r-0 xl:[&:nth-child(2n)]:border-r xl:[&:nth-child(3n)]:border-r-0 xl:[&:nth-child(n+4)]:border-b-0">
            <button
              type="button"
              onClick={() => onNavigate(stop.page)}
              className="group flex h-full w-full flex-col gap-1.5 p-4 text-left transition-colors hover:bg-surface-2/70 sm:px-5"
              aria-label={`Guided stop: ${stop.title} — ${stop.page === 'whatif' ? 'What-If Studio' : stop.page === 'narratives' ? 'Exposure Narratives' : stop.page === 'vulntrace' ? 'VULNTRACE' : stop.page === 'privilege' ? 'PRIVILEGE' : stop.page === 'attackmap' ? 'ATTACKMAP' : 'GHOSTPRINT'}`}
            >
              <span className="flex items-center justify-between gap-2">
                <span className="flex items-baseline gap-2">
                  <span className="font-mono text-[10px] font-medium text-primary">{stop.step}</span>
                  <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-subtle">{stop.cue}</span>
                </span>
                <ArrowUpRight className="size-3.5 text-subtle transition-transform group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-primary" aria-hidden="true" />
              </span>
              <span className="font-display text-[17px] font-medium leading-snug text-foreground">{stop.title}</span>
              <span className="text-[12px] leading-relaxed text-muted-foreground">{stop.detail}</span>
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}
