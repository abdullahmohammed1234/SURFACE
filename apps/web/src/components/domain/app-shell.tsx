import type { ReactNode } from 'react';
import {
  ChevronDown,
  FileText,
  FlaskConical,
  GitBranch,
  KeyRound,
  Layers,
  LogOut,
  Network,
  Palette,
  ScanSearch,
  ShieldAlert,
  SquareTerminal,
  Wrench,
} from 'lucide-react';
import { cn, titleCase } from '@/lib/utils';
import { ToneIndicator } from '@/components/domain/status-indicator';
import type { Tone } from '@/components/domain/status-indicator';

export type PageId =
  | 'overview'
  | 'vulntrace'
  | 'privilege'
  | 'attackmap'
  | 'ghostprint'
  | 'exposure'
  | 'narratives'
  | 'remediation'
  | 'whatif'
  | 'graph'
  | 'reports'
  | 'design';

const NAV_ITEMS: Array<{ id: PageId; label: string; short: string; description: string; group: 'command' | 'engines' | 'intelligence' | 'remediate' | 'tools'; Icon: typeof SquareTerminal }> = [
  { id: 'overview', label: 'Command Center', short: 'Command', description: 'What is exposed, what matters most and what to do next across all four engines', group: 'command', Icon: SquareTerminal },
  { id: 'vulntrace', label: 'VULNTRACE', short: 'VULNTRACE', description: 'Software supply-chain vulnerability intelligence from uploaded npm manifests', group: 'engines', Icon: Layers },
  { id: 'privilege', label: 'PRIVILEGE', short: 'PRIVILEGE', description: 'Identity, role and permission risk from authorized access snapshots', group: 'engines', Icon: KeyRound },
  { id: 'attackmap', label: 'ATTACKMAP', short: 'ATTACKMAP', description: 'Infrastructure relationships and bounded potential attack paths', group: 'engines', Icon: GitBranch },
  { id: 'ghostprint', label: 'GHOSTPRINT', short: 'GHOSTPRINT', description: 'Organizational digital exposure from authorized observations', group: 'engines', Icon: ScanSearch },
  { id: 'exposure', label: 'Exposure Center', short: 'Exposures', description: 'Unified ranked exposures across engines, risk details and chains', group: 'intelligence', Icon: ShieldAlert },
  { id: 'graph', label: 'Intelligence Graph', short: 'Graph', description: 'Evidence-backed entities and relationships across engines', group: 'intelligence', Icon: Network },
  { id: 'narratives', label: 'Exposure Narratives', short: 'Narratives', description: 'Deterministic, evidence-backed cross-engine correlations', group: 'intelligence', Icon: FileText },
  { id: 'remediation', label: 'Remediation', short: 'Remediation', description: 'Unified remediation queue, notes and audit history', group: 'remediate', Icon: Wrench },
  { id: 'whatif', label: 'What-If Studio', short: 'What-If', description: 'Read-only multi-action remediation simulation', group: 'remediate', Icon: FlaskConical },
  { id: 'reports', label: 'Reports', short: 'Reports', description: 'Executive exposure report with coverage, provenance and limitations', group: 'tools', Icon: FileText },
  { id: 'design', label: 'Design system', short: 'Design', description: 'SURFACE visual language and reusable components', group: 'tools', Icon: Palette },
];

export interface AppShellUser {
  displayName: string;
  email: string;
  organizationName: string;
  role: string;
}

export interface AppShellProps {
  page: PageId;
  onNavigate: (page: PageId) => void;
  apiStatus: { label: string; tone: Tone };
  user?: AppShellUser | null;
  onSignOut?: () => void;
  children: ReactNode;
}

export function AppShell({ page, onNavigate, apiStatus, user, onSignOut, children }: AppShellProps) {
  const current = NAV_ITEMS.find((item) => item.id === page) ?? NAV_ITEMS[0]!;
  const groups: Array<{ id: string; label: string }> = [
    { id: 'command', label: 'Command' },
    { id: 'engines', label: 'Engines' },
    { id: 'intelligence', label: 'Intelligence' },
    { id: 'remediate', label: 'Remediate' },
    { id: 'tools', label: 'Tools' },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <header className="sticky top-0 z-30 border-b border-border bg-background/95 backdrop-blur-sm no-print">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-3 px-4 lg:px-8">
          <button type="button" onClick={() => onNavigate('overview')} className="flex shrink-0 items-center gap-2.5" aria-label="SURFACE Command Center">
            <span className="flex size-8 items-center justify-center border border-primary/70 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
            <span className="font-mono text-sm font-semibold tracking-[0.2em]">SURFACE</span>
          </button>

          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <ToneIndicator tone={apiStatus.tone} label={apiStatus.label} />
            {user ? (
              <details className="group relative">
                <summary className="flex min-h-9 cursor-pointer list-none items-center gap-2 rounded-md border border-border-strong bg-surface-2 px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-surface-3">
                  <span className="max-w-[110px] truncate font-medium text-foreground sm:max-w-[160px]">{user.organizationName}</span>
                  <ChevronDown className="size-3.5 text-subtle transition-transform group-open:rotate-180" aria-hidden="true" />
                </summary>
                <div className="absolute right-0 top-[calc(100%+6px)] z-40 w-64 border border-border-strong bg-card p-3 shadow-panel">
                  <p className="truncate text-[13px] font-medium text-foreground">{user.displayName}</p>
                  <p className="truncate text-[11px] text-muted-foreground">{user.email}</p>
                  <p className="mt-2 border-t border-border pt-2 text-[11px] text-subtle">
                    {user.organizationName} · {titleCase(user.role)}
                  </p>
                  {onSignOut ? (
                    <button
                      type="button"
                      onClick={onSignOut}
                      className="mt-3 flex w-full items-center gap-2 rounded border border-border-strong px-2.5 py-2 text-left text-xs text-foreground hover:bg-surface-2"
                    >
                      <LogOut className="size-3.5" aria-hidden="true" />
                      Sign out
                    </button>
                  ) : null}
                </div>
              </details>
            ) : null}
          </div>
        </div>

        <nav aria-label="Primary" className="hidden border-t border-border/70 md:block">
          <div className="scrollbar-thin mx-auto flex max-w-[1440px] items-center gap-1 overflow-x-auto px-3 py-1.5 lg:px-7">
            {groups.map((group) => (
              <div key={group.id} className="flex shrink-0 items-center gap-0.5 border-r border-border/70 pr-1.5 last:border-r-0">
                {NAV_ITEMS.filter((item) => item.group === group.id).map(({ id, label, short, Icon }) => {
                  const active = id === page;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => onNavigate(id)}
                      aria-label={label}
                      aria-current={active ? 'page' : undefined}
                      title={label}
                      className={cn(
                        'flex min-h-8 shrink-0 items-center gap-1.5 rounded px-2 py-1.5 text-[12px] font-medium transition-colors',
                        active ? 'bg-primary/12 text-primary' : 'text-muted-foreground hover:bg-surface-2 hover:text-foreground',
                      )}
                    >
                      <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                      <span className="hidden 2xl:inline">{label}</span>
                      <span className="2xl:hidden">{short}</span>
                    </button>
                  );
                })}
              </div>
            ))}
          </div>
        </nav>
        <nav aria-label="Primary mobile" className="border-t border-border/70 md:hidden">
          <div className="scrollbar-thin flex items-center gap-0.5 overflow-x-auto px-2 py-1.5">
            {NAV_ITEMS.map(({ id, label, short, Icon }) => {
              const active = id === page;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => onNavigate(id)}
                  aria-label={label}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'flex min-h-10 shrink-0 items-center gap-1.5 rounded px-2.5 py-2 text-[12px] font-medium transition-colors',
                    active ? 'bg-primary/12 text-primary' : 'text-muted-foreground hover:bg-surface-2 hover:text-foreground',
                  )}
                >
                  <Icon className="size-4 shrink-0" aria-hidden="true" />
                  <span>{short}</span>
                </button>
              );
            })}
          </div>
        </nav>
      </header>

      <div className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col px-4 pb-12 pt-5 lg:px-8 lg:pt-7">
        <div className="mb-5 flex flex-wrap items-end justify-between gap-2 border-b border-border pb-4">
          <div className="flex min-w-0 flex-col gap-1">
            <h1 className="font-display text-2xl font-medium leading-tight text-foreground sm:text-3xl">{current.label}</h1>
            <p className="max-w-3xl text-[12px] leading-relaxed text-muted-foreground sm:text-[13px]">{current.description}</p>
          </div>
          <span className="hidden items-center gap-2 font-mono text-[10px] uppercase tracking-[0.12em] text-subtle md:inline-flex">
            <span className="size-1.5 rounded-full bg-primary" aria-hidden="true" />
            Unified Attack Surface Intelligence
          </span>
        </div>
        <main className="scrollbar-thin min-w-0 flex-1 overflow-x-hidden">{children}</main>
      </div>
    </div>
  );
}
