import { useEffect, useRef } from 'react';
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
  | 'reports';

type GroupId = 'workspace' | 'engines' | 'intelligence' | 'action' | 'reporting';

const GROUPS: Array<{ id: GroupId; label: string; overline: string }> = [
  { id: 'workspace', label: 'Workspace', overline: 'Workspace briefing' },
  { id: 'engines', label: 'Engines', overline: 'Engine workspace' },
  { id: 'intelligence', label: 'Intelligence', overline: 'Intelligence' },
  { id: 'action', label: 'Action', overline: 'Action workflow' },
  { id: 'reporting', label: 'Reporting', overline: 'Reporting' },
];

const NAV_ITEMS: Array<{ id: PageId; label: string; short: string; description: string; group: GroupId; Icon: typeof SquareTerminal }> = [
  { id: 'overview', label: 'Command Center', short: 'Command', description: 'What is exposed, what matters most and what to do next across all four engines', group: 'workspace', Icon: SquareTerminal },
  { id: 'vulntrace', label: 'VULNTRACE', short: 'VULNTRACE', description: 'Software supply-chain vulnerability intelligence from uploaded npm manifests', group: 'engines', Icon: Layers },
  { id: 'privilege', label: 'PRIVILEGE', short: 'PRIVILEGE', description: 'Identity, role and permission risk from authorized access snapshots', group: 'engines', Icon: KeyRound },
  { id: 'attackmap', label: 'ATTACKMAP', short: 'ATTACKMAP', description: 'Infrastructure relationships and bounded potential attack paths', group: 'engines', Icon: GitBranch },
  { id: 'ghostprint', label: 'GHOSTPRINT', short: 'GHOSTPRINT', description: 'Organizational digital exposure from authorized observations', group: 'engines', Icon: ScanSearch },
  { id: 'exposure', label: 'Exposure Center', short: 'Exposures', description: 'Unified ranked exposures across engines, risk details and chains', group: 'intelligence', Icon: ShieldAlert },
  { id: 'graph', label: 'Intelligence Graph', short: 'Graph', description: 'Evidence-backed entities and relationships across engines', group: 'intelligence', Icon: Network },
  { id: 'narratives', label: 'Exposure Narratives', short: 'Narratives', description: 'Deterministic, evidence-backed cross-engine correlations', group: 'intelligence', Icon: FileText },
  { id: 'remediation', label: 'Remediation', short: 'Remediation', description: 'Unified remediation queue, notes and audit history', group: 'action', Icon: Wrench },
  { id: 'whatif', label: 'What-If Studio', short: 'What-If', description: 'Read-only multi-action remediation simulation', group: 'action', Icon: FlaskConical },
  { id: 'reports', label: 'Reports', short: 'Reports', description: 'Executive exposure report with coverage, provenance and limitations', group: 'reporting', Icon: FileText },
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
  const currentGroup = GROUPS.find((group) => group.id === current.group) ?? GROUPS[0]!;
  const menuRef = useRef<HTMLDetailsElement | null>(null);
  const initials = user?.organizationName
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? '')
    .join('');

  useEffect(() => {
    function handlePointerDown(event: PointerEvent) {
      const menu = menuRef.current;
      if (menu?.open && event.target instanceof Node && !menu.contains(event.target)) menu.open = false;
    }
    document.addEventListener('pointerdown', handlePointerDown);
    return () => document.removeEventListener('pointerdown', handlePointerDown);
  }, []);

  return (
    <div className="min-h-screen bg-background text-foreground lg:grid lg:grid-cols-[264px_minmax(0,1fr)]">
      <a
        href="#surface-main"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById('surface-main')?.focus();
        }}
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:border focus:border-border-strong focus:bg-card focus:px-3 focus:py-2 focus:text-xs focus:text-foreground"
      >
        Skip to main content
      </a>

      {/* Desktop sidebar: grouped destinations with a quiet engine index. */}
      <aside className="no-print hidden border-r border-border bg-sidebar lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col">
        <div className="flex h-16 shrink-0 items-center border-b border-border px-5">
          <button
            type="button"
            onClick={() => onNavigate('overview')}
            className="flex items-center gap-2.5 rounded-sm text-left"
            aria-label="SURFACE Command Center"
          >
            <span className="flex size-8 items-center justify-center border border-primary/70 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
            <span className="font-mono text-sm font-semibold tracking-[0.22em] text-foreground">SURFACE</span>
          </button>
        </div>

        {user ? (
          <div className="mx-4 mt-4 border-b border-rule pb-4">
            <p className="section-overline section-overline-quiet">Signed in</p>
            <p className="mt-1.5 truncate text-[13px] font-medium leading-snug text-foreground">{user.displayName}</p>
            <p className="mt-0.5 text-[11px] text-muted-foreground">{titleCase(user.role)} · organization-scoped</p>
          </div>
        ) : null}

        <nav aria-label="Primary" className="scrollbar-thin flex-1 overflow-y-auto px-3 pb-4 pt-1">
          {GROUPS.map((group) => (
            <div key={group.id}>
              <p className="px-3 pb-1 pt-4 font-mono text-[9px] font-medium uppercase tracking-[0.2em] text-subtle">{group.label}</p>
              <div className="flex flex-col gap-0.5">
                {NAV_ITEMS.filter((item) => item.group === group.id).map(({ id, label, Icon }) => {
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
                        'group relative flex min-h-9 w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-[13px] font-medium transition-colors',
                        active ? 'bg-primary-soft text-foreground' : 'text-muted-foreground hover:bg-surface-2 hover:text-foreground',
                      )}
                    >
                      {active ? <span className="absolute inset-y-1.5 left-0 w-[2px] rounded-full bg-primary" aria-hidden="true" /> : null}
                      <Icon className={cn('size-4 shrink-0', active ? 'text-primary' : 'text-subtle group-hover:text-muted-foreground')} aria-hidden="true" />
                      <span className="truncate">{label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="shrink-0 border-t border-border px-5 py-3.5">
          <ToneIndicator tone={apiStatus.tone} label={apiStatus.label} />
          <p className="mt-1.5 font-mono text-[9px] uppercase tracking-[0.14em] text-subtle">Risk model surface-risk-0.2</p>
        </div>
      </aside>

      <div className="flex min-h-screen min-w-0 flex-col">
        {/* Top bar: breadcrumb, API status and the single workspace/account menu. */}
        <header className="no-print sticky top-0 z-30 border-b border-border bg-background/90 backdrop-blur-md">
          <div className="flex h-14 items-center justify-between gap-3 px-4 sm:px-6 lg:px-10">
            <div className="flex min-w-0 items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('overview')}
                className="flex items-center gap-2 lg:hidden"
                aria-label="SURFACE Command Center"
              >
                <span className="flex size-7 items-center justify-center border border-primary/70 bg-primary/10 font-mono text-[11px] font-semibold text-primary">S</span>
                <span className="font-mono text-[13px] font-semibold tracking-[0.2em] text-foreground">SURFACE</span>
              </button>
              <p className="hidden min-w-0 items-center gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-subtle lg:flex">
                <span>{currentGroup.label}</span>
                <span className="text-border-strong" aria-hidden="true">/</span>
                <span className="truncate text-muted-foreground">{current.label}</span>
              </p>
            </div>

            <div className="flex min-w-0 items-center gap-2 sm:gap-3">
              <ToneIndicator tone={apiStatus.tone} label={apiStatus.label} className="max-sm:hidden" />
              <span className="hidden size-2 rounded-full sm:hidden" aria-hidden="true" />
              {user ? (
                <details
                  ref={menuRef}
                  className="group relative"
                  onKeyDown={(event) => {
                    if (event.key === 'Escape') menuRef.current?.removeAttribute('open');
                  }}
                >
                  <summary className="flex min-h-9 cursor-pointer list-none items-center gap-2 rounded-md border border-border-strong bg-surface-2 px-2.5 py-1.5 text-left text-xs transition-colors hover:border-subtle hover:bg-surface-3">
                    {initials ? (
                      <span className="hidden size-5 items-center justify-center rounded-sm bg-surface-3 font-mono text-[9px] font-semibold text-primary sm:flex" aria-hidden="true">
                        {initials}
                      </span>
                    ) : null}
                    <span className="max-w-[108px] truncate font-medium text-foreground sm:max-w-[160px]">{user.organizationName}</span>
                    <ChevronDown className="size-3.5 text-subtle transition-transform group-open:rotate-180" aria-hidden="true" />
                  </summary>
                  <div className="absolute right-0 top-[calc(100%+8px)] z-40 w-72 rounded-md border border-border-strong bg-card p-3 shadow-float">
                    <p className="section-overline section-overline-quiet">Workspace</p>
                    <p className="mt-1 truncate font-display text-[15px] font-medium text-foreground">{user.organizationName}</p>
                    <p className="truncate text-[11px] text-muted-foreground">{user.displayName}</p>
                    <p className="truncate text-[11px] text-muted-foreground">{user.email}</p>
                    <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-border pt-2.5 text-[11px] text-subtle">
                      <span>Role</span>
                      <span className="rounded-sm border border-border-strong bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.08em] text-foreground">
                        {titleCase(user.role)}
                      </span>
                    </div>
                    <p className="mt-2 text-[11px] leading-relaxed text-subtle">All data is scoped to this organization workspace.</p>
                    {onSignOut ? (
                      <button
                        type="button"
                        onClick={onSignOut}
                        className="mt-3 flex w-full items-center gap-2 rounded-md border border-border-strong px-2.5 py-2 text-left text-xs text-foreground transition-colors hover:bg-surface-2"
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

          {/* Mobile / tablet navigation: every destination stays one tap away. */}
          <nav aria-label="Primary mobile" className="border-t border-border/70 lg:hidden">
            <div className="scrollbar-thin flex items-center gap-0.5 overflow-x-auto px-2 py-1.5">
              {GROUPS.map((group, groupIndex) => (
                <div key={group.id} className="flex shrink-0 items-center gap-0.5">
                  {groupIndex > 0 ? <span className="mx-1 h-5 w-px shrink-0 bg-border-strong" aria-hidden="true" /> : null}
                  {NAV_ITEMS.filter((item) => item.group === group.id).map(({ id, label, short, Icon }) => {
                    const active = id === page;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => onNavigate(id)}
                        aria-label={label}
                        aria-current={active ? 'page' : undefined}
                        className={cn(
                          'flex min-h-10 shrink-0 items-center gap-1.5 rounded-md px-2.5 py-2 text-[12px] font-medium transition-colors',
                          active ? 'bg-primary-soft text-primary' : 'text-muted-foreground hover:bg-surface-2 hover:text-foreground',
                        )}
                      >
                        <Icon className="size-4 shrink-0" aria-hidden="true" />
                        <span>{short}</span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </div>
          </nav>
        </header>

        <div className="mx-auto flex w-full max-w-[1320px] flex-1 flex-col px-4 pb-16 pt-6 sm:px-6 lg:px-10 lg:pt-9">
          <div className="mb-7 flex flex-wrap items-end justify-between gap-3 border-b border-border pb-5">
            <div className="min-w-0">
              <p className="section-overline">{currentGroup.overline}</p>
              <h1 className="mt-2 font-display text-3xl font-medium leading-[1.05] text-foreground sm:text-[38px]">{current.label}</h1>
              <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{current.description}</p>
            </div>
            <span className="hidden items-center gap-2 pb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-subtle md:inline-flex">
              <span className="h-px w-6 bg-primary" aria-hidden="true" />
              Unified Attack Surface Intelligence
            </span>
          </div>
          <main id="surface-main" tabIndex={-1} className="scrollbar-thin min-w-0 flex-1 overflow-x-hidden focus:outline-none">
            {children}
          </main>
        </div>
      </div>
    </div>
  );
}
