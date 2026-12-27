import { useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Boxes,
  CheckCircle2,
  FileText,
  GitBranch,
  KeyRound,
  Layers,
  Network,
  ScanSearch,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { ENGINE_META } from '@/lib/engines';
import { cn } from '@/lib/utils';

const ENGINE_ICON = {
  vulntrace: Layers,
  privilege: KeyRound,
  attackmap: GitBranch,
  ghostprint: ScanSearch,
} as const;

const ENGINES = [
  {
    id: 'vulntrace' as const,
    line: 'Understand software supply-chain exposure.',
    copy: 'Checks uploaded npm lockfiles and pinned manifests against OSV.dev advisories. Every finding keeps its package, advisory, fix version and manifest evidence.',
    reads: 'package-lock.json, package.json',
    output: 'Verified advisory matches',
  },
  {
    id: 'privilege' as const,
    line: 'Identify risky identity and permission configurations.',
    copy: 'Evaluates authorized access snapshots with documented least-privilege rules. Findings are inferred and always ask the role owner to confirm the change.',
    reads: 'Users, roles, permissions, assignments',
    output: 'Inferred access-risk findings',
  },
  {
    id: 'attackmap' as const,
    line: 'Understand infrastructure relationships and potential attack paths.',
    copy: 'Builds bounded potential paths from imported infrastructure data and linked findings. A path is potential, never proof of compromise.',
    reads: 'Assets, services, explicit relationships',
    output: 'Modeled potential paths',
  },
  {
    id: 'ghostprint' as const,
    line: 'Discover organizational digital exposure from authorized observations.',
    copy: 'Analyzes only supplied observations, masks contact values and lists coverage gaps. It never scans, crawls or collects externally.',
    reads: 'Authorized observation bundles',
    output: 'Inferred exposure findings',
  },
];

const PIPELINE = ['Evidence', 'Entity resolution', 'Relationships', 'Risk prioritization', 'Investigation', 'Remediation'];

const DEMO_STOPS = [
  {
    id: 'command-center',
    label: 'Command Center',
    cue: 'Overview',
    title: 'One exposure briefing across four engines',
    body: 'The fictional Northstar Labs workspace brings findings from all four engines into one organization-scoped overview. Severity, confidence, verification and risk priority stay separate. Every number below is fictional sample data.',
    rows: [
      ['Active findings', '35'],
      ['Critical / high', '21'],
      ['Verified / inferred', '4 / 29'],
      ['Assets tracked', '7'],
    ],
  },
  {
    id: 'vulnerability',
    label: 'Vulnerability finding',
    cue: 'VULNTRACE',
    title: 'Vulnerable lodash 4.17.20 in checkout-api',
    body: 'VULNTRACE matches exact package versions in the uploaded lockfile against OSV.dev advisories. The finding carries the advisory id, fixed version, dependency path and manifest evidence. It is a verified advisory match, not proof of exploitation.',
    rows: [
      ['Finding', 'Command Injection in lodash'],
      ['Dependency', 'lodash 4.17.20 · direct'],
      ['Advisory', 'GHSA-35jh-r3h4-6jhm · CVE-2021-23337'],
      ['Fixed in', '4.17.21'],
    ],
  },
  {
    id: 'access',
    label: 'Risky access',
    cue: 'PRIVILEGE',
    title: 'Wildcard permission on a role held by a disabled service account',
    body: 'PRIVILEGE evaluates the uploaded access snapshot with documented rules. A role grants billing:* to a disabled service account and an active operator. The assignment is a verified snapshot fact; the access risk is inferred and asks the role owner to confirm.',
    rows: [
      ['Rule', 'Wildcard permission grant'],
      ['Role', 'Wildcard Admin · billing:*'],
      ['Holder', 'Legacy Sync · service · disabled'],
      ['Verification', 'Snapshot facts verified · finding inferred'],
    ],
  },
  {
    id: 'path',
    label: 'Modeled path',
    cue: 'ATTACKMAP',
    title: 'From an internet-exposed service to a privileged identity',
    body: 'ATTACKMAP builds bounded potential paths from imported infrastructure relationships and linked findings. The Public API service is internet-exposed, web-app trusts identity u_carol, and PRIVILEGE reports a wildcard role on that identity. The path is modeled, not a confirmed attack.',
    rows: [
      ['Entry', 'Public API service · internet-exposed'],
      ['Modeled relation', 'web-app trusts u_carol'],
      ['Supporting evidence', 'PRIVILEGE wildcard-role finding'],
      ['Status', 'Potential · inferred'],
    ],
  },
  {
    id: 'exposure',
    label: 'Digital exposure',
    cue: 'GHOSTPRINT',
    title: 'Verified absence of SPF on a fictional domain',
    body: 'GHOSTPRINT analyzes only authorized uploaded observations. An authorized DNS review verified that no SPF record is published for acme-fictional.example. A separate uncollected CAA record stays a coverage gap, not a finding. Contact values are masked.',
    rows: [
      ['Observation', 'DNS review · SPF absent_verified'],
      ['Domain', 'acme-fictional.example'],
      ['Rule', 'GP-005 · SPF configuration weakness'],
      ['Gap', 'CAA not collected · no finding'],
    ],
  },
  {
    id: 'narrative',
    label: 'Cross-engine narrative',
    cue: 'INTELLIGENCE',
    title: 'Potential path: Customer Portal → Wildcard Admin',
    body: 'Generated from stored data only: an ATTACKMAP potential path from the internet-exposed Customer Portal through the identity Carol Ops to the Wildcard Admin role, combined with the PRIVILEGE findings on that role and identity. The narrative is inferred and never asserts compromise or live reachability.',
    rows: [
      ['Engines', 'ATTACKMAP + PRIVILEGE'],
      ['Modeled route', 'Customer Portal → Carol Ops → Wildcard Admin'],
      ['Supporting evidence', '6 PRIVILEGE findings · 2 verified edges'],
      ['Verification', 'Inferred correlation · score 58'],
    ],
  },
  {
    id: 'whatif',
    label: 'What-if remediation',
    cue: 'SIMULATION',
    title: 'Simulate fixing the vulnerable dependency',
    body: 'The What-If Studio stacks supported remediation actions and compares current and simulated risk, chains, assets and potential paths. Nothing stored is changed, resolved or reconciled.',
    rows: [
      ['Action', 'Remediate lodash finding'],
      ['Comparison', 'Current state vs. simulated outcome'],
      ['Score impact', 'Simulated only'],
      ['Persisted changes', 'None'],
    ],
  },
];

const JUDGE_STEPS = [
  {
    step: '01',
    title: 'Read the fictional sample',
    copy: 'Seven investigation stops below show real product concepts with hand-written sample data. No account is needed.',
    action: { label: 'Explore sample', href: '#demo' },
  },
  {
    step: '02',
    title: 'Create a workspace',
    copy: 'Registration creates a new organization and makes you its owner. It never joins an existing workspace and adds no demo data.',
    action: { label: 'Create workspace', href: '#/signin?mode=register' },
  },
  {
    step: '03',
    title: 'Import the sample files',
    copy: 'Upload the four clearly fictional files in docs/examples: a VULNTRACE lockfile, PRIVILEGE snapshot, ATTACKMAP model and GHOSTPRINT observations.',
    action: null,
  },
  {
    step: '04',
    title: 'Investigate, simulate, export',
    copy: 'Inspect evidence, read cross-engine narratives, run a read-only What-If scenario and print the executive report.',
    action: { label: 'Sign in', href: '#/signin' },
  },
];

/**
 * Public landing page. No authenticated API data is requested or rendered here.
 * The guided investigation uses hand-written fictional sample data only.
 */
export function LandingPage() {
  const [demoTab, setDemoTab] = useState(DEMO_STOPS[0]!.id);
  const activeIndex = Math.max(0, DEMO_STOPS.findIndex((stop) => stop.id === demoTab));
  const activeDemo = DEMO_STOPS[activeIndex]!;
  const previousStop = DEMO_STOPS[(activeIndex - 1 + DEMO_STOPS.length) % DEMO_STOPS.length]!;
  const nextStop = DEMO_STOPS[(activeIndex + 1) % DEMO_STOPS.length]!;

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="sticky top-0 z-30 border-b border-border bg-background/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-5">
          <a href="#/" className="flex items-center gap-2.5" aria-label="SURFACE home">
            <span className="flex size-8 items-center justify-center border border-primary/60 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
            <span className="font-mono text-sm font-semibold tracking-[0.22em]">SURFACE</span>
          </a>
          <nav aria-label="Landing" className="hidden items-center gap-7 text-[13px] text-muted-foreground lg:flex">
            <a href="#engines" className="link-rule hover:text-foreground">Engines</a>
            <a href="#core" className="link-rule hover:text-foreground">Intelligence Core</a>
            <a href="#demo" className="link-rule hover:text-foreground">Guided investigation</a>
            <a href="#evidence" className="link-rule hover:text-foreground">What is real</a>
            <a href="#principles" className="link-rule hover:text-foreground">Principles</a>
          </nav>
          <div className="flex items-center gap-2">
            <a href="#/signin" className="rounded-md px-3 py-2 text-[13px] font-medium text-muted-foreground transition-colors hover:text-foreground">
              Sign in
            </a>
            <Button asChild size="sm">
              <a href="#/signin?mode=register">Get Started</a>
            </Button>
          </div>
        </div>
      </header>

      <main>
        {/* Hero */}
        <section className="relative overflow-hidden border-b border-border">
          <div className="surface-grid pointer-events-none absolute inset-0 opacity-[0.35] [mask-image:linear-gradient(to_bottom,black,transparent_78%)]" aria-hidden="true" />
          <div className="relative mx-auto grid max-w-6xl gap-12 px-5 py-14 lg:grid-cols-[1.12fr_0.88fr] lg:items-center lg:gap-14 lg:py-24">
            <div className="flex flex-col gap-6">
              <span className="flex w-fit items-center gap-2.5 font-mono text-[10px] font-medium uppercase tracking-[0.22em] text-primary">
                <span className="h-px w-8 bg-primary" aria-hidden="true" />
                Unified Attack Surface Intelligence
              </span>
              <h1 className="font-display text-[64px] font-medium leading-[0.92] tracking-[-0.045em] sm:text-[84px] lg:text-[96px]">SURFACE</h1>
              <p className="max-w-xl text-balance font-display text-2xl leading-[1.2] text-foreground sm:text-[32px]">
                See your exposure. Understand your risk. Take control.
              </p>
              <p className="max-w-xl text-[15px] leading-relaxed text-muted-foreground">
                Connect software vulnerabilities, identity permissions, infrastructure relationships and organizational digital exposure in one
                evidence-driven intelligence platform. Every conclusion keeps its evidence, its verification status and its limits.
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <Button asChild size="lg">
                  <a href="#/signin?mode=register">
                    Get Started
                    <ArrowRight aria-hidden="true" />
                  </a>
                </Button>
                <Button asChild size="lg" variant="secondary">
                  <a href="#demo">Explore the Platform</a>
                </Button>
              </div>
              <dl className="mt-1 grid max-w-lg grid-cols-3 border-t border-rule">
                {[
                  ['4', 'evidence engines'],
                  ['1', 'Intelligence Core'],
                  ['0', 'external scans'],
                ].map(([value, label]) => (
                  <div key={label} className="border-r border-rule py-3 pr-3 last:border-r-0">
                    <dt className="sr-only">{label}</dt>
                    <dd>
                      <span className="figure-display block text-3xl leading-none text-foreground">{value}</span>
                      <span className="mt-1.5 block font-mono text-[9px] uppercase tracking-[0.14em] text-subtle">{label}</span>
                    </dd>
                  </div>
                ))}
              </dl>
              <p className="text-[11px] leading-relaxed text-subtle">
                Findings are not proof of compromise. Potential paths are not confirmed attacks. Scores rank remediation priority; they are not
                probabilities.
              </p>
            </div>

            <div className="paper-panel relative p-5 sm:p-6">
              <div className="flex items-center justify-between border-b border-rule pb-3">
                <span className="section-overline section-overline-quiet">Evidence chain</span>
                <span className="rounded-sm border border-dashed border-warning/50 px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-warning-text">
                  Fictional sample
                </span>
              </div>
              <ol className="mt-1 flex flex-col">
                {[
                  ['vulntrace', 'Vulnerable package in the checkout-api manifest', 'Verified advisory match'],
                  ['privilege', 'Wildcard role billing:* held by a disabled service account', 'Inferred access risk'],
                  ['attackmap', 'Potential path: Customer Portal → Wildcard Admin', 'Modeled path'],
                  ['ghostprint', 'SPF record verified absent on a public domain', 'Authorized observation'],
                ].map(([engine, detail, label], index) => {
                  const info = ENGINE_META[engine as keyof typeof ENGINE_META];
                  return (
                    <li key={engine} className="grid grid-cols-[2rem_1fr] gap-3 border-b border-rule py-4 last:border-b-0">
                      <span className="figure-display text-2xl leading-none text-subtle">{String(index + 1).padStart(2, '0')}</span>
                      <span className={cn('border-l-2 pl-3.5', info.border)}>
                        <span className={cn('flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.12em]', info.text)}>
                          <span className={cn('size-1.5 rounded-full', info.solid)} aria-hidden="true" />
                          {info.label}
                        </span>
                        <span className="mt-1 block text-[13px] leading-snug text-foreground">{detail}</span>
                        <span className="mt-1 block font-mono text-[9px] uppercase tracking-[0.1em] text-subtle">{label}</span>
                      </span>
                    </li>
                  );
                })}
              </ol>
              <p className="mt-1 border-t border-rule pt-3.5 text-[11px] leading-relaxed text-subtle">
                All four feed one entity model, one evidence store and one deterministic risk model. The sample above is hand-written; the real
                workspace fills only from your imported data.
              </p>
            </div>
          </div>
        </section>

        {/* Judge path */}
        <section aria-labelledby="judge-path-heading" className="border-b border-border bg-card/35">
          <div className="mx-auto max-w-6xl px-5 py-10">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <p className="section-overline">For judges</p>
                <h2 id="judge-path-heading" className="mt-1.5 font-display text-2xl font-medium leading-tight sm:text-3xl">
                  A ten-minute path through SURFACE
                </h2>
              </div>
              <p className="max-w-md text-[12px] leading-relaxed text-muted-foreground">
                No security background is needed. Follow the four steps, or read <span className="font-mono text-[11px] text-muted-foreground">docs/JUDGE_GUIDE.md</span> in
                the repository for the same walkthrough with file names and limits.
              </p>
            </div>
            <ol className="mt-6 grid gap-px border border-border bg-border sm:grid-cols-2 lg:grid-cols-4">
              {JUDGE_STEPS.map((item) => (
                <li key={item.step} className="flex flex-col gap-2 bg-card p-4">
                  <span className="flex items-baseline gap-2">
                    <span className="figure-display text-2xl leading-none text-primary">{item.step}</span>
                    <span className="text-[13px] font-semibold text-foreground">{item.title}</span>
                  </span>
                  <p className="text-[12px] leading-relaxed text-muted-foreground">{item.copy}</p>
                  {item.action ? (
                    <a href={item.action.href} className="mt-auto inline-flex items-center gap-1 pt-1 text-[12px] font-medium text-primary underline-offset-4 hover:underline">
                      {item.action.label}
                      <ArrowRight className="size-3.5" aria-hidden="true" />
                    </a>
                  ) : (
                    <span className="mt-auto pt-1 font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">docs/examples/</span>
                  )}
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Engines */}
        <section id="engines" className="scroll-mt-16 border-b border-border">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <SectionHeading overline="Four engines" title="Specialized evidence, one standard of proof" description="Each engine collects or accepts a different kind of evidence. No engine guesses, and no engine presents a hypothesis as a fact." />
            <div className="mt-8 grid gap-px border border-border bg-border md:grid-cols-2 lg:grid-cols-4">
              {ENGINES.map(({ id, line, copy, reads, output }) => {
                const meta = ENGINE_META[id];
                const Icon = ENGINE_ICON[id];
                return (
                  <article key={id} className="relative flex flex-col gap-3 overflow-hidden bg-card p-5">
                    <span className={cn('absolute inset-x-0 top-0 h-[2px]', meta.solid)} aria-hidden="true" />
                    <div className="flex items-center justify-between">
                      <Icon className={cn('size-5', meta.text)} aria-hidden="true" />
                      <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-subtle">{meta.number}</span>
                    </div>
                    <h3 className="font-mono text-sm font-semibold tracking-[0.12em]">{meta.label}</h3>
                    <p className="text-[13px] font-medium leading-snug text-foreground">{line}</p>
                    <p className="text-[12px] leading-relaxed text-muted-foreground">{copy}</p>
                    <dl className="mt-auto flex flex-col gap-1 border-t border-rule pt-3 text-[11px]">
                      <div className="flex gap-2">
                        <dt className="w-14 shrink-0 font-mono text-[9px] uppercase tracking-[0.1em] text-subtle">Reads</dt>
                        <dd className="text-muted-foreground">{reads}</dd>
                      </div>
                      <div className="flex gap-2">
                        <dt className="w-14 shrink-0 font-mono text-[9px] uppercase tracking-[0.1em] text-subtle">Output</dt>
                        <dd className="text-foreground">{output}</dd>
                      </div>
                    </dl>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Intelligence Core */}
        <section id="core" className="scroll-mt-16 border-b border-border bg-card/35">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <SectionHeading
              overline="Shared Intelligence Core"
              title="Evidence becomes relationships. Relationships become priorities."
              description="Every engine contributes to one normalized model. Cross-engine conclusions are generated deterministically only when stored evidence connects them."
            />
            <ol className="mt-8 grid gap-px border border-border bg-border sm:grid-cols-2 lg:grid-cols-6">
              {PIPELINE.map((step, index) => (
                <li key={step} className="flex flex-col gap-1.5 bg-card px-4 py-4">
                  <span className="font-mono text-[10px] font-medium text-primary">{String(index + 1).padStart(2, '0')}</span>
                  <span className="text-[13px] font-medium leading-snug text-foreground">{step}</span>
                </li>
              ))}
            </ol>
            <div className="mt-8 grid gap-5 border-t border-rule pt-6 md:grid-cols-3">
              {[
                ['Facts stay facts', 'Lockfile package versions, uploaded access grants and imported model edges are stored with their original source, record id and SHA-256 hash.'],
                ['Inferences are labeled', 'Rule-derived access risks, exposure findings and cross-engine narratives are marked inferred, with their ruleset version and confidence kept separate.'],
                ['Modeled is never verified', 'ATTACKMAP paths and What-If outcomes are potential only. No path is labeled verified, and a simulation never writes to the workspace.'],
              ].map(([title, copy]) => (
                <div key={title}>
                  <h3 className="font-display text-lg font-medium text-foreground">{title}</h3>
                  <p className="mt-1.5 text-[12px] leading-relaxed text-muted-foreground">{copy}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Guided investigation (fictional sample) */}
        <section id="demo" className="scroll-mt-16 border-b border-border">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <SectionHeading overline="Guided investigation" title="Explore a fictional sample workspace" />
              <span className="border border-dashed border-warning/50 bg-warning-soft px-2 py-1 font-mono text-[10px] uppercase tracking-[0.1em] text-warning-text">
                Fictional sample data
              </span>
            </div>
            <p className="mt-3 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">
              Seven stops show how one piece of evidence travels through SURFACE. This walkthrough is local to the page, uses no authenticated APIs
              and is not a live assessment. Create a workspace to analyze your own data.
            </p>
            <div className="mt-6 grid gap-4 lg:grid-cols-[280px_minmax(0,1fr)]">
              <div role="tablist" aria-label="Investigation stops" className="flex flex-row gap-1 overflow-x-auto lg:flex-col">
                {DEMO_STOPS.map((tab, index) => (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    id={`demo-tab-${tab.id}`}
                    aria-selected={tab.id === demoTab}
                    aria-controls="demo-panel"
                    onClick={() => setDemoTab(tab.id)}
                    className={cn(
                      'flex shrink-0 items-center gap-3 border px-3 py-2.5 text-left transition-colors lg:w-full',
                      tab.id === demoTab
                        ? 'border-primary/60 bg-primary-soft text-foreground'
                        : 'border-border bg-card text-muted-foreground hover:border-border-strong hover:text-foreground',
                    )}
                  >
                    <span aria-hidden="true" className={cn('font-mono text-[10px]', tab.id === demoTab ? 'text-primary' : 'text-subtle')}>{String(index + 1).padStart(2, '0')}</span>
                    <span className="flex flex-col">
                      <span className="whitespace-nowrap text-[13px] font-medium lg:whitespace-normal">{tab.label}</span>
                      <span aria-hidden="true" className="hidden font-mono text-[9px] uppercase tracking-[0.12em] text-subtle lg:block">{tab.cue}</span>
                    </span>
                  </button>
                ))}
              </div>
              <div
                role="tabpanel"
                id="demo-panel"
                aria-labelledby={`demo-tab-${activeDemo.id}`}
                className="paper-panel flex flex-col p-5 sm:p-6"
              >
                <span className="section-overline text-warning-text">Stop {String(activeIndex + 1).padStart(2, '0')} · fictional sample</span>
                <h3 className="mt-2 max-w-2xl text-balance font-display text-2xl font-medium leading-tight sm:text-[28px]">{activeDemo.title}</h3>
                <p className="mt-2.5 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{activeDemo.body}</p>
                <dl className="mt-5 grid gap-px border border-border bg-border sm:grid-cols-2">
                  {activeDemo.rows.map(([label, value]) => (
                    <div key={label} className="bg-surface-2 px-4 py-3">
                      <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-subtle">{label}</dt>
                      <dd className="mt-1 break-words text-[13px] font-medium leading-snug text-foreground [overflow-wrap:anywhere]">{value}</dd>
                    </div>
                  ))}
                </dl>
                <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-rule pt-4">
                  <button
                    type="button"
                    onClick={() => setDemoTab(previousStop.id)}
                    className="inline-flex items-center gap-1.5 text-[12px] font-medium text-muted-foreground transition-colors hover:text-foreground"
                  >
                    <ArrowLeft className="size-3.5" aria-hidden="true" />
                    Previous: {previousStop.label}
                  </button>
                  <button
                    type="button"
                    onClick={() => setDemoTab(nextStop.id)}
                    className="inline-flex items-center gap-1.5 text-[12px] font-medium text-primary underline-offset-4 hover:underline"
                  >
                    Next: {nextStop.label}
                    <ArrowRight className="size-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Capabilities */}
        <section id="evidence" className="scroll-mt-16 border-b border-border bg-card/35">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <SectionHeading overline="Platform capabilities" title="From signal to coordinated action" />
            <div className="mt-8 grid gap-px border border-border bg-border md:grid-cols-2 lg:grid-cols-3">
              {[
                { Icon: Boxes, title: 'Command Center', copy: 'What is exposed, what matters most and what needs attention first, across all four engines.' },
                { Icon: Network, title: 'Exposure Narratives', copy: 'Explainable, evidence-backed correlations when findings from different engines share stored entities or relationships.' },
                { Icon: FileText, title: 'Executive Report', copy: 'A decision-ready report with coverage, limitations, risk distribution, cross-engine intelligence and a remediation roadmap.' },
                { Icon: Wrench, title: 'Remediation Command Center', copy: 'One prioritized queue with status changes, notes, audit history and existing attack-path reconciliation.' },
                { Icon: GitBranch, title: 'What-If Studio', copy: 'Read-only multi-action simulations with before-and-after comparisons. No stored findings or assets are changed.' },
                { Icon: ShieldCheck, title: 'Evidence & privacy', copy: 'Organization isolation, evidence provenance, confidence labels and masking for GHOSTPRINT sensitive values.' },
              ].map(({ Icon, title, copy }, index) => (
                <article key={title} className="flex flex-col gap-2 bg-card p-5">
                  <div className="flex items-center justify-between">
                    <Icon className="size-4 text-primary" aria-hidden="true" />
                    <span className="font-mono text-[10px] text-subtle">{String(index + 1).padStart(2, '0')}</span>
                  </div>
                  <h3 className="mt-1 font-display text-xl font-medium leading-snug">{title}</h3>
                  <p className="text-[13px] leading-relaxed text-muted-foreground">{copy}</p>
                </article>
              ))}
            </div>

            <div className="mt-10">
              <SectionHeading overline="What is real, what is modeled" title="Three kinds of truth, always named" />
              <div className="mt-5 grid gap-5 md:grid-cols-3">
                {[
                  {
                    label: 'Verified facts',
                    tone: 'text-success-text border-success/40',
                    items: [
                      'OSV.dev advisory matches for exact package versions in an uploaded manifest',
                      'Role assignments and permission grants in an uploaded access snapshot',
                      'Assets, services and relationships explicitly declared in an imported model',
                      'Authorized GHOSTPRINT observations, with contact values masked before storage',
                    ],
                  },
                  {
                    label: 'Inferred or modeled',
                    tone: 'text-info-text border-info/40',
                    items: [
                      'PRIVILEGE access-risk findings from documented rules (privilege-rules-0.1)',
                      'GHOSTPRINT exposure findings from documented rules (ghostprint-rules-0.1)',
                      'Cross-engine narratives from stored shared assets, chains and paths',
                      'ATTACKMAP potential paths and the heuristic risk priority score',
                    ],
                  },
                  {
                    label: 'Simulated or fictional',
                    tone: 'text-warning-text border-warning/40',
                    items: [
                      'Everything in the guided investigation above: hand-written, local, no API calls',
                      'What-If Studio results: read-only, session-scoped, never persisted',
                      'Automated end-to-end tests use a local mock OSV server with fixed advisory records',
                      'No AI model writes findings, scores or narratives in this build',
                    ],
                  },
                ].map((column) => (
                  <div key={column.label} className={cn('border-t-2 bg-card p-4', column.tone)}>
                    <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.12em]">{column.label}</h3>
                    <ul className="mt-3 flex flex-col gap-2">
                      {column.items.map((item) => (
                        <li key={item} className="flex items-start gap-2 text-[12px] leading-relaxed text-muted-foreground">
                          <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 opacity-70" aria-hidden="true" />
                          {item}
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
              <p className="mt-4 max-w-3xl text-[11px] leading-relaxed text-subtle">
                VULNTRACE contacts OSV.dev only when you run a scan in your own workspace. Cross-engine narratives are deterministic. A Gemini
                provider class with grounding checks exists on the server, but it is not connected to an API endpoint or UI control.
              </p>
            </div>
          </div>
        </section>

        {/* Principles */}
        <section id="principles" className="scroll-mt-16 border-b border-border">
          <div className="mx-auto grid max-w-6xl gap-12 px-5 py-16 lg:grid-cols-2">
            <div>
              <SectionHeading overline="Evidence and transparency" title="What SURFACE claims, and what it does not" />
              <ul className="mt-5 flex flex-col">
                {[
                  'A finding is not proof of compromise.',
                  'A potential attack path is not a confirmed attack.',
                  'An inferred relationship is never presented as verified.',
                  'A risk score is a heuristic priority, not a probability of compromise.',
                  'Missing evidence is not treated as proof of absence.',
                  'Confidence, severity, verification and risk are reported separately.',
                ].map((item, index) => (
                  <li key={item} className="flex items-start gap-3 border-b border-rule py-3 text-[13px] leading-relaxed text-muted-foreground first:border-t">
                    <span className="font-mono text-[10px] text-primary">{String(index + 1).padStart(2, '0')}</span>
                    {item}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <SectionHeading overline="Security and privacy" title="Authorized data, scoped to your workspace" />
              <ul className="mt-5 flex flex-col gap-2.5 text-[13px] leading-relaxed text-muted-foreground">
                <li>Each user belongs to an organization workspace; API data is scoped by membership on every request.</li>
                <li>Sessions use an HttpOnly, SameSite=Lax cookie with an expiry. Passwords are stored as scrypt hashes, never plain text.</li>
                <li>GHOSTPRINT analyzes only authorized uploaded observations and masks contact values. SURFACE does not scan networks, crawl sites or collect leaked credentials.</li>
                <li>The sample demonstration on this page is fictional and isolated from organization data.</li>
              </ul>
              <div className="mt-6 flex flex-wrap gap-3">
                <Button asChild>
                  <a href="#/signin?mode=register">
                    Create an account
                    <ArrowRight aria-hidden="true" />
                  </a>
                </Button>
                <Button asChild variant="outline">
                  <a href="#/privacy">Privacy Policy</a>
                </Button>
                <Button asChild variant="outline">
                  <a href="#/terms">Terms of Service</a>
                </Button>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="mx-auto max-w-6xl px-5 py-10">
        <div className="flex flex-col justify-between gap-6 border-t border-border pt-6 sm:flex-row">
          <div>
            <p className="font-mono text-xs font-semibold tracking-[0.2em]">SURFACE</p>
            <p className="mt-1 text-[12px] text-muted-foreground">Unified Attack Surface Intelligence</p>
          </div>
          <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2 text-[12px] text-muted-foreground">
            <a href="#engines" className="hover:text-foreground">Engines</a>
            <a href="#demo" className="hover:text-foreground">Sample walkthrough</a>
            <a href="#/privacy" className="hover:text-foreground">Privacy Policy</a>
            <a href="#/terms" className="hover:text-foreground">Terms of Service</a>
            <a href="#/signin" className="hover:text-foreground">Sign In</a>
            <a href="#/signin?mode=register" className="hover:text-foreground">Get Started</a>
          </nav>
        </div>
        <p className="mt-6 max-w-3xl text-[11px] leading-relaxed text-subtle">
          SURFACE is a security intelligence workspace. It does not provide legal, compliance or incident-response advice, and no certification or
          security guarantee is claimed. Sample content on this page is fictional. See the repository&apos;s docs/JUDGE_GUIDE.md for the complete
          walkthrough, sample files and limitations.
        </p>
      </footer>
    </div>
  );
}

function SectionHeading({ overline, title, description }: { overline: string; title: string; description?: string }) {
  return (
    <div>
      <p className="section-overline">{overline}</p>
      <h2 className="mt-2 max-w-2xl text-balance font-display text-3xl font-medium leading-tight sm:text-4xl">{title}</h2>
      {description ? <p className="mt-3 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{description}</p> : null}
    </div>
  );
}
