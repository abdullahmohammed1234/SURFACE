import { useState } from 'react';
import {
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
import { cn } from '@/lib/utils';

const ENGINES = [
  {
    id: 'vulntrace',
    name: 'VULNTRACE',
    line: 'Understand software supply-chain exposure.',
    copy: 'Checks uploaded npm lockfiles and pinned manifests against OSV advisories. Every finding keeps its package, advisory, fix version and evidence.',
    Icon: Layers,
  },
  {
    id: 'privilege',
    name: 'PRIVILEGE',
    line: 'Identify risky identity and permission configurations.',
    copy: 'Evaluates authorized access snapshots with documented least-privilege rules. Findings are inferred and always ask the owner to confirm the change.',
    Icon: KeyRound,
  },
  {
    id: 'attackmap',
    name: 'ATTACKMAP',
    line: 'Understand infrastructure relationships and potential attack paths.',
    copy: 'Models bounded potential paths from imported infrastructure data and linked findings. A path is potential, never proof of compromise.',
    Icon: GitBranch,
  },
  {
    id: 'ghostprint',
    name: 'GHOSTPRINT',
    line: 'Discover organizational digital exposure from authorized observations.',
    copy: 'Analyzes only supplied observations, masks contact values and lists coverage gaps. It never scans, crawls or collects externally.',
    Icon: ScanSearch,
  },
];

const PIPELINE = ['Evidence', 'Entity Resolution', 'Relationships', 'Risk Prioritization', 'Investigation', 'Remediation'];

const DEMO_TABS = [
  {
    id: 'center',
    label: 'Command Center',
    title: 'One exposure overview across four engines',
    body: 'The sample workspace shows 12 active findings on 6 assets. 5 are critical or high priority. All numbers below are fictional sample data.',
    rows: [
      ['Assets', '6'],
      ['Active findings', '12'],
      ['Critical / high', '5'],
      ['Verified / inferred', '3 / 9'],
    ],
  },
  {
    id: 'narrative',
    label: 'Cross-engine narrative',
    title: 'Shared asset: checkout-api',
    body: 'VULNTRACE reports a vulnerable lodash version in the application lockfile. PRIVILEGE reports a wildcard role assignment on the same stored asset reference. The correlation is inferred from the shared asset, not from proximity.',
    rows: [
      ['Engines', 'VULNTRACE + PRIVILEGE'],
      ['Shared asset', 'checkout-api'],
      ['Verification', 'Inferred correlation'],
      ['Evidence', '2 finding records · 1 asset reference'],
    ],
  },
  {
    id: 'path',
    label: 'Potential path',
    title: 'Internet-exposed service to vulnerable package',
    body: 'ATTACKMAP models a potential path from edge-gateway to checkout-api, where a VULNTRACE finding supplies the weakness. This is a modeled potential path, not a confirmed attack.',
    rows: [
      ['Entry', 'edge-gateway (internet-exposed)'],
      ['Destination', 'checkout-api'],
      ['Supporting finding', 'Vulnerable lodash dependency'],
      ['Status', 'Potential · inferred'],
    ],
  },
  {
    id: 'evidence',
    label: 'Evidence',
    title: 'Traceable evidence for one finding',
    body: 'Each finding links to the original evidence record, source record id, content hash and the engine that produced it. Missing evidence is shown as unknown, not as clean.',
    rows: [
      ['Finding', 'Prototype pollution in lodash 4.17.20'],
      ['Source', 'OSV.dev advisory record'],
      ['Evidence', 'Imported manifest record'],
      ['Limits', 'Exact versions only; ranges are not checked'],
    ],
  },
  {
    id: 'whatif',
    label: 'What-if remediation',
    title: 'Simulate fixing the vulnerable dependency',
    body: 'The simulation removes the finding from open priority and shows which chain annotation changes. No stored finding, asset or assessment is changed.',
    rows: [
      ['Action', 'Treat lodash finding as fixed'],
      ['Open findings', '12 → 11'],
      ['Score impact', 'Simulated only'],
      ['Persisted changes', 'None'],
    ],
  },
];

/**
 * Public landing page. No authenticated API data is requested or rendered here.
 * The interactive demo uses clearly labeled fictional sample data only.
 */
export function LandingPage() {
  const [demoTab, setDemoTab] = useState(DEMO_TABS[0]!.id);
  const activeDemo = DEMO_TABS.find((t) => t.id === demoTab) ?? DEMO_TABS[0]!;

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="sticky top-0 z-30 border-b border-border bg-background/95 backdrop-blur-sm">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-5">
          <a href="#/" className="flex items-center gap-2.5" aria-label="SURFACE home">
            <span className="flex size-8 items-center justify-center border border-primary/60 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
            <span className="font-mono text-sm font-semibold tracking-[0.2em]">SURFACE</span>
          </a>
          <nav aria-label="Landing" className="hidden items-center gap-6 text-[13px] text-muted-foreground md:flex">
            <a href="#engines" className="hover:text-foreground">Engines</a>
            <a href="#core" className="hover:text-foreground">Intelligence Core</a>
            <a href="#demo" className="hover:text-foreground">Demo</a>
            <a href="#principles" className="hover:text-foreground">Principles</a>
          </nav>
          <div className="flex items-center gap-2">
            <a href="#/signin" className="rounded px-3 py-2 text-[13px] font-medium text-muted-foreground hover:text-foreground">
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
        <section className="border-b border-border">
          <div className="mx-auto grid max-w-6xl gap-10 px-5 py-16 lg:grid-cols-[1.15fr_0.85fr] lg:items-center lg:py-24">
            <div className="flex flex-col gap-6">
              <span className="w-fit border-b-2 border-primary pb-1 font-mono text-[11px] uppercase tracking-[0.2em] text-primary">Unified Attack Surface Intelligence</span>
              <h1 className="font-display text-5xl font-medium leading-[1.02] tracking-[-0.03em] sm:text-6xl lg:text-7xl">SURFACE</h1>
              <p className="max-w-xl font-display text-2xl leading-snug text-foreground sm:text-3xl">See your exposure. Understand your risk. Take control.</p>
              <p className="max-w-xl text-[15px] leading-relaxed text-muted-foreground">
                Connect software vulnerabilities, identity permissions, infrastructure relationships and organizational digital exposure in one
                evidence-driven intelligence platform.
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
              <p className="text-xs leading-relaxed text-subtle">
                Four engines, one Intelligence Core. No live scanning or external collection. Findings are not proof of compromise.
              </p>
            </div>

            <div className="border border-border-strong bg-card p-5">
              <div className="flex items-center justify-between border-b border-border pb-3">
                <span className="font-mono text-[10px] uppercase tracking-[0.16em] text-subtle">Evidence chain</span>
                <span className="font-mono text-[10px] text-primary">sample</span>
              </div>
              <ol className="mt-4 flex flex-col gap-3">
                {[
                  ['VULNTRACE', 'Vulnerable package in checkout-api manifest', 'Verified fact'],
                  ['PRIVILEGE', 'Wildcard role on billing:* for deploy service', 'Inferred risk'],
                  ['ATTACKMAP', 'Potential path: edge-gateway → checkout-api', 'Potential path'],
                  ['GHOSTPRINT', 'Public staging metadata observation', 'Authorized observation'],
                ].map(([engine, detail, label], index) => (
                  <li key={engine} className="grid grid-cols-[1.5rem_1fr] gap-3">
                    <span className="font-mono text-[11px] text-primary">{String(index + 1).padStart(2, '0')}</span>
                    <span className="border-l border-border pl-3">
                      <span className="block font-mono text-[11px] tracking-[0.08em] text-foreground">{engine}</span>
                      <span className="block text-[12px] text-muted-foreground">{detail}</span>
                      <span className="mt-0.5 block text-[10px] uppercase tracking-[0.08em] text-subtle">{label}</span>
                    </span>
                  </li>
                ))}
              </ol>
              <div className="mt-4 border-t border-border pt-3 text-[11px] leading-relaxed text-subtle">
                In SURFACE all four feed one entity model, evidence store and deterministic risk model.
              </div>
            </div>
          </div>
        </section>

        {/* Engines */}
        <section id="engines" className="border-b border-border">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <SectionHeading overline="Four engines" title="Specialized intelligence capabilities, one product" />
            <div className="mt-8 grid gap-px border border-border bg-border sm:grid-cols-2 lg:grid-cols-4">
              {ENGINES.map(({ id, name, line, copy, Icon }) => (
                <article key={id} className="flex flex-col gap-3 bg-card p-5">
                  <div className="flex items-center justify-between">
                    <Icon className="size-5 text-primary" aria-hidden="true" />
                    <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-subtle">{id}</span>
                  </div>
                  <h3 className="font-mono text-sm font-semibold tracking-[0.12em]">{name}</h3>
                  <p className="text-[13px] font-medium leading-snug text-foreground">{line}</p>
                  <p className="text-[12px] leading-relaxed text-muted-foreground">{copy}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* Intelligence Core */}
        <section id="core" className="border-b border-border bg-card/40">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <SectionHeading
              overline="Shared Intelligence Core"
              title="Evidence becomes relationships. Relationships become priorities."
              description="Every engine contributes to one normalized model. Cross-engine conclusions are generated deterministically only when stored evidence connects them."
            />
            <ol className="mt-8 flex flex-col items-stretch gap-2 md:flex-row md:items-center">
              {PIPELINE.map((step, index) => (
                <li key={step} className="flex flex-1 items-center gap-2">
                  <span className="flex min-h-14 flex-1 flex-col justify-center border border-border bg-card px-3 py-2">
                    <span className="font-mono text-[10px] text-primary">{String(index + 1).padStart(2, '0')}</span>
                    <span className="text-[12px] font-medium text-foreground">{step}</span>
                  </span>
                  {index < PIPELINE.length - 1 ? <ArrowRight className="hidden size-3.5 shrink-0 text-subtle md:block" aria-hidden="true" /> : null}
                </li>
              ))}
            </ol>
            <p className="mt-4 max-w-3xl text-[12px] leading-relaxed text-subtle">
              Not every observation creates a verified relationship. Findings, potential paths and inferred correlations are labeled separately from
              verified facts.
            </p>
          </div>
        </section>

        {/* Interactive demo */}
        <section id="demo" className="scroll-mt-16 border-b border-border">
          <div className="mx-auto max-w-6xl px-5 py-16">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <SectionHeading overline="Interactive product demonstration" title="Explore a fictional sample workspace" />
              <span className="border border-warning/50 bg-warning-soft px-2 py-1 font-mono text-[10px] uppercase tracking-[0.1em] text-warning">
                Fictional sample data
              </span>
            </div>
            <p className="mt-3 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">
              This demo is local to the page and does not call authenticated APIs. Create an account to work with your own organization data.
            </p>
            <div className="mt-6 grid gap-4 lg:grid-cols-[240px_1fr]">
              <div role="tablist" aria-label="Demo sections" className="flex flex-row gap-1 overflow-x-auto lg:flex-col">
                {DEMO_TABS.map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={tab.id === demoTab}
                    onClick={() => setDemoTab(tab.id)}
                    className={cn(
                      'shrink-0 border px-3 py-2.5 text-left text-[13px] transition-colors',
                      tab.id === demoTab
                        ? 'border-primary/60 bg-primary/10 text-foreground'
                        : 'border-border bg-card text-muted-foreground hover:border-border-strong hover:text-foreground',
                    )}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
              <div role="tabpanel" className="border border-border-strong bg-card p-5 sm:p-6">
                <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-warning">Demo · fictional</span>
                <h3 className="mt-2 font-display text-2xl font-medium">{activeDemo.title}</h3>
                <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{activeDemo.body}</p>
                <dl className="mt-5 grid gap-px border border-border bg-border sm:grid-cols-2">
                  {activeDemo.rows.map(([label, value]) => (
                    <div key={label} className="bg-surface-2 px-4 py-3">
                      <dt className="font-mono text-[10px] uppercase tracking-[0.1em] text-subtle">{label}</dt>
                      <dd className="mt-1 text-[14px] font-medium text-foreground">{value}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            </div>
          </div>
        </section>

        {/* Capabilities */}
        <section className="border-b border-border bg-card/40">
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
              ].map(({ Icon, title, copy }) => (
                <article key={title} className="bg-card p-5">
                  <Icon className="size-4.5 text-primary" aria-hidden="true" />
                  <h3 className="mt-3 font-display text-lg font-medium">{title}</h3>
                  <p className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">{copy}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* Principles */}
        <section id="principles" className="border-b border-border">
          <div className="mx-auto grid max-w-6xl gap-10 px-5 py-16 lg:grid-cols-2">
            <div>
              <SectionHeading overline="Evidence and transparency" title="What SURFACE claims, and what it does not" />
              <ul className="mt-5 flex flex-col gap-3">
                {[
                  'A finding is not proof of compromise.',
                  'A potential attack path is not a confirmed attack.',
                  'An inferred relationship is never presented as verified.',
                  'A risk score is a heuristic priority, not a probability of compromise.',
                  'Missing evidence is not treated as proof of absence.',
                  'Confidence, severity, verification and risk are reported separately.',
                ].map((item) => (
                  <li key={item} className="flex items-start gap-2.5 text-[13px] leading-relaxed text-muted-foreground">
                    <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                    {item}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <SectionHeading overline="Security and privacy" title="Authorized data, scoped to your workspace" />
              <ul className="mt-5 flex flex-col gap-3 text-[13px] leading-relaxed text-muted-foreground">
                <li>Each user belongs to an organization workspace; API data is scoped by membership on every request.</li>
                <li>Sessions use an httpOnly, SameSite=Lax cookie with an expiry. Passwords are stored as scrypt hashes, never plain text.</li>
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
            <p className="font-mono text-xs font-semibold tracking-[0.18em]">SURFACE</p>
            <p className="mt-1 text-[12px] text-muted-foreground">Unified Attack Surface Intelligence</p>
          </div>
          <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2 text-[12px] text-muted-foreground">
            <a href="#/privacy" className="hover:text-foreground">Privacy Policy</a>
            <a href="#/terms" className="hover:text-foreground">Terms of Service</a>
            <a href="#/signin" className="hover:text-foreground">Sign In</a>
            <a href="#/signin?mode=register" className="hover:text-foreground">Get Started</a>
            <a href="#/design" className="hover:text-foreground">Design system</a>
          </nav>
        </div>
        <p className="mt-6 text-[11px] leading-relaxed text-subtle">
          SURFACE is a security intelligence workspace. It does not provide legal, compliance or incident-response advice, and no certification or
          security guarantee is claimed.
        </p>
      </footer>
    </div>
  );
}

function SectionHeading({ overline, title, description }: { overline: string; title: string; description?: string }) {
  return (
    <div>
      <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-primary">{overline}</p>
      <h2 className="mt-2 max-w-2xl font-display text-3xl font-medium leading-tight sm:text-4xl">{title}</h2>
      {description ? <p className="mt-3 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{description}</p> : null}
    </div>
  );
}
