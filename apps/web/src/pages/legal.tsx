import { Card } from '@/components/ui/card';

function LegalLayout({ title, updated, children }: { title: string; updated: string; children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border bg-background">
        <div className="mx-auto flex h-16 max-w-3xl items-center justify-between px-5">
          <a href="#/" className="flex items-center gap-2.5">
            <span className="flex size-8 items-center justify-center border border-primary/60 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
            <span className="font-mono text-sm font-semibold tracking-[0.2em]">SURFACE</span>
          </a>
          <a href="#/signin" className="text-[13px] text-muted-foreground hover:text-foreground">Sign In</a>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-5 py-12">
        <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-primary">Public document · draft</p>
        <h1 className="mt-2 font-display text-4xl font-medium">{title}</h1>
        <p className="mt-2 text-[12px] text-subtle">Last updated {updated}. This is a product draft and requires legal review before production use; it is not legal advice.</p>
        <Card className="mt-8 p-5 sm:p-8">
          <div className="flex flex-col gap-6 text-[13px] leading-relaxed text-muted-foreground [&_h2]:font-display [&_h2]:text-xl [&_h2]:font-medium [&_h2]:text-foreground [&_li]:ml-4 [&_li]:list-disc [&_p]:text-muted-foreground [&_ul]:flex [&_ul]:flex-col [&_ul]:gap-1.5">
            {children}
          </div>
        </Card>
        <p className="mt-6 text-center text-xs text-muted-foreground">
          <a href="#/" className="underline-offset-4 hover:text-foreground hover:underline">Back to home</a>
        </p>
      </main>
    </div>
  );
}

export function PrivacyPolicyPage() {
  return (
    <LegalLayout title="Privacy Policy" updated="December 26, 2026">
      <p>
        SURFACE is a security intelligence application. This policy describes the data the application handles in this deployment. It does not claim
        certifications, compliance attestations or security guarantees.
      </p>
      <section>
        <h2>Data stored for your workspace</h2>
        <ul>
          <li>Account data: email address, display name, password hash (scrypt, never the plain password) and organization membership role.</li>
          <li>Session data: a hash of the session token with an expiry timestamp. The raw token is set only in an httpOnly, SameSite=Lax cookie.</li>
          <li>Workspace data you upload or create: assets, access snapshots, infrastructure models, exposure observations, scan results, findings, evidence records, risk assessments, remediation notes and audit log entries.</li>
          <li>Audit records: actions such as sign-in, scans, triage changes, simulations and report exports, including the acting user and IP address where recorded.</li>
        </ul>
      </section>
      <section>
        <h2>How data is used</h2>
        <p>
          Uploaded data is analyzed only to produce findings, evidence, relationships, risk priorities, narratives and reports for the organization
          that owns the workspace. Data is not sold, shared with advertisers or used to train external models.
        </p>
      </section>
      <section>
        <h2>Organization isolation</h2>
        <p>
          Authenticated API routes derive the organization from the session membership. Data queries are scoped to that organization. Organization
          identifiers supplied by a client are not trusted for access control.
        </p>
      </section>
      <section>
        <h2>GHOSTPRINT observations and masking</h2>
        <p>
          GHOSTPRINT processes only observations you upload. Contact values in stored observation evidence are masked where the rules detect them.
          SURFACE does not perform external collection, network scanning, crawling or credential harvesting.
        </p>
      </section>
      <section>
        <h2>External services</h2>
        <p>
          VULNTRACE queries OSV.dev advisory data for package versions in uploaded manifests. Optional AI explanation configuration, if enabled by the
          operator, uses a server-side provider key; the core product and deterministic narratives do not require it.
        </p>
      </section>
      <section>
        <h2>Retention and deletion</h2>
        <p>
          Data remains in the workspace database until an operator removes it. Self-service account deletion and automated retention workflows are not
          implemented in this deployment. Contact the workspace operator for removal requests.
        </p>
      </section>
      <section>
        <h2>Cookies</h2>
        <p>
          SURFACE uses one session cookie for authentication. The public landing page and sample demonstration do not call authenticated APIs or set
          analytics cookies.
        </p>
      </section>
      <section>
        <h2>Contact</h2>
        <p>Questions about this draft should go to the operator of this SURFACE deployment.</p>
      </section>
    </LegalLayout>
  );
}

export function TermsOfServicePage() {
  return (
    <LegalLayout title="Terms of Service" updated="December 26, 2026">
      <p>
        These draft terms describe use of this SURFACE deployment. They require review by a qualified legal professional before production use and are
        not legal advice.
      </p>
      <section>
        <h2>Authorized use</h2>
        <ul>
          <li>You may upload only data you are authorized to analyze, including access snapshots, infrastructure models, dependency manifests and digital exposure observations.</li>
          <li>Do not use SURFACE to target systems, identities or data without authorization.</li>
          <li>You are responsible for confirming findings with the relevant asset, role or policy owner before making changes.</li>
        </ul>
      </section>
      <section>
        <h2>No guarantee of findings or security</h2>
        <p>
          SURFACE analyzes only the data provided to it. Missing evidence is not proof of absence. Findings are not proof of compromise. Potential
          attack paths are modeled possibilities. Risk scores are deterministic heuristic priorities, not probabilities of compromise. SURFACE does not
          guarantee that all vulnerabilities or exposures are detected or remediated.
        </p>
      </section>
      <section>
        <h2>Simulations and reports</h2>
        <p>
          What-If scenarios and simulations are read-only and do not change stored findings, assets, evidence or attack paths. Reports reflect the
          stored workspace data and its stated limitations at generation time.
        </p>
      </section>
      <section>
        <h2>Accounts and workspace access</h2>
        <p>
          Keep credentials confidential. Workspace roles determine what each member can read, triage, scan or administer. The deployment operator may
          suspend access for misuse.
        </p>
      </section>
      <section>
        <h2>Availability and changes</h2>
        <p>
          This deployment is provided as-is without availability commitments. Features, schema and these documents may change as the product evolves.
        </p>
      </section>
      <section>
        <h2>Limitation of liability</h2>
        <p>
          To the extent permitted by applicable law, the deployment operator is not liable for decisions made from heuristic findings, simulated
          results, incomplete coverage or data supplied inaccurately by users.
        </p>
      </section>
    </LegalLayout>
  );
}
