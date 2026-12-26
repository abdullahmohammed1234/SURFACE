import { useState } from 'react';
import type { ReactNode } from 'react';
import { FileSearch, Inbox, Plus } from 'lucide-react';
import type { Severity, VerificationStatus } from '@surface/shared';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input, Label, Select, Textarea } from '@/components/ui/input';
import { LoadingState, Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { EvidencePanel } from '@/components/domain/evidence-panel';
import { FindingCard } from '@/components/domain/finding-card';
import { GraphContainer } from '@/components/domain/graph-container';
import { RiskPanel } from '@/components/domain/risk-panel';
import { SeverityBadge } from '@/components/domain/severity-badge';
import { StatusIndicator, ToneIndicator, VerificationBadge } from '@/components/domain/status-indicator';
import { simulatedAssessment, simulatedEvidence, simulatedFinding, simulatedGraph } from '@/fixtures/simulated';

const COLORS: Array<{ name: string; token: string; className: string; usage: string }> = [
  { name: 'Background', token: '--background', className: 'bg-background', usage: 'Page canvas' },
  { name: 'Card', token: '--card', className: 'bg-card', usage: 'Panels and containers' },
  { name: 'Surface 2', token: '--surface-2', className: 'bg-surface-2', usage: 'Nested rows, inputs' },
  { name: 'Surface 3', token: '--surface-3', className: 'bg-surface-3', usage: 'Active nav, secondary buttons' },
  { name: 'Crimson', token: '--primary / --danger', className: 'bg-primary', usage: 'Primary action, critical danger' },
  { name: 'Amber', token: '--warning', className: 'bg-warning', usage: 'Warnings, hypothetical paths' },
  { name: 'Cyan', token: '--info', className: 'bg-info', usage: 'Informational intelligence, inferred' },
  { name: 'Green', token: '--success', className: 'bg-success', usage: 'Verified or resolved states' },
];

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const VERIFICATIONS: VerificationStatus[] = ['verified', 'inferred', 'hypothetical', 'unverified'];

export function DesignSystemPage() {
  const [email, setEmail] = useState('');
  return (
    <div className="flex flex-col gap-8">
      <Alert variant="info" title="Component showcase">
        Components on this page that show security data use clearly labeled <strong>simulated fixtures</strong>. The risk panel runs the real
        deterministic formula on simulated inputs.
      </Alert>

      <Section title="Foundations" description="Near-black and graphite surfaces. Color is restrained and always paired with text.">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {COLORS.map((color) => (
            <Card key={color.name} className="overflow-hidden">
              <div className={`h-14 border-b border-border ${color.className}`} />
              <CardContent className="flex flex-col gap-0.5 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-medium text-foreground">{color.name}</span>
                  <code className="font-mono text-[10px] text-subtle">{color.token}</code>
                </div>
                <span className="text-[11px] text-muted-foreground">{color.usage}</span>
              </CardContent>
            </Card>
          ))}
        </div>
        <Card>
          <CardContent className="flex flex-col gap-3">
            <p className="text-2xl font-semibold tracking-[-0.02em]">Display heading · 24px semibold</p>
            <p className="text-[15px] font-semibold tracking-[-0.01em]">Panel title · 15px semibold</p>
            <p className="text-sm leading-relaxed text-foreground">Body text · 14px regular. Used for descriptions and finding summaries.</p>
            <p className="text-[13px] leading-relaxed text-muted-foreground">Secondary text · 13px muted. Used for explanations and metadata.</p>
            <p className="text-[11px] font-medium uppercase tracking-[0.1em] text-subtle">Overline label · 11px uppercase</p>
            <p className="font-mono text-[13px] text-foreground">Mono · fnd_3f2c9a10 · CVE-2024-1234 · 0.86 confidence</p>
          </CardContent>
        </Card>
      </Section>

      <Section title="Buttons and inputs" description="One primary action per view. Secondary, outline and ghost variants for everything else.">
        <Card>
          <CardContent className="flex flex-col gap-6">
            <div className="flex flex-wrap items-center gap-2">
              <Button>
                <Plus aria-hidden="true" />
                Primary
              </Button>
              <Button variant="secondary">Secondary</Button>
              <Button variant="outline">Outline</Button>
              <Button variant="ghost">Ghost</Button>
              <Button variant="destructive">Destructive</Button>
              <Button variant="link">Link</Button>
              <Button disabled>Disabled</Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm">Small</Button>
              <Button size="default">Default</Button>
              <Button size="lg">Large</Button>
              <Button size="icon" variant="secondary" aria-label="Add item">
                <Plus />
              </Button>
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ds-email">Email</Label>
                <Input id="ds-email" type="email" placeholder="analyst@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ds-severity">Severity filter</Label>
                <Select id="ds-severity" defaultValue="high">
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </Select>
              </div>
              <div className="flex flex-col gap-1.5 md:col-span-2">
                <Label htmlFor="ds-note">Analyst note</Label>
                <Textarea id="ds-note" placeholder="Add context for the remediation owner…" />
              </div>
              <div className="flex flex-col gap-1.5 md:col-span-2">
                <Label htmlFor="ds-invalid">Invalid state</Label>
                <Input id="ds-invalid" aria-invalid="true" defaultValue="not-an-email" />
                <p className="text-xs text-[#ff9a9d]">Enter a valid email address.</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </Section>

      <Section title="Severity and status indicators" description="Severity describes impact. Verification describes how sure SURFACE is. They are never merged.">
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Severity indicators</CardTitle>
              <CardDescription>Color, icon and label always appear together.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center gap-2">
              {SEVERITIES.map((severity) => (
                <SeverityBadge key={severity} severity={severity} />
              ))}
              <SeverityBadge severity="critical" score={94} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Verification and workflow states</CardTitle>
              <CardDescription>Verified facts, inferred links and hypothetical paths are visually distinct.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex flex-wrap gap-2">
                {VERIFICATIONS.map((status) => (
                  <VerificationBadge key={status} status={status} />
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-border pt-3">
                <StatusIndicator status="open" />
                <StatusIndicator status="triaged" />
                <StatusIndicator status="in_remediation" />
                <StatusIndicator status="resolved" />
                <StatusIndicator status="accepted_risk" />
              </div>
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-border pt-3">
                <ToneIndicator tone="success" label="Online" />
                <ToneIndicator tone="warning" label="Degraded" />
                <ToneIndicator tone="danger" label="Offline" />
                <ToneIndicator tone="info" label="Checking" />
              </div>
              <div className="flex flex-wrap gap-2 border-t border-border pt-3">
                <Badge>Default</Badge>
                <Badge variant="secondary">Secondary</Badge>
                <Badge variant="outline">Outline</Badge>
                <Badge variant="danger">Danger</Badge>
                <Badge variant="warning">Warning</Badge>
                <Badge variant="info">Info</Badge>
                <Badge variant="success">Success</Badge>
              </div>
            </CardContent>
          </Card>
        </div>
      </Section>

      <Section title="Finding and evidence" description="Finding cards summarize. Evidence panels show provenance so an analyst can check every claim.">
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="flex flex-col gap-3">
            <FindingCard finding={simulatedFinding} simulated score={simulatedAssessment.score} />
            <FindingCard
              finding={{
                ...simulatedFinding,
                id: 'fnd_simulated_0002',
                title: 'Over-permissive service identity can reach billing database (example)',
                category: 'attack_path',
                severity: 'critical',
                verification: 'hypothetical',
                knowledge: 'hypothesis',
                confidence: 0.42,
                status: 'open',
                source: { ...simulatedFinding.source, engine: 'attackmap', source: 'derived (simulated)' },
                affectedEntities: [{ kind: 'identity', id: 'idn_build_runner', label: 'ci-build-runner' }],
              }}
              simulated
            />
          </div>
          <EvidencePanel evidence={simulatedEvidence} simulated />
        </div>
      </Section>

      <Section title="Explainable risk" description="Every score lists its factors and the formula version. Confidence is reported separately.">
        <div className="grid gap-4 lg:grid-cols-2">
          <RiskPanel assessment={simulatedAssessment} title="Risk assessment · simulated finding" />
          <div className="flex flex-col gap-4">
            <Alert variant="warning" title="Hypothetical paths score lower on purpose">
              A hypothetical attack path loses 22 points through the verification adjustment. It stays visible, but it does not outrank a
              verified fact with the same severity.
            </Alert>
            <Alert variant="success" title="Correlated findings count once">
              When two engines report the same weakness on the same entity, prioritization keeps the highest-severity, highest-confidence
              finding as the representative and marks the others as correlated.
            </Alert>
            <Alert variant="info" title="AI explanations are optional and grounded">
              When an AI explanation is enabled, it cites only evidence ids supplied by SURFACE. An answer that cites unknown evidence is marked
              ungrounded.
            </Alert>
          </div>
        </div>
      </Section>

      <Section title="Graph and tables" description="Cytoscape.js container for relationships. Tables for dense, scannable data.">
        <div className="flex flex-col gap-4">
          <GraphContainer graph={simulatedGraph} simulated />
          <Card>
            <Table>
              <TableCaption>Simulated rows for layout only.</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>Finding</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Verification</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {SEVERITIES.slice(0, 3).map((severity) => (
                  <TableRow key={severity}>
                    <TableCell className="font-medium">Simulated finding · {severity}</TableCell>
                    <TableCell>
                      <SeverityBadge severity={severity} />
                    </TableCell>
                    <TableCell>
                      <VerificationBadge status="verified" />
                    </TableCell>
                    <TableCell className="tabular font-mono text-muted-foreground">0.8{SEVERITIES.indexOf(severity)}</TableCell>
                    <TableCell>
                      <StatusIndicator status="open" />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        </div>
      </Section>

      <Section title="Dialogs and states" description="Empty, loading and error states explain what happened and what to do next.">
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Dialog</CardTitle>
              <CardDescription>Modal surface for details and confirmation. Escape closes the dialog.</CardDescription>
            </CardHeader>
            <CardContent>
              <Dialog>
                <DialogTrigger asChild>
                  <Button variant="secondary">Open dialog</Button>
                </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Rebuild exposure chains</DialogTitle>
                    <DialogDescription>
                      Chain construction reads normalized relationships and findings for this organization. It never contacts external targets.
                    </DialogDescription>
                  </DialogHeader>
                  <DialogFooter>
                    <Button variant="ghost">Cancel</Button>
                    <Button>Confirm</Button>
                  </DialogFooter>
                </DialogContent>
              </Dialog>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Loading states</CardTitle>
              <CardDescription>Skeletons keep layout stable while data loads.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex items-center gap-3">
                <Skeleton className="size-9" />
                <div className="flex flex-1 flex-col gap-2">
                  <Skeleton className="h-3 w-1/2" />
                  <Skeleton className="h-2.5 w-3/4" />
                </div>
              </div>
              <LoadingState rows={1} className="border-t border-border px-0 pb-0" />
            </CardContent>
          </Card>
          <EmptyState
            icon={<Inbox aria-hidden="true" />}
            title="No evidence attached"
            description="This item has no evidence records. SURFACE does not treat unsupported claims as verified."
          />
          <ErrorState
            title="Findings are not available"
            message="The API returned an error. Check that the server is running and retry."
            onRetry={() => undefined}
          />
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Alerts</CardTitle>
              <CardDescription>Four tones: info, warning, danger and success.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <Alert variant="info" title="Informational">Cyan marks intelligence context, not danger.</Alert>
              <Alert variant="warning" title="Warning">Amber marks something to check.</Alert>
              <Alert variant="danger" title="Danger">Crimson marks confirmed or serious risk.</Alert>
              <Alert variant="success" title="Verified or resolved">Green marks verified facts and resolved items.</Alert>
            </CardContent>
            <CardFooter>
              <FileSearch className="size-4 text-subtle" aria-hidden="true" />
              <span className="text-xs text-subtle">Footer actions sit in a bordered strip.</span>
            </CardFooter>
          </Card>
        </div>
      </Section>
    </div>
  );
}

function Section({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-0.5">
        <h3 className="text-base font-semibold tracking-[-0.015em] text-foreground">{title}</h3>
        <p className="text-[13px] text-muted-foreground">{description}</p>
      </div>
      {children}
    </section>
  );
}
