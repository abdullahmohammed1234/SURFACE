# SURFACE — Design System

Tokens live in `apps/web/src/index.css`. Components live in `apps/web/src/components/ui` (primitives) and `apps/web/src/components/domain` (security-specific). The running app shows every component at `/#/design`.

## 1. Direction

SURFACE looks like an enterprise security console, not a generic analytics dashboard.

- **Dark-first.** Near-black canvas, graphite panels, one-pixel borders, restrained depth.
- **Color has meaning.** Crimson is reserved for danger and the single primary action. Amber = warning or unmodeled certainty. Cyan = informational intelligence and inferred links. Green = verified or resolved.
- **Calm surfaces.** Subtle gradients only on the intro panel and panel headers. Grid pattern only behind graph canvases. No neon, no glow, no decorative charts.
- **Color is never the only signal.** Severity and verification always pair color with a label and an icon. Hypothetical uses a dashed border.
- **Data is legible.** Tabular numerals for scores and counts, monospace for ids, hashes and algorithm versions.
- **Motion is purposeful.** 150–200 ms fades and 1 px lifts. All motion respects `prefers-reduced-motion`.

Avoid: glowing borders, multicolor gradients, decorative sparklines, fake metrics, crowded layouts, cards inside cards inside cards.

## 2. Tokens

| Token | Value | Use |
| --- | --- | --- |
| `--background` | `#08090b` | Page canvas |
| `--card` | `#0e1014` | Panels |
| `--surface-2` | `#14171d` | Nested rows, evidence blocks, chips |
| `--surface-3` | `#1b2028` | Active nav item, secondary buttons, meters |
| `--border` / `--border-strong` | `#21262f` / `#303846` | Dividers / controls and emphasis |
| `--foreground` | `#eef1f5` | Primary text |
| `--muted-foreground` | `#8b94a3` | Secondary text |
| `--subtle` | `#626c7c` | Overlines, metadata |
| `--primary` / `--primary-hover` | `#e0464b` / `#ef5a5f` | Primary action, brand mark |
| `--danger` | `#e5484d` | Critical, destructive, errors |
| `--warning` | `#f5a524` | Warnings, hypothetical, triaged |
| `--info` | `#3ec7e0` | Informational, inferred, in remediation |
| `--success` | `#3dd68c` | Verified, resolved, online |
| `--radius` | `0.625rem` | Cards and panels (sm: 6px, md: 8px, xl: 14px) |
| `--font-sans` | Inter → system UI stack | All UI text |
| `--font-mono` | JetBrains Mono → system mono | Ids, hashes, scores, versions |

Soft variants (`--danger-soft`, `--warning-soft`, `--info-soft`, `--success-soft`) are 12% tints for badge and alert backgrounds. Each semantic token is mapped into Tailwind's `@theme inline` block, so `bg-card`, `text-muted-foreground`, `border-border-strong`, `text-info` and similar utilities work directly.

## 3. Semantics

### Severity (impact)

| Severity | Color | Icon | Base points |
| --- | --- | --- | --- |
| Critical | Crimson (`danger/50` border + 15% fill) | Octagon alert | 70 |
| High | Orange-red | Shield alert | 52 |
| Medium | Amber | Triangle alert | 34 |
| Low | Cyan | Circle alert | 18 |
| Info | Graphite | Info | 6 |

`SeverityBadge` shows label + icon (+ an optional score prop used on the design-system page). On real findings, advisory severity and risk priority are shown as two separate chips: `SeverityBadge` (advisory severity) and a neutral `Risk <score>` chip (risk priority score). `severityAccent(severity)` returns the left-edge stripe class used by `FindingCard`. Risk bands (from the risk assessment) use the same labels and colors as severity: critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 20, info < 20.

### Verification (certainty)

| Status | Knowledge | Variant | Visual |
| --- | --- | --- | --- |
| Verified | Fact | Green | `BadgeCheck` |
| Inferred | Inference | Cyan | Flask icon |
| Hypothetical | Hypothesis | Amber, **dashed border** | Dashed circle |
| Unverified | Hypothesis | Graphite | Shield-question |

### Workflow (`StatusIndicator`)

Open (crimson dot), Triaged (amber), In remediation (cyan), Resolved (green), Accepted risk / False positive (graphite).

### Confidence

`ConfidenceMeter` is a thin cyan bar with a percentage and a `role="meter"`. It is always visually separate from severity and uses a neutral informational tone, never danger colors.

## 4. Components

### Primitives — `src/components/ui`

| Component | Notes |
| --- | --- |
| `Button` | Variants: `default` (crimson), `secondary`, `outline`, `ghost`, `destructive`, `link`. Sizes: `sm`, `default`, `lg`, `icon`, `icon-sm`. Supports `asChild`. |
| `Input`, `Textarea`, `Select`, `Label` | Graphite well fill, strong border, crimson-tinted focus ring, `aria-invalid` turns the border crimson. Select includes a custom chevron. |
| `Card` (+ Header, Title, Description, Content, Footer) | Panel surface with inset highlight and soft shadow. |
| `Badge` | Variants: `default`, `secondary`, `outline`, `danger`, `warning`, `info`, `success`. Uppercase 11px. |
| `Table` (+ Header, Body, Row, Head, Cell, Caption) | Horizontal scroll wrapper, uppercase 11px headers, row hover. |
| `Dialog` (+ Trigger, Content, Header, Footer, Title, Description, Close) | Radix dialog, blurred overlay, focus trap and Escape handling from Radix. Content is a single constrained grid column (`grid-cols-1`), so long ids/vectors wrap inside the panel on narrow screens; the close button has a visible bordered surface and a 40 px reserved header padding. |
| `Alert` | `info`, `warning`, `danger`, `success` with matching icon and optional title. |
| `Skeleton`, `Spinner`, `LoadingState` | Shimmer skeleton blocks; `LoadingState` announces via `role="status"`. |
| `EmptyState`, `ErrorState` | Dashed empty panel with optional action; error panel with retry. |

### Domain — `src/components/domain`

| Component | Purpose |
| --- | --- |
| `SeverityBadge` | Severity label + icon + optional score |
| `VerificationBadge` | Verification status with honest hover/expanded hint |
| `StatusIndicator`, `ToneIndicator` | Workflow status; generic live dot |
| `ConfidenceMeter` | Confidence bar with meter semantics |
| `FindingCard` | Finding summary: accent stripe, advisory severity badge, separate `Risk <score>` chip when an assessment exists, verification, status, title, description, source, entities, evidence count, time, confidence. Accepts `simulated` to show the "Simulated" tag |
| `FindingDetailDrawer` | Full risk details dialog: triage control, why the finding exists (advisory, CVE, CVSS, severity source, dependency path, source link; for PRIVILEGE: rule, rules version, snapshot facts, inferred-risk notice and recommendation; for ATTACKMAP `attack_path`: potential-path notice, path rules version, entry/destination, modeled transitions with provenance, supporting findings, missing conditions), risk assessment (`RiskPanel` with breakdown and previous-score chip), asset context card with edit action, connected entities (asset, package, identity/role/permission, chains with lifecycle status and a note that a connected component is not a confirmed attack path), recommended remediation (path defensive options for ATTACKMAP), what-if simulation (VULNTRACE package findings only) and supporting evidence |
| `EvidencePanel` | Provenance list: source link, record id, SHA-256 prefix, verification, collection time. Links pass through `safeExternalUrl` (only `https:`) and open with `rel="noreferrer noopener"`. Honest empty state |
| `RiskPanel` | Score, risk band, verification, confidence, previous-score comparison chip when present, the full factor list with formula version and the step-by-step calculation breakdown (`buildRiskBreakdown`) |
| `AssetContextDialog` | Edit criticality, environment, owner and persisted context for one asset (opened from a finding) or pick any asset first (opened from Exposure Center). Shows saved note, risk panel, assessment history and linked findings; saving recalculates and refreshes data |
| `GraphContainer` | Cytoscape.js canvas with kind colors (service green, role purple, permission gold, package and identity tones), verification line styles, zoom/fit controls, legend, optional selection callback and optional "Simulated graph" label. Shared by Intelligence Graph, ATTACKMAP map and Design system; loaded through lazy chunks |
| `DependencyGraph` | Lazy VULNTRACE dependency graph for one scan: search, vulnerable-only and direct-only toggles, breadth-first layout, truncation banner, node detail with dependency path, evidence edge count, advisories (safe URLs), fixed versions and linked finding buttons. Clearly labeled as dependency relationships, not attack paths |
| `AuthPanel` | Sign-in and workspace registration for the Exposure Center and VULNTRACE |
| `AppShell` | Sidebar (desktop) / compact icon bar (mobile), page header, API status, "P3 · VULNTRACE + PRIVILEGE + ATTACKMAP" badge, eight navigation items |

### Pages

- **Overview** (`#/overview`): "One intelligence core for multiple exposure engines." Persisted metrics (open exposures, chains, assets, "Scans & imports" with engine-aware hint), "Open findings by engine" chips, severity and category distribution, highest-priority exposures with engine badges, latest activity (scan or import, engine-aware) and engine cards (VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT implemented). Engine cards fade in with a 40 ms stagger.
- **VULNTRACE** (`#/vulntrace`): upload card, scan history, scan detail with coverage/warnings, metric tiles, tabs for Inventory, Graph (`DependencyGraph`) and Findings. On mobile the result tabs shorten without hiding functions.
- **PRIVILEGE** (`#/privilege`): import card (JSON/CSV), rejection issue panel, import history and detail with coverage/counts/warnings, access model tabs (Users, Roles, Permissions, Assignments), findings list and rules card.
- **ATTACKMAP** (`#/attackmap`): import card (JSON/CSV, accepted-formats details, rejection issues), import history and detail with coverage/counts/warnings/SHA-256, infrastructure map card (lazy `GraphContainer`, search, entity type, relationship type, internet-only and hide-isolated filters, node detail with model fields/provenance/evidence/findings), ranked potential paths list with score/severity/status/verification, path detail (score explanation and context, every transition with provenance and evidence, supporting findings with advisories/fixed versions, missing conditions, assumptions, defensive remediation actions with Simulate buttons, link to stored finding), what-if panel (Simulation only, before/after/eliminated/remaining, score changes, unresolved findings, assumptions), rules and limits card.
- **Exposure Center** (`#/exposure`): ranked priority rows (risk score, risk band, engine badge, confidence, finding severity when it differs, chain/transitive/direct/correlated badges, verification, status), search, engine filter, risk/verification/status/type filters, "Group by asset" toggle, "Assets & context" dialog button, finding drawer and report export. Rows stack their score column on the right and wrap badges at 390 px without horizontal overflow.
- **Intelligence Graph** (`#/graph`): stored entities and evidence-backed relationships, search, engine filter (VULNTRACE, PRIVILEGE, ATTACKMAP), entity type, relationship type and evidence status filters, hide-isolated toggle, selected-entity detail (verification, evidence counts, findings) and a cross-engine entities section that states a shared asset is not an attack path. ATTACKMAP potential paths are described as separate ranked paths, not exposure chains.
- **Reports** (`#/reports`): full report view (executive summary, coverage, ATTACKMAP infrastructure inventory and coverage, potential attack paths, optional read-only simulation selector and labeled simulation section, priorities, assets, evidence, remediation, methodology, limitations) with `Download JSON` and `Download Markdown`.
- **Design system** (`#/design`): showcase with clearly labeled simulated fixtures.

## 5. Layout

- Max content width `max-w-6xl`, page padding `20px` mobile / `32px` desktop, section gap `24px` (`gap-6`).
- Sidebar: 240 px, sticky, graphite darker than canvas (`#0a0c0f`). Active item: `surface-3` fill plus a 2 px crimson bar. Eight items: Overview, VULNTRACE, PRIVILEGE, ATTACKMAP, Exposure Center, Intelligence Graph, Reports, Design system. Mobile navigation uses a compact icon bar (`size-7` buttons, `gap-0.5`) that fits 390 px without horizontal overflow.
- Cards in a grid: `gap-4`; two columns from `md` for engines and finding cards, four for status tiles.
- Radii: 6 px controls, 8 px nested blocks, 10 px cards, 14 px dialogs.

## 6. Motion

- Page change: 160 ms opacity + 4 px vertical fade (`AnimatePresence mode="wait"`).
- Card hover (interactive only): 1 px lift, 150 ms.
- Engine cards on Overview: 40 ms staggered entrance.
- Live dot: slow ping only for `success`.
- Reduced motion: all durations collapse to 0.01 ms via media query.

## 7. Accessibility

- Focus is always visible (`:focus-visible` 2 px ring).
- Icons are decorative unless they carry meaning; meaningful icons get labels or accompanying text.
- Findings cards are keyboard operable (`role="button"`, Enter/Space) when selectable.
- Status is not conveyed by color alone.
- Dialog focus management comes from Radix.

## 8. Rules for contributors

1. Use tokens; do not hard-code hex values in components (the few accent shades for "high" severity live in `SeverityBadge`).
2. Never present simulated data without the **Simulated** label. Keep fixtures in `src/fixtures/simulated.ts`.
3. A new security concept gets a label + icon + color mapping, documented here.
4. Do not show a number unless the API measured it or the deterministic formula produced it.
5. Prefer existing primitives. Add a new component only when two pages need it.
6. Keep the distinction visible: advisory severity badge, separate risk-priority number/band chip, and confidence meter are never merged into one unlabeled figure.
7. Dialogs and cards that contain long ids, hashes, URLs or CVSS vectors must allow them to wrap (`break-words`, `[overflow-wrap:anywhere]`, `break-all` for labels) and must not create page-level horizontal overflow at 390 px.
8. Graph and chain wording must stay honest: dependency edges and connected components are not confirmed attack paths and are not exploitability analysis. ATTACKMAP potential paths always carry the potential-path disclaimer and never say verified or proof of compromise.
9. PRIVILEGE entities use distinct colors in graphs: role purple, permission gold; service entities are green; a legend entry explains each color.
10. Simulations are labeled "Simulation only" in the UI and report and never overwrite stored data. Imported model relationships are declared facts, not live-verified observations.
