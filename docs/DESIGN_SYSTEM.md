# SURFACE — Design System (v1.1, Editorial Security Intelligence)

Tokens live in `apps/web/src/index.css`. Primitives live in `apps/web/src/components/ui`; security-specific components live in `apps/web/src/components/domain`. Shared engine metadata lives in `apps/web/src/lib/engines.ts`. The system is exercised by the web test suite and the SURFACE 1.1 visual QA record in `artifacts/surface-1-1/visual-qa.md`.

## 1. Direction

SURFACE reads like an editorial security briefing, not a generic analytics dashboard.

- **Warm graphite and stone.** The canvas is a warm near-black; panels are slightly lighter stone with hairline rules. Surfaces feel printed, not glassy.
- **One accent, used sparingly.** Burnt orange/vermilion marks the primary action, active navigation, section overlines and editorial figures. Engine hues stay muted and inside the same warm family.
- **Typography carries hierarchy.** IBM Plex Serif for display headings and large figures, IBM Plex Sans for interface copy, IBM Plex Mono for ids, hashes, overlines, algorithm versions and data labels. All three are bundled locally through `@fontsource`.
- **Editorial composition.** Open layouts, hairline section rules, inline statistics, asymmetric two-column bands, ruled lists and quiet inset panels are preferred over repeating the same bordered card for every item.
- **Color is never the only signal.** Severity, verification, status and confidence always pair color with a label and/or icon. Hypothetical uses a dashed border.
- **Data stays legible.** Tabular numerals for scores and counts; no decorative chart has been added; every figure shown comes from the API or the deterministic formula.
- **Motion is restrained.** Short fades and 1 px lifts only; everything collapses under `prefers-reduced-motion`.

Avoid: neon, glow, glassmorphism, multicolor gradients, decorative sparklines, invented metrics, dashboard sameness, and four unrelated engine themes.

## 2. Tokens

All tokens are declared in `:root` and mapped into Tailwind's `@theme inline` block, so utilities such as `bg-card`, `text-muted-foreground`, `border-rule-strong`, `text-engine-attackmap`, `bg-primary-soft` and `shadow-float` resolve from tokens.

### Surfaces and text

| Token | Value | Use |
| --- | --- | --- |
| `--background` | `#100f0d` | Page canvas |
| `--sidebar` | `#0c0b09` | Desktop navigation sidebar |
| `--card` | `#171613` | Panels and cards |
| `--surface-2` | `#1f1d19` | Nested rows, evidence blocks, well fills |
| `--surface-3` | `#292620` | Active nav item, secondary controls, meters |
| `--muted` | `#1b1a16` | Quiet fills |
| `--foreground` | `#f2ede3` | Primary text (warm paper) |
| `--muted-foreground` | `#aaa294` | Secondary text |
| `--subtle` | `#847d70` | Overlines and metadata |
| `--border` / `--border-strong` | `#2c2923` / `#464035` | Hairlines / controls and emphasis |
| `--rule` / `--rule-strong` | `rgba(242,237,227,.11)` / `.26` | Editorial section rules |
| `--shadow-panel` | `0 1px 0 rgba(255,255,255,.035) inset, 0 22px 48px -30px rgba(0,0,0,.95)` | `paper-panel`, elevated cards |
| `--shadow-float` | `0 28px 70px -24px rgba(0,0,0,.92)` | Dialogs |

The body adds two faint radial washes (primary at top-left, info at top-right) and a 2.8%-opacity SVG paper grain via `body::before`. No orbs, no glow.

### Accent and semantic colors

| Token | Value | Text token | Use |
| --- | --- | --- | --- |
| `--primary` / `--primary-hover` | `#e25b2f` / `#f06a3d` | `--primary-foreground` `#1c0f09` | Primary action, active nav, section overlines |
| `--primary-soft` | `rgba(226,91,47,.12)` | — | Active nav tint, selected sample stop |
| `--danger` | `#e05243` | `--danger-text` `#f2a49b` | Critical, errors, destructive |
| `--warning` | `#d9a441` | `--warning-text` `#eccb8b` | Warnings, hypothetical, triaged |
| `--info` | `#78a7b3` | `--info-text` `#a9ccd5` | Informational, inferred, in remediation |
| `--success` | `#82ad80` | `--success-text` `#b0d3ad` | Verified, resolved, online |
| `--severity-high` | `#e98a5c` | — | High severity accent |
| `--ring` | `rgba(226,91,47,.72)` | — | Focus ring |

Each semantic color also has a `*-soft` variant at roughly 13% alpha for badge and alert backgrounds. `*-text` variants exist because the raw semantic colors are tuned for fills and borders, not for small text on dark stone.

### Engine identities

Each engine owns one muted accent plus a shared mono label and dot (`EngineTag`). The engine masthead (`EngineMasthead`) opens every engine workspace with a 3 px accent rule, a number (`01`–`04`), the engine name in display serif, a tagline, workspace-specific meta and an explicit evidence-model note.

| Engine | Token | Value | Domain | Evidence model (shown in UI) |
| --- | --- | --- | --- | --- |
| VULNTRACE | `--engine-vulntrace` | `#e8754a` | Software supply chain | Live OSV.dev advisories matched to exact manifest versions |
| PRIVILEGE | `--engine-privilege` | `#d9a441` | Identity and access | Uploaded access snapshot evaluated by documented rules; no live IdP |
| ATTACKMAP | `--engine-attackmap` | `#78a7b3` | Infrastructure paths | Imported model plus explicit relationships; bounded modeled paths, no scanning |
| GHOSTPRINT | `--engine-ghostprint` | `#8fb28c` | Digital exposure | Authorized imported observations, masked and rule-evaluated; no collection |

### Typography and radius

| Token | Value |
| --- | --- |
| `--font-display` | `'IBM Plex Serif', 'Iowan Old Style', Georgia, 'Times New Roman', serif` |
| `--font-sans` | `'IBM Plex Sans', 'Segoe UI', system-ui, -apple-system, sans-serif` |
| `--font-mono` | `'IBM Plex Mono', ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace` |
| `--radius` / `--radius-sm` | `0.4rem` / `0.25rem` (Tailwind: `rounded-lg`, `rounded-md`, `rounded-sm`, `rounded-xl`) |

`h1`, `h2`, `h3` default to Plex Serif with `-0.02em` tracking; buttons, inputs, badges and tables stay in Plex Sans; mono is used for ids, versions, overlines and technical labels. A global print stylesheet hides navigation and expands main content for reports.

### Utilities (`@layer utilities`)

| Class | Purpose |
| --- | --- |
| `.section-overline` / `.section-overline-quiet` | 10 px mono uppercase overline (primary / subtle) |
| `.figure-display` | Large serif figure with lining tabular numerals |
| `.tabular` | Tabular numerals |
| `.paper-panel` | Ruled panel: strong border, top-light wash, panel shadow |
| `.panel-quiet` | Low-contrast inset block for secondary information |
| `.surface-gradient` | Restrained top-light wash |
| `.surface-grid` | Fine dot field behind graph canvases and the landing hero |
| `.rule-top`, `.editorial-rule` | Hairline / 2 px editorial top rules |
| `.dialog-overlay`, `.dialog-content`, `.animate-rise` | Radix dialog overlay/content and entrance |
| `.link-rule` | Print-like underline that grows on hover |
| `.text-balance` | Balanced wrapping for display headings |
| `.scrollbar-thin` / `.scrollbar-none` | Scrollbar treatment for nav strips and tables |
| `.skeleton-shimmer` | Skeleton loading animation |

## 3. Semantics

### Severity (impact)

| Severity | Color | Icon | Base points |
| --- | --- | --- | --- |
| Critical | `danger` fill / border, `danger-text` | Octagon alert | 70 |
| High | `severity-high` | Shield alert | 52 |
| Medium | `warning` | Triangle alert | 34 |
| Low | `info` | Circle alert | 18 |
| Info | Graphite (`subtle`) | Info | 6 |

`SeverityBadge` shows label + icon. On real findings, advisory severity and risk priority are separate: `SeverityBadge` and a neutral `Risk <score>` chip. Risk bands use the same thresholds as the model: critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 20, info < 20. Severity is never merged with the score.

### Verification (certainty)

| Status | Knowledge | Tone | Icon |
| --- | --- | --- | --- |
| Verified | Fact | `success` | `BadgeCheck` |
| Inferred | Inference | `info` | Flask |
| Hypothetical | Hypothesis | `warning`, dashed border | Dashed circle |
| Unverified | Hypothesis | Graphite | Shield-question |

### Workflow (`StatusIndicator`)

Open (`danger` dot + `danger-text`), Triaged (`warning`), In remediation (`info`), Resolved (`success`), Accepted risk / False positive (graphite).

### Confidence

`ConfidenceMeter` is a thin `info` bar with a percentage and `role="meter"`. It is always separate from severity and never uses danger colors. Confidence never changes a risk score.

## 4. Components

### Primitives — `src/components/ui`

| Component | Notes |
| --- | --- |
| `Button` | `default` (burnt orange with a subtle pressed state), `secondary`, `outline`, `ghost`, `destructive`, `link`; sizes `sm`, `default`, `lg`, `icon`, `icon-sm`; `asChild`. |
| `Input`, `Textarea`, `Select`, `Label` | Stone well fill, strong border, primary-tinted focus ring, `aria-invalid` danger border. |
| `Card` (+ Header, Title, Description, Content, Footer) | Stone panel with hairline border, soft top-light and panel shadow; tighter spacing than v1.0. |
| `Badge` | `default`, `secondary`, `outline`, `danger`, `warning`, `info`, `success`; token text tones, small radius, caps. |
| `Alert` | `info`, `warning`, `danger`, `success` with icon, token text colors and optional title. |
| `Table` | Horizontal scroll wrapper, mono uppercase headers, ruled rows. |
| `Dialog` | Radix dialog with `.dialog-overlay` blur, `.dialog-content` entrance, `shadow-float`, focus trap and Escape from Radix; single constrained grid column so long ids wrap at 390 px. |
| `Skeleton`, `Spinner`, `LoadingState` | Shimmer blocks; `LoadingState` announces via `role="status"`. |
| `EmptyState`, `ErrorState` | Dashed quiet panel with optional action; error panel with retry. |
| `Editorial` (`SectionHeading`, `InlineStat`) | Section heading (overline + serif title + optional description) and inline label/figure stat used across pages. |

### Domain — `src/components/domain`

| Component | Purpose |
| --- | --- |
| `EngineTag` | Engine dot (`--engine-*`) + mono label |
| `EngineMasthead` | Editorial engine opening: accent rule, index, serif title, tagline, evidence-model note, meta row, action slot, optional children (sample pointer) |
| `GuidedInvestigation` | Command Center's six-stop guided investigation linking a vulnerability finding, risky access, modeled path, exposure observation, cross-engine narrative and What-If scenario; buttons open the matching workspace |
| `SeverityBadge`, `VerificationBadge` | Severity and verification labels with icons and honest hints |
| `StatusIndicator`, `ToneIndicator` | Workflow status; generic live dot |
| `ConfidenceMeter` | Confidence bar with meter semantics |
| `FindingCard` | Accent stripe, severity badge, separate `Risk <score>` chip, verification, status, title, description, entities, evidence count, time, confidence; `simulated` tag when applicable |
| `FindingDetailDrawer` | At-a-glance strip keeping severity, verification, confidence and risk priority distinct, followed by numbered sections: `01` why the finding exists, `02` why this priority (`RiskPanel`), `03` connected entities, `04` recommended remediation, `05` what-if simulation, `06` supporting evidence, plus triage, asset context and assessment history. Preserves engine-specific facts: VULNTRACE advisory/CVE/CVSS/path, PRIVILEGE rule/snapshot facts/inferred-risk notice, ATTACKMAP potential-path notice with transitions/provenance and missing conditions, GHOSTPRINT rule/masked observation/limits |
| `EvidencePanel` | Provenance list: safe external source link, record id, SHA-256 prefix, verification, collection time; honest empty state |
| `RiskPanel` | Score, band, verification, confidence, previous-score chip, factors and step-by-step breakdown with algorithm version |
| `AssetContextDialog` | Edit criticality, environment, owner and context for one asset; shows saved note, risk panel, history and linked findings |
| `GraphContainer` | Cytoscape canvas on the `.surface-grid` dot field with the warm palette: asset/info blue, service sage, identity gold, package stone, vulnerability vermilion, role muted violet, permission muted gold. Verification line styles: verified solid sage, inferred dashed blue, hypothetical dotted gold, unverified dashed stone. Zoom/fit, legend, optional selection callback and "Simulated graph" label |
| `DependencyGraph` | Lazy VULNTRACE dependency graph with search, vulnerable-only and direct-only filters, node detail with path, advisories, fixed versions and linked findings; explicitly dependency relationships, not attack paths |
| `AuthPanel` | Combined sign-in / create-workspace panel split layout on auth routes |
| `AppShell` | Grouped sidebar shell (see §5) |

### Pages

- **Landing** (`#/`): editorial hero with evidence-chain panel, four-step "For judges" strip, engine sections (Reads / Output), Intelligence Core pipeline and principles, seven-stop fictional `Guided investigation` tabs (Command Center, Vulnerability finding, Risky access, Modeled path, Digital exposure, Cross-engine narrative, What-if remediation) with previous/next, capabilities, "What is real, what is modeled" three-column disclosure (verified / inferred / simulated, OSV, no AI in product), principles and footer.
- **Command Center** (`#/overview`): executive briefing. Paper-panel hero with four emphasis figures (`data-testid="cc-metrics"`, including `Active findings`), four quieter secondary stats, a "Most important exposure" spotlight when no filters are active, `GuidedInvestigation`, ruled coverage and limitations note, four engine summaries with accent bars, a filterable priority feed (ruled rows, serif rank, `EngineTag`, risk label), recent activity and "Do next". No overall security score is computed.
- **VULNTRACE** (`#/vulntrace`): engine masthead, upload card (sample file pointer), scan history, scan detail with coverage/warnings, metric tiles and Inventory / Graph / Findings tabs.
- **PRIVILEGE** (`#/privilege`): engine masthead, JSON/CSV import with rejection issues, history, access model tabs (Users, Roles, Permissions, Assignments), findings and rules.
- **ATTACKMAP** (`#/attackmap`): engine masthead, model import, infrastructure map with filters and node detail, ranked potential paths, path detail (transitions, provenance, evidence, missing conditions, assumptions, defensive options), what-if panel and rules/limits.
- **GHOSTPRINT** (`#/ghostprint`): engine masthead, observation import with local preview/validation/confirmation, exposure overview, findings, exposure details (observed / why it matters / known / uncertain / action), coverage/freshness and ruleset.
- **Exposure Center** (`#/exposure`): summary panel ("One priority list across four engines") with workspace/role/model meta and toolbar actions, ranked priority rows, filters, "Group by asset", "Assets & context", finding drawer and JSON/Markdown export.
- **Intelligence Graph** (`#/graph`): stored entities and evidence-backed relationships with search, engine/entity/relationship/evidence filters, hide-isolated toggle, selected-entity detail and a cross-engine entities section that states a shared asset is not an attack path.
- **Exposure Narratives** (`#/narratives`): deterministic cross-engine narratives with steps, known/unknown facts, confidence, verification, actions and drill-down links.
- **Remediation** (`#/remediation`): unified queue, detail form; closing a finding (`resolved`, `accepted_risk`, `false_positive`) requires an explicit confirmation step that explains loss of priority and possible ATTACKMAP reconciliation.
- **What-If Studio** (`#/whatif`): three-step workflow rail (current state, proposed actions, simulated outcome), read-only warning, action picker, before/after comparison, affected chains/assets/paths, assumptions and reset.
- **Reports** (`#/reports`): report masthead, section jump navigation (`Report sections`) and the full report sections (summary, distribution, coverage, infrastructure, digital exposure, priorities, potential paths, simulation, cross-engine, assets, evidence, remediation, methodology, limitations) with JSON/Markdown downloads and print CSS.
- **Auth, legal, gate**: split auth layout, Privacy Policy, Terms of Service, guest gate.

## 5. Layout and shell

- Content width `max-w-6xl` (`1152px`); main padding `20px` mobile, `28px`/`32px` desktop.
- **Desktop sidebar** (`lg` and up, ≥1024 px): 264 px sticky column on `--sidebar`, ruled right border. Brand block ("SURFACE" serif + mono descriptor), signed-in card (user name, role, "organization-scoped"), grouped navigation, and a footer with measured API status and risk model version. Groups:
  - **Workspace** — Command Center
  - **Engines** — VULNTRACE, PRIVILEGE, ATTACKMAP, GHOSTPRINT
  - **Intelligence** — Exposure Center, Intelligence Graph, Exposure Narratives
  - **Action** — Remediation, What-If Studio
  - **Reporting** — Reports
- Active navigation uses a primary-soft fill, a 2 px primary bar, primary icon and foreground text; inactive items are muted with a hover shift. `aria-current="page"` is set.
- **Top bar**: breadcrumb (`<Group> / <Page>`, for example `ENGINES / VULNTRACE`; hidden below `lg`), API connection indicator, and the single account `<details>` menu showing the workspace name on every viewport (name, email, role, workspace, sign out; closes on Escape and outside click).
- **Mobile navigation** (<1024 px): a horizontally scrollable strip named `Primary mobile` with group separators above the content; every destination stays reachable, nothing is hidden behind a collapsed menu. No horizontal page overflow at 375 px.
- Headers: skip link, editorial page header with a mono group overline (`Workspace briefing`, `Engine workspace`, `Intelligence`, `Action workflow`, `Reporting`), serif `h1` equal to the page label and a contextual description. Engine pages keep the header and add `EngineMasthead` as the first content block.
- Radii: 4 px controls, 6 px nested blocks, 6–10 px cards, 10 px dialogs.
- Dialogs are single-column grids sized to the viewport with internal scroll.

## 6. Motion

- Route change: brief fade with the new page rising 4 px (`AnimatePresence` + `MotionConfig reducedMotion="user"`).
- Dialogs: 160 ms overlay/content fade and 0.985 → 1 scale (`.dialog-content`).
- Hover: 1 px lift or border/text color shift; nav and button transitions 150 ms.
- Primary button has a 1 px pressed translate.
- `prefers-reduced-motion: reduce` collapses all animation and transition durations to 0.01 ms and disables smooth scrolling; framer-motion is set to `reducedMotion="user"`. Nothing animates continuously except the live dot (`success` ping) and skeleton shimmer.

## 7. Accessibility

- Skip link to `#surface-main`; focus always visible with a 2 px primary ring and 2 px offset.
- One `h1` per page, equal to the page label; sections use `h2`/`h3` in order. Dialog titles are display serif but remain Radix `DialogTitle`.
- Landmarks: `<nav aria-label="Primary">`, `<nav aria-label="Primary mobile">`, `<nav aria-label="Report sections">`, `<main id="surface-main">`, `role="tablist"` for the landing's investigation stops with `aria-selected`/`aria-controls` and labelled panel; decorative numbers/cues are `aria-hidden` so tab names stay clean.
- Status is never conveyed by color alone; severity and verification pair icon + label.
- Controls keep text labels or `aria-label`; icon-only buttons carry labels. Findings cards are keyboard operable. Destructive/closing remediation updates require explicit confirmation.
- Graph canvases are scrollable regions with text-based node detail panels and a legend; all information also exists in text form.

## 8. Rules for contributors

1. Use tokens; do not add new hex values in components. Graph canvas colors live in `graph-container.tsx` and are documented in §4.
2. Never present simulated data without the **Simulated** label. Keep fixtures in `src/fixtures/simulated.ts` and out of organization APIs. The landing walkthrough is local, static and labelled fictional.
3. A new security concept gets a label + icon + color mapping, documented here.
4. Do not show a number unless the API measured it or the deterministic formula produced it. No overall security score.
5. Prefer existing primitives and shared editorial components (`SectionHeading`, `InlineStat`, `EngineMasthead`, `EngineTag`) before adding new ones.
6. Keep four concepts distinct: severity (impact), verification (certainty), confidence (evidence reliability) and risk priority (remediation heuristic). Confidence never changes a score or band; no score is a probability of compromise.
7. Long ids, hashes, URLs and CVSS vectors must wrap (`break-words`, `[overflow-wrap:anywhere]`) and must not create page-level horizontal overflow at 375 px.
8. Graph and chain wording stays honest: dependency edges and connected components are not confirmed attack paths; ATTACKMAP paths always carry the potential-path disclaimer and are never `verified`.
9. Simulations are labelled "Simulation only" / "Simulated result" and never overwrite stored data. Imported model relationships are declared facts, not live-verified observations.
10. New pages follow the page-header pattern (overline, serif `h1` equal to the navigation label, short description) and lazy-load through the router.
