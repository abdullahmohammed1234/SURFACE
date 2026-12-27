# SURFACE — Unified Attack Surface Intelligence

SURFACE is a cybersecurity intelligence platform for Dev Winter of Creativity 2026. It unifies four intelligence engines behind one core:

| Engine | Purpose | Status |
| --- | --- | --- |
| **VULNTRACE** | Software supply-chain vulnerability intelligence | **Implemented (P1, v0.1.0)** |
| **PRIVILEGE** | Identity, access and permission intelligence | **Implemented (P2, v0.1.0) — scoped snapshot slice** |
| **ATTACKMAP** | Infrastructure relationships and potential attack-path analysis | **Implemented (P3, v0.1.0) — authorized model import and bounded path analysis** |
| **GHOSTPRINT** | Organizational digital exposure intelligence | **Implemented (P4, v0.1.0) — authorized observation import and documented rules** |

Engines produce normalized findings. The **Intelligence Core** resolves entities, deduplicates findings, tracks evidence provenance and builds exposure chains. The **Exposure Prioritization Engine** persists explainable, versioned risk assessments for findings, exposure chains and assets, ranks open exposures and supports read-only what-if remediation analysis.

## P5 — product transformation, unified intelligence and authentication

P5 turns the four engines into one cohesive product. The public landing page (`#/`) is shown first to unauthenticated visitors, with working Privacy Policy (`#/privacy`), Terms of Service (`#/terms`) and a combined email/password sign-in / create-workspace flow (`#/signin`). Protected routes are gated by the existing session and never expose organization data to guests. OAuth is **not implemented**; the auth screen says so and shows no fake provider buttons.

- **Command Center** (`#/overview`, the primary workspace): organization-scoped persisted metrics, engine status with latest assessments and highest concern, a filterable priority feed, real recent activity, coverage limitations and next-step links. API: `GET /api/v1/command-center`.
- **Cross-Engine Exposure Narratives** (`#/narratives`): deterministic, evidence-backed correlations generated only from stored shared assets, supported chains and explicit entity links. Each includes engines, evidence, steps, known/unknown facts, confidence/verification and next actions. No proximity-only claims, no external LLM dependency. APIs: `GET /api/v1/narratives`, `GET /api/v1/narratives/:id`.
- **Executive Intelligence Report** (`#/reports`): preserves the existing 10-section server report, adds a live cross-engine intelligence section, and provides print/Save PDF through print CSS.
- **Remediation Command Center** (`#/remediation`): unified filterable/sortable/groupable queue, finding detail, existing status transitions, notes, audit history, role restrictions and existing ATTACKMAP reconciliation. APIs: `GET /api/v1/remediation/queue`, `GET /api/v1/findings/:id/remediation`, `POST /api/v1/findings/:id/remediation/notes`; triage accepts an optional note. Migration 6 adds `finding_remediation_notes`.
- **What-If Studio** (`#/whatif`): add multiple supported read-only remediation actions, compare before/after risk, affected findings/assets/paths and explanations, remove/reset. Session-scoped and clearly simulated; it never mutates persisted findings, assets, evidence or reconciliation. API: `POST /api/v1/what-if/studio`.
- **P5.1 visual foundation**: graphite/stone surfaces with a burnt orange/vermilion accent, locally bundled IBM Plex Serif/Sans/Mono. The P0–P2 "Design system" page was removed in P5.1; component specimens are covered by tests and documented in [docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md).

## SURFACE 1.1 — editorial transformation and judge experience (current)

SURFACE 1.1 is an additive refinement of P5.1. The four engines, Intelligence Core, `surface-risk-0.2` formula, engine rules, migrations 1–6, authentication, organization isolation and security controls are unchanged.

- **Design system:** warm graphite/stone surfaces with hairline editorial rules, burnt orange/vermilion accent, IBM Plex Serif for display, IBM Plex Sans for interface and IBM Plex Mono for technical data, tokenized semantic and engine colors, restrained motion with reduced-motion support. See [docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md).
- **Shell and navigation:** grouped sticky sidebar (Workspace, Engines, Intelligence, Action, Reporting), top bar with breadcrumb, API status and one account menu, mobile scroll strip with group separators, editorial page headers, and a shared `EngineMasthead` on every engine workspace.
- **Command Center:** executive-briefing layout with four emphasis figures, a "Most important exposure" spotlight, a `GuidedInvestigation` panel, coverage/limitations note, four engine summaries, filterable priority feed, recent activity and next steps. No overall security score is computed.
- **Finding detail, graph and workflows:** at-a-glance strip keeping severity, verification, confidence and risk priority distinct; numbered finding sections; graph palette and verification line styles on a dot grid; three-step What-If framing; explicit confirmation before closing a finding in Remediation; report section jump navigation.
- **Judge onboarding:** the public landing page (`#/`) has an editorial hero, a four-step "For judges" strip, four engines, the Intelligence Core and a seven-stop, clearly fictional `Guided investigation` that calls no authenticated APIs. [docs/JUDGE_GUIDE.md](docs/JUDGE_GUIDE.md) is the short path for judges.
- **Sample files:** `docs/examples/vulntrace-demo-package-lock.json`, `docs/examples/privilege-demo.json`, `docs/examples/attackmap-model.json` / `.csv` and `docs/examples/ghostprint-demo.json` / `.csv`.
- **Visual QA:** [artifacts/surface-1-1/visual-qa.md](artifacts/surface-1-1/visual-qa.md), screenshots in `artifacts/surface-1-1/screenshots/`, full 15-route × 5-viewport matrix in `artifacts/surface-1-1/visual-matrix/`. That capture used a local mock OSV server against workspace data seeded through real API endpoints; the mock use is disclosed in the QA record.
- **AI disclosure:** the `GeminiExplanationProvider` class and grounding checks exist server-side, but no API route, UI control or report calls them. Cross-engine narratives and all product text are deterministic.

See [docs/P5_SUBMISSION.md](docs/P5_SUBMISSION.md) for the competition package, demo script, AI/OSV disclosure and known limitations.

> **P4 status.** Four engines now feed one Intelligence Core and one Exposure Center. GHOSTPRINT validates authorized JSON/CSV organizational exposure observation bundles (public information, domain/email configuration, metadata/documents, digital footprint), stores masked observations transactionally, evaluates 12 documented rules (`ghostprint-rules-0.1`), creates inferred findings with traceable evidence and provenance, and contributes to the shared risk, graph, Exposure Center, finding drawer and report systems. The P1–P3 engines and slices remain in place.
>
> GHOSTPRINT **never scans networks, crawls sites, enumerates people or collects leaked credentials**, and a public exposure is never presented as compromise or breach. Missing records are coverage gaps unless an observation records a verified absence. AI explanations and automated remediation remain **not** implemented. SURFACE does not present simulated data as real measurements.

## What P4 delivers

- **GHOSTPRINT observation import** — JSON or CSV authorized exposure observations across four areas: public organizational information (contacts, metadata, documents, disclosures, internal system references), domain and email configuration (SPF/DMARC/DKIM observations, verified absence vs `not_collected`), document metadata, and digital footprint (endpoints, public service references, duplicate/inconsistent identity records, obsolete records). Strict Zod validation, domain normalization, organization-spoof rejection, duplicate rejection, upload/row limits, PII masking of contact values and emails, and clearly fictional samples in `docs/examples/ghostprint-demo.json` / `.csv`. See [docs/GHOSTPRINT.md](docs/GHOSTPRINT.md).
- **Coverage-aware snapshot lifecycle** — explicit `snapshot` (full authoritative), `partial` (default; assessed categories/domains) and `incremental` coverage modes. Partial/category-limited imports preserve observations and findings outside their assessed scope and never auto-resolve them; only in-scope missing `open` findings auto-resolve with history, and manual triage is never overwritten. Re-imports update findings in place (`firstObservedAt` = earliest, `lastObservedAt` = latest, `observationCount`, appended evidence); out-of-order timestamps do not corrupt history. Reports show coverage mode/scope, unassessed findings and auto-resolution reasons. A failed import rolls back completely and keeps the previous snapshot.
- **Ruleset `ghostprint-rules-0.1`** — 12 documented rules (GP-001…GP-012) with required evidence, conditions, severity, confidence calculation, remediation and limitations. Findings are always `inferred`; `observationStatus` distinguishes verified observation, inferred exposure, missing evidence and unverified hypothesis. No compromise claims; a missing record is not a vulnerability. At most one finding per observation; stable fingerprints prevent duplicates across imports.
- **Shared Core, risk and cross-engine mapping** — `surface-risk-0.2` weights unchanged. Domains create/reuse one `domain` asset each. A domain maps to an existing asset only through an exact stable identifier (`ghostprint:domain:<d>`, `domain:<d>`, `hostname:<d>`, `attackmap:<d>`); an explicit `asset_id` must exist in the organization and is a related affected entity. Public identities never become PRIVILEGE identities; matching domains never create attack paths.
- **GHOSTPRINT UI** — dedicated page with exposure overview (severity, categories, confidence, coverage/freshness), import workflow (drag/drop or picker, local preview with categories/record types/sample records, local validation that blocks invalid confirmation, server validation errors, confirm, processing, completion summary with coverage mode/scope and gaps), findings search/filter and shared finding drawer (rule, facts, masked observation, recommendation, limitations), exposure details (observed / why it matters / known / uncertain / action) and documented ruleset. Integrated into Overview, Exposure Center, Intelligence Graph, Reports, scan history and navigation; covered by page component tests (Vitest + Testing Library).
- **Reports** — JSON and Markdown add the `ghostprint` section / `## Digital exposure (GHOSTPRINT)` with coverage mode/scope and gaps, unassessed findings, auto-resolution reasons, masked observations, inferred findings, limitations and disclaimer.

## What P3 delivers

- **ATTACKMAP infrastructure import** — JSON model or CSV bundle with assets, services and explicit relationships (`connects_to`, `hosts`, `depends_on`, `can_access`, `administers`, `trusts`, `exposes`) and source provenance. Strict validation with issue lists, organization-scoped identifiers, file hash and import time, documented limits and partial-coverage reporting (unresolved references and skipped relationships are listed, never guessed). Repeat imports replace the model safely and resolve stale paths/relationships. See [docs/ATTACKMAP.md](docs/ATTACKMAP.md) and the samples in `docs/examples/`.
- **Bounded potential attack paths (`attackmap-paths-0.1`)** — deterministic BFS with depth/per-entry/total/expansion limits, cycle detection, deduplication and stable path ids. Path types: internet-exposed entry → vulnerable package, internet-exposed entry → privileged role/permission, internet-exposed entry → sensitive asset, identity → privileged resource. Every path shows ordered entities and relationships, provenance, supporting findings, missing conditions, assumptions, confidence and status (`potential`/`inferred` or `incomplete`/`hypothetical` — never `verified`).
- **Cross-engine evidence** — exact stable-id matching to VULNTRACE assets, packages and findings (advisory ids, CVE aliases, package/affected versions, fixed versions, evidence) and PRIVILEGE identities, roles, permissions and findings. Imported `trusts` edges are declared model facts; PRIVILEGE assignments remain snapshot facts. Shared names or assets never create edges.
- **Prioritization without a new model** — every path is scored with the existing `surface-risk-0.2` finding formula and stored as an `attack_path` finding with explanatory factors; the UI explains the ranking. Scores are remediation priority, not probability of compromise. Path findings are excluded from connected-component exposure chains.
- **Read-only what-if** — simulate removing an imported relationship, restricting a role assignment, fixing a vulnerable dependency, removing internet exposure or isolating a service. Before/after paths, eliminated/remaining paths, score changes, unresolved findings and assumptions are shown; nothing is stored except audit `attackmap.what_if`.
- **Path-finding lifecycle** — live bounded analysis is authoritative; persisted `attack_path` findings are reconciled synchronously on supporting VULNTRACE/PRIVILEGE eligibility changes (triage), VULNTRACE/PRIVILEGE/ATTACKMAP imports and model-asset context edits. Current paths update in place, stale paths auto-resolve as historical records, and qualifying paths reopen. See `docs/ATTACKMAP.md` §4.1.
- **ATTACKMAP UI** — import and coverage, history, lazy Cytoscape infrastructure map with search and entity/relationship/exposure filters and node detail, ranked paths, path detail explaining every transition with provenance and evidence, what-if panel, rules/limits card. Also integrated into Overview, Exposure Center, Intelligence Graph (engine, entity type, relationship type and evidence status filters), finding detail drawer and Reports.
- **Reports** — JSON and Markdown add `infrastructure`, `attackPaths` and an optional explicitly requested, labeled `simulation` section; modeled paths are clearly separated from confirmed incidents.

## What P2 delivers

- **Risk transparency (`surface-risk-0.2`, weights unchanged)** — every assessment factor carries its explanation, and the UI shows a step-by-step calculation breakdown derived from the stored factors (`buildRiskBreakdown` in `@surface/shared`). The score is a deterministic remediation-priority heuristic, never a probability of compromise; confidence is reported separately.
- **Asset criticality and context** — `GET /assets/:id/risk`, `PATCH /assets/:id` (criticality, environment, owner, context: `internetExposed`, `privileged`, `businessImpact`, `notes`). Changing criticality or context recalculates risk and appends new assessments; older rows stay as history. Previous score comparison is shown on findings, assets and chains.
- **VULNTRACE dependency graph** — `GET /scans/:id/graph` returns the scan-scoped asset and package nodes, `depends_on` edges, direct/transitive flags, depth, dependency paths, advisories, fixed versions and linked findings. The UI adds a lazy Cytoscape graph tab with search and "vulnerable only" / "direct only" filters, node detail with advisories and fixed versions, and an honest large-graph truncation limit (default 250 nodes, max 500). Dependency edges are explicitly not attack paths.
- **PRIVILEGE vertical slice** — JSON bundle or CSV snapshot import through `POST /scans` with `engine: "privilege"`. See [docs/PRIVILEGE.md](docs/PRIVILEGE.md). Highlights: strict validation with issue lists, normalized access model (`GET /privilege/model`), file + per-finding derived evidence, relationships `member_of` / `grants`, seven explicit rules (`privilege-rules-0.1`), least-privilege recommendations that ask the role owner to confirm, snapshot replacement with automatic resolution of stale findings, and honest coverage. PRIVILEGE never connects to a live identity provider and never claims a permission is unnecessary.
- **Unified Exposure Center** — engine filter (VULNTRACE / PRIVILEGE), engine badges on rows and chains, asset grouping, PRIVILEGE-aware finding details (rule, facts, recommendation), asset context dialog from the toolbar or a finding, chain wording that avoids attack-path claims, and export of the upgraded report.
- **Intelligence Graph page** — stored entities and evidence-backed relationships with engine filtering (based on engines that reported findings on an entity), search, hide-isolated toggle, node detail with verification/evidence counts, and an explicit "entities reported by more than one engine" section that states a shared asset is not an attack path.
- **Reports page** — renders the server-side report document: executive summary, scan/import coverage (failed and incomplete runs stay visible), severity and risk distributions, top exposures, affected assets, evidence provenance, remediation recommendations, scoring methodology with algorithm version and weights, and known limitations. JSON and Markdown downloads use the same document.
- **Security hardening** — API CSP (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`), conditional HSTS, general API rate limit (default 1200/min) and upload rate limit (default 60/10 min), `.csv`/`text/csv` upload policy, safe external URL rendering, and `npm audit` clean (0 vulnerabilities at delivery).

P1 functionality remains: VULNTRACE end to end (npm manifests → OSV.dev → findings, evidence, dependency relationships, chains), triage, what-if remediation and Overview metrics.

## Repository layout

```
surface/
├─ apps/
│  ├─ api/                     Express 5 + TypeScript API (SQLite via node:sqlite)
│  │  ├─ src/
│  │  │  ├─ auth/              Registration, login, sessions, role permissions
│  │  │  ├─ ai/                Gemini explanation provider (grounding checks, no endpoint)
│  │  │  ├─ audit/             Append-only audit log
│  │  │  ├─ config/            Zod-validated environment configuration
│  │  │  ├─ core/              Intelligence Core, chains, risk service, repositories
│  │  │  ├─ db/                SQLite helpers, schema, numbered migrations (1–6)
│  │  │  ├─ engines/           registry, VULNTRACE, PRIVILEGE, ATTACKMAP, GHOSTPRINT (parser, rules/paths, ids, engine, service)
│  │  │  ├─ middleware/        Auth, origin/CSRF guard, rate limits, CSP/HSTS, errors
│  │  │  ├─ modules/           Assets, VULNTRACE repository, PRIVILEGE repository, ATTACKMAP repository/service, GHOSTPRINT repository, scan graph
│  │  │  ├─ routes/            HTTP routes (/api/v1/*)
│  │  │  ├─ upload/            Safe upload validation policy
│  │  │  └─ app.ts, index.ts   App wiring and server bootstrap
│  │  └─ tests/                API integration tests (Vitest + Supertest + in-memory SQLite)
│  └─ web/                     React 19 + Vite + Tailwind 4 + shadcn-style UI
│     └─ src/
│        ├─ components/ui/     Buttons, inputs, cards, dialog, states, skeleton
│        ├─ components/domain/ Severity, verification, finding card/detail, evidence, risk panel, graphs, shell, dialogs
│        ├─ fixtures/          Clearly labeled simulated fixtures (component tests only)
│        ├─ pages/             Command Center, VULNTRACE, PRIVILEGE, ATTACKMAP, GHOSTPRINT, Exposure Center, Intelligence Graph, Narratives, Remediation, What-If Studio, Reports
│        └─ lib/               API client, types, utilities, safe external URL helper
├─ packages/
│  └─ shared/                  @surface/shared: domain model, contracts, scoring, breakdown, reporting
├─ docs/                       Product, architecture, data model, contracts, security, VULNTRACE, PRIVILEGE, ATTACKMAP, GHOSTPRINT, design, roadmap, examples, screenshots
├─ e2e/                        Playwright specs, fixture lockfile and local mock OSV server
├─ .env.example                Environment template (server secrets stay server-side)
├─ eslint.config.js            Flat ESLint config
├─ playwright.config.ts        Starts mock OSV, API and preview for E2E
└─ package.json                npm workspaces + scripts
```

## Requirements

- Node.js **22.13 or newer** (uses the built-in `node:sqlite` module; no native build step)
- npm 10+
- Chromium for Playwright (`npx playwright install chromium`) for E2E tests

## Commands

```bash
npm install            # install all workspace dependencies
cp .env.example .env   # optional: change ports, origins, add GEMINI_API_KEY later

npm run dev            # build @surface/shared, start API on :4000 and web on :5173
npm run build          # build shared, api and web for production
npm run typecheck      # TypeScript checks for shared, api (src + tests) and web
npm run lint           # ESLint across the workspace
npm test               # Vitest unit and integration tests (shared, api, web)
npm run test:e2e       # Playwright E2E (needs: npm run build; starts mock OSV + API + web preview)
npm run check          # lint + typecheck + test + build
```

Local URLs after `npm run dev`:

- Web app: <http://127.0.0.1:5173> (Vite proxies `/api` to the API)
- API: <http://127.0.0.1:4000/api/v1/health>

The API stores data in `data/surface.sqlite` (created on first start). Set `DATABASE_PATH` to change the location or use `:memory:` for a temporary database. On startup, pending migrations run automatically.

### OSV configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `OSV_API_BASE_URL` | `https://api.osv.dev` | OSV API base URL (tests point this at a local mock) |
| `OSV_TIMEOUT_MS` | `8000` | Per-request timeout in milliseconds |
| `OSV_MAX_RECORDS` | `500` | Maximum advisory detail records fetched per scan |

No API key is needed for OSV.dev. The live integration test is opt-in:

```bash
cd apps/api && RUN_LIVE_OSV=1 npx vitest run tests/osv.live.test.ts
```

### Transport security and rate limits (P2)

| Variable | Default | Meaning |
| --- | --- | --- |
| `HSTS_ENABLED` | `false` | Send `Strict-Transport-Security` (`max-age=31536000; includeSubDomains`) when HTTPS is in use (`COOKIE_SECURE=true` or `NODE_ENV=production`) |
| `API_RATE_LIMIT_MAX` / `API_RATE_LIMIT_WINDOW_MS` | `1200` / `60000` | General API limit per client IP |
| `SCAN_RATE_LIMIT_MAX` / `SCAN_RATE_LIMIT_WINDOW_MS` | `60` / `600000` | Limit for `POST /api/v1/scans` per client IP |

Auth endpoints keep their own limit (30 register/login requests per 10 minutes per IP). Limiters are in memory per API process and return `429` with `Retry-After`. Vite dev/preview adds a CSP for the web app; `npm run preview` uses the strict policy.

## API surface

All routes are under `/api/v1`. Unless marked public, routes require a session cookie and the listed permission; every query is scoped to the caller's organization from the session (never from the request body).

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| GET | `/health` | public | Service and database status |
| GET | `/capabilities` | public | Engine descriptors (VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT implemented), algorithm version, AI status |
| POST | `/auth/register` | public | Creates user + organization + owner membership (rate limited) |
| POST | `/auth/login` | public | Session cookie (`HttpOnly`, `SameSite=Lax`) |
| POST | `/auth/logout` | public | Ends the session |
| GET | `/auth/me` | session | Current user, organization and role |
| GET | `/assets` | `assets:read` | Organization-scoped assets with persisted `context` |
| POST | `/assets` | `assets:write` | Create an asset (optional `context`); appends an initial assessment |
| GET | `/assets/:id` | `assets:read` | 404 when the asset belongs to another organization |
| GET | `/assets/:id/risk` | `assets:read` | Asset, current assessment, assessment history, linked findings and open count |
| PATCH | `/assets/:id` | `assets:write` | Update `criticality`, `environment`, `owner`, `context`; criticality/context changes recalculate risk and return history |
| POST | `/scans` | `scans:run` | Upload `{ filename, content, engine? }`; `engine` is `vulntrace` (default), `privilege`, `attackmap` or `ghostprint`. `.json`/`.lock` for VULNTRACE, `.json`/`.csv` for PRIVILEGE, ATTACKMAP and GHOSTPRINT, max 2 MB. Returns `202`; `409` when a scan or import is already active for the organization |
| GET | `/scans` | `findings:read` | Scan and import history (`engine`, `limit`); other engine filters return an empty list |
| GET | `/scans/:id` | `findings:read` | Scan detail, summary, coverage and stats |
| GET | `/scans/:id/packages` | `findings:read` | VULNTRACE dependency inventory (400 for other engines) |
| GET | `/scans/:id/graph` | `findings:read` | VULNTRACE scan-scoped dependency graph (`limit` 1–500, default 250); advisories, fixed versions, truncation flag (400 for other engines) |
| GET | `/privilege/model` | `findings:read` | Current PRIVILEGE access model (users, roles, permissions, assignments, counts, latest import) and rules metadata |
| GET | `/attackmap/model` | `findings:read` | ATTACKMAP model: assets, services, relationships with provenance, counts, graph snapshot, latest import, rules and limits |
| GET | `/attackmap/paths` | `findings:read` | Live bounded potential attack-path analysis of the stored model (ranked paths, summary, limits, truncation, disclaimer) |
| POST | `/attackmap/what-if` | `findings:read` | Read-only simulation `{ action, targetId }`; returns eliminated/remaining paths, score changes, unresolved findings and assumptions; audits `attackmap.what_if` |
| GET | `/ghostprint/model` | `findings:read` | GHOSTPRINT overview: domains, observation counts by category/record type/domain, confidence distribution, finding counts by severity/rule, auto-resolved count, latest import, rules version, limits and disclaimer |
| GET | `/ghostprint/rules` | `findings:read` | Versioned ruleset `ghostprint-rules-0.1` with rule metadata, supported record types, categories and collection methods |
| GET | `/ghostprint/observations` | `findings:read` | Stored masked observations with `domain`, `category`, `recordType`, `q`, `limit` (1–500, default 200) and `offset`; each includes `findingId` (null for gaps/context) |
| GET | `/findings` | `findings:read` | Normalized findings with filters `severity`, `verification`, `status`, `engine`, `q`, `limit`; closed findings carry `assessment: null` |
| GET | `/findings/:id` | `findings:read` | Finding detail: evidence, latest assessment, OSV record (if any), relationships, asset, asset assessment history and chains |
| GET | `/evidence/:id` | `findings:read` | One evidence record with provenance |
| PATCH | `/findings/:id/triage` | `findings:triage` | Body `{ status, note? }`; recalculates persisted risk, stores an optional remediation note and returns the finding and current assessment |
| GET | `/exposure-chains` | `findings:read` | Stored exposure chains |
| GET | `/graph` | `findings:read` | Graph read model; nodes include the engines that reported findings on each entity |
| GET | `/priorities` | `findings:read` | Ranked open exposures. `severity` filters the **risk band**; also `verification`, `status`, `engine` (chains match when any member finding comes from that engine), `q`, `limit` |
| GET | `/risk-assessments/:id` | `findings:read` | One persisted risk assessment |
| POST | `/prioritization/what-if` | `findings:read` | Body `{ findingIds?, packageIds? }`; read-only simulation |
| GET | `/overview` | `findings:read` | Persisted workspace metrics, latest scan/import, distributions, `openByEngine`, `openByVerification`, `openByCategory` and top priorities |
| GET | `/reports/exposure` | `findings:read` | `format=json` or `format=markdown`; P2 + P3 + P4 report document with ATTACKMAP `infrastructure`, `attackPaths`, optional `simulation` (`simulateAction` + `targetId`, both required together) and GHOSTPRINT `ghostprint` (coverage, gaps, masked observations, inferred findings, limitations, disclaimer) |
| GET | `/audit-logs` | `audit:read` | Append-only audit trail |

## Testing

| Suite | Command | Covers |
| --- | --- | --- |
| Shared | `npm test` | Domain keys, dedup/correlation, scoring determinism, confidence separation, asset/chain scoring, correlation collapse, what-if, risk calculation breakdown, P2/P3 report fields/sections, AI grounding |
| API | `npm test` | Lockfile/manifest parsing, OSV client, CVSS normalization, Intelligence Core ingest and dedup, migrations (P0 → P1 → P2 → P3 → P4), risk transparency and asset context recalculation, PRIVILEGE parser/normalization/rules/provenance/API journey/stale resolution, ATTACKMAP parser/CSV/path algorithm (depth, cycles, dedup, limits, performance)/cross-engine evidence/what-if immutability/reports/authorization, GHOSTPRINT parser/CSV/domain normalization/spoof and duplicate rejection/limits/PII masking/ruleset metadata/API journey/repeated-import lifecycle/transaction rollback/cross-engine exact mapping/isolation/what-if immutability/report JSON and Markdown, cross-engine graph/reports/unified priorities, security (CSP, HSTS, rate limits, upload policy, cross-org isolation, viewer role). Live OSV test skipped unless `RUN_LIVE_OSV=1` |
| Web | `npm test` | Shared UI components, risk breakdown and previous-score comparison, safe external URLs, PRIVILEGE finding presentation, asset context dialog save flow, Command Center and landing page (P5), GHOSTPRINT page and finding drawer |
| E2E | `npm run test:e2e` | Playwright (19 tests, 2 workers): smoke checks including the removed Design route, auth/route protection/organization isolation, the P1 VULNTRACE journey, P2 PRIVILEGE + unified exposure + asset context + reports + graph journey, cross-engine journey, the P3 ATTACKMAP journey (VULNTRACE + PRIVILEGE → model import → potential paths → evidence → what-if → reports → graph), the P4 GHOSTPRINT journey (register → preview/confirm fictional observations → partial coverage → findings and masked evidence → mapped asset and graph overlap → Exposure Center → reports), CSV/re-import validation, and 390×844 mobile passes, against a local mock OSV server. GHOSTPRINT desktop/mobile screenshots are written to `docs/screenshots/` by this spec |

Verified test counts for SURFACE 1.1 (last full run): shared **25 passed**; API **172 passed + 1 skipped** (`osv.live.test.ts`, opt-in live OSV); web **42 passed**; Playwright E2E **19 passed**. ESLint reports 0 errors and 3 pre-existing `react-refresh/only-export-components` warnings. Counts change as tests are added.

## Documentation

- [Product requirements](docs/PRODUCT_REQUIREMENTS.md)
- [System architecture](docs/SYSTEM_ARCHITECTURE.md)
- [Data model](docs/DATA_MODEL.md)
- [Engine contracts](docs/ENGINE_CONTRACTS.md)
- [VULNTRACE](docs/VULNTRACE.md)
- [PRIVILEGE](docs/PRIVILEGE.md)
- [ATTACKMAP](docs/ATTACKMAP.md) and [sample model files](docs/examples/attackmap-model.json)
- [GHOSTPRINT](docs/GHOSTPRINT.md) and [fictional observation samples](docs/examples/ghostprint-demo.json)
- Sample files for all engines: `docs/examples/vulntrace-demo-package-lock.json`, `docs/examples/privilege-demo.json`, `docs/examples/attackmap-model.json` / `.csv`, `docs/examples/ghostprint-demo.json` / `.csv`
- [Security model](docs/SECURITY_MODEL.md)
- [Judge guide](docs/JUDGE_GUIDE.md)
- [Design system](docs/DESIGN_SYSTEM.md)
- [Implementation roadmap](docs/IMPLEMENTATION_ROADMAP.md)
- [P5 submission package, demo script and limitations](docs/P5_SUBMISSION.md)
- [SURFACE 1.1 visual QA record and screenshot inventory](artifacts/surface-1-1/visual-qa.md) (current)
- [P5.1 visual QA record](artifacts/p5-final/visual-qa.md) (superseded, kept for history)

## Honesty rules

1. SURFACE never fabricates findings, evidence or metrics.
2. Every finding states its verification status: `verified`, `inferred`, `hypothetical` or `unverified`. PRIVILEGE findings are always `inferred`; the uploaded file's assignments and grants are verified facts.
3. Severity (advisory impact), confidence (evidence reliability) and risk priority (explainable organizational heuristic) are separate values. Confidence never changes a score or band. No score is a probability of compromise.
4. A failed OSV query is never shown as a clean package. Scans with failed queries are marked `partial`. Failed or incomplete imports keep the previous snapshot and are shown in coverage.
5. When an advisory states no severity, SURFACE uses a conservative medium rating, lowers confidence to 80% and labels the assumption.
6. PRIVILEGE rules never assert that a permission is unnecessary without business context. Every recommendation asks the role or policy owner to confirm the change. SURFACE does not connect to a live identity provider.
7. Dependency graphs and exposure chains are stored dependency/relationship paths or connected components. They are not confirmed attack paths or exploitability analysis. ATTACKMAP potential paths are modeled from explicit imported relationships and linked findings; they are always `inferred` or `hypothetical`, never `verified`, and never prove compromise. Missing relationships are not proof that a relationship does not exist.
8. Demo fixtures are hand-written and labeled "Simulated" in the UI. The mock OSV server is used only by automated tests and the disclosed visual QA capture, never by the running product.
9. AI explanations cite only supplied evidence and are marked ungrounded when they cite anything else. AI never creates findings or changes scores.
10. Engines never scan targets that are not in an explicitly authorized scope.
11. GHOSTPRINT analyzes only authorized imported observations. It never scans, crawls, enumerates people or collects credentials. A missing record is a coverage gap, not a finding, unless the observation records a verified absence; a public contact, document or permissive DNS configuration is not proof of compromise or successful spoofing. Contact values are masked before storage.
