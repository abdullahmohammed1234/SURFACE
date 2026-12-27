# SURFACE — System Architecture

## 1. Overview

SURFACE is a **modular monolith**. One API process serves the web application, owns the database and hosts the intelligence engines. Modules have clear boundaries and communicate through typed contracts in `@surface/shared`. This keeps deployment simple for the MVP while allowing each part to be extracted later without rewriting interfaces.

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Web app (React 19, Vite, Tailwind 4, shadcn-style UI)                   │
│  Overview · VULNTRACE · PRIVILEGE · ATTACKMAP · Exposure Center ·        │
│  Intelligence Graph · Reports; lazy routes + Cytoscape                  │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │ /api/v1 (JSON, session cookie)
┌───────────────────────────────▼──────────────────────────────────────────┐
│  API layer (Express 5, TypeScript, Zod)                                  │
│  request id + CSP/HSTS → rate limit → CORS → body limit → cookies →      │
│  origin/CSRF guard → auth → permission check                             │
├──────────────────────────────────────────────────────────────────────────┤
│  Auth & authorization   Organization workspace   Audit log               │
│  sessions, roles, perms org-scoped repositories  append-only             │
├──────────────────────────────────────────────────────────────────────────┤
│  Intelligence Core      Risk service             Reporting               │
│  ingest, dedup, chains  persist assessments      JSON / Markdown         │
│  chain_findings links   priorities, what-if                              │
├──────────────────────────────────────────────────────────────────────────┤
│  VULNTRACE scan service ──► OsvClient ──► https://api.osv.dev            │
│  upload validation, lockfile parser, normalizer, OSV client, engine      │
│  PRIVILEGE import service ──► snapshot parser + rules (no network)      │
│  ATTACKMAP import service ──► model parser + bounded path analyzer       │
│  GHOSTPRINT import service ──► observation parser + rules (no network)  │
├──────────────────────────────────────────────────────────────────────────┤
│  SQLite (node:sqlite, WAL) — numbered migrations; every tenant table     │
│  has organization_id                                                     │
└──────────────────────────────────────────────────────────────────────────┘
```

## 2. Packages

### `packages/shared` (`@surface/shared`)

Pure TypeScript with one runtime dependency (`zod`). Contains:

- Domain entities and enums (`src/domain`).
- Engine contract (`src/engines/contracts.ts`).
- Intelligence Core and Prioritization contracts (`src/core/contracts.ts`).
- Dedup and correlation key builders (`src/core/keys.ts`).
- Prioritization implementation: `score.ts` (`surface-risk-0.2`: finding, asset and chain scoring), `engine.ts` (ranking, correlation collapse, what-if) and `breakdown.ts` (`buildRiskBreakdown`, a step-by-step explanation derived from stored factors).
- Report contract and JSON/Markdown generators (`src/reporting/`).
- AI and reporting contracts (`src/ai/contracts.ts`, `src/reporting/contracts.ts`).
- Pure helpers: `stableHash`, `canonicalJson`, `normalizeLabel`.

The package builds to `dist` and is consumed by both apps. It contains no Node-only or DOM-only APIs.

### `apps/api` (`@surface/api`)

| Module | Responsibility |
| --- | --- |
| `config/env.ts` | Zod-validated environment. Loads `.env`, fails fast on bad values |
| `db/database.ts`, `db/schema.ts` | Opens SQLite (WAL, foreign keys, busy timeout), P0 baseline schema, transaction helper |
| `db/migrations.ts` | Numbered forward-only migrations (`schema_migrations`): 1 `baseline_p0`, 2 `p1_vulntrace_risk` (`chain_findings` and backfill from P0 chain JSON), 3 `p2_cross_engine_intelligence` (asset context, PRIVILEGE tables), 4 `p3_attackmap_infrastructure` (`attackmap_assets`, `services`), 5 `p4_ghostprint_exposure` (`ghostprint_observations`), 6 `p5_remediation_notes` (`finding_remediation_notes`). P5.1 and SURFACE 1.1 add no migrations |
| `lib/` | Errors, scrypt password hashing, id generation, validation helpers |
| `auth/` | Registration, login, logout, session cookie, permission map |
| `middleware/` | Request id + security headers, origin/CSRF guard, rate limit, authentication, error handler |
| `routes/` | HTTP endpoints under `/api/v1` (auth, assets, scans, privilege, attackmap, ghostprint, risk, overview, reports, findings, audit, health, plus `p5.ts`: command-center, narratives, remediation, what-if studio) |
| `modules/` | Asset repository (create, context update, history), VULNTRACE repository (scan runs, scan packages, vulnerabilities), `privilege-repository.ts` (access model), `attackmap-repository.ts` (model, resolver input, graph, stable asset lookup), `attackmap-service.ts` (live paths, what-if simulation, multi-action simulation helper), `attackmap-reconcile.ts` (path-finding lifecycle reconciliation), `ghostprint-repository.ts` (domain asset planning, observation snapshot replacement, overview, observations list), `scan-graph.ts` (scan-scoped dependency graph), `p5-intelligence.ts` (Command Center aggregation, deterministic cross-engine narratives, remediation queue/detail/history, What-If Studio) |
| `core/` | `SurfaceIntelligenceCore` (ingest, dedup, chains, graph), repositories, `chains.ts`, `riskService.ts`, `riskRepository.ts` |
| `engines/registry.ts` | Engine descriptors and registry; VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT are registered as implemented |
| `engines/vulntrace/` | `lockfile.ts` (parsers), `osv.ts` (OSV client), `cvss.ts`, `normalize.ts`, `engine.ts` (SecurityEngine), `service.ts` (scan orchestration) |
| `engines/privilege/` | `parser.ts` (JSON/CSV validation and normalization), `rules.ts` (`privilege-rules-0.1`), `ids.ts`, `engine.ts` (SecurityEngine), `service.ts` (import orchestration, snapshot replacement, stale-finding resolution) |
| `engines/attackmap/` | `parser.ts` (strict JSON/CSV model validation, limits, reference syntax), `paths.ts` (bounded deterministic BFS path analyzer, `attackmap-paths-0.1`, remediation options), `ids.ts`, `engine.ts` (SecurityEngine: path findings + derived evidence), `service.ts` (entity resolution, asset upsert, snapshot replacement, stale finding/relationship handling) |
| `engines/ghostprint/` | `parser.ts` (strict JSON/CSV observation validation, domain normalization, org-spoof rejection, PII masking, limits), `rules.ts` (12 documented rules, `ghostprint-rules-0.1`), `engine.ts` (SecurityEngine: inferred exposure findings + file/derived evidence), `service.ts` (synchronous upload validation, transactional import, finding update/reopen/auto-resolve) |
| `ai/gemini.ts` | Gemini explanation provider class with grounding checks. **Scaffolded only:** no route, UI control or report calls it. `GET /capabilities` reports the provider name and whether `GEMINI_API_KEY` is configured |
| `upload/safeUpload.ts` | Upload validation policy used by the scan route |
| `audit/service.ts` | Append-only audit log |

Controllers stay thin: parse input with Zod, call a service or repository with the authenticated organization id, write an audit entry for mutations, return JSON. Scans are the only asynchronous flow: `submitScan` validates synchronously, creates the run, returns `202`, and processes the scan in the background of the API process.

### `apps/web` (`@surface/web`)

- Vite + React 19 + Tailwind CSS 4.
- shadcn/ui-style components in `src/components/ui` (Radix primitives only for Dialog and Slot).
- Domain components in `src/components/domain`: engine tag, engine masthead, guided investigation panel, severity badge, verification/status indicators, confidence meter, finding card, finding detail drawer (at-a-glance strip, numbered sections: why the finding exists, why this priority, connected entities, recommended remediation, what-if, supporting evidence, triage, PRIVILEGE rule facts, ATTACKMAP path transitions/provenance, GHOSTPRINT masked observation, asset context card), evidence panel, risk panel (breakdown, previous score), asset context dialog, dependency graph, graph container (warm kind palette, verification line styles, selection, legend), auth panel, app shell (grouped sidebar shell).
- Pages (SURFACE 1.1): **Landing** (public; fictional seven-stop guided investigation), **Command Center**, **VULNTRACE**, **PRIVILEGE**, **ATTACKMAP**, **GHOSTPRINT**, **Exposure Center**, **Intelligence Graph**, **Exposure Narratives**, **Remediation**, **What-If Studio**, **Reports**, plus public Privacy Policy, Terms of Service, auth routes and guest gate. The P0–P2 "Design system" page was removed in P5.1; component specimens are covered by tests and documented in `docs/DESIGN_SYSTEM.md`.
- Route-level code splitting: every page is lazy-loaded. Cytoscape lives in lazy chunks (`graph-container`, `dependency-graph`, `graph`) and is not part of the initial dashboard bundle.
- Design system: editorial warm graphite/stone tokens, burnt orange primary, four muted engine hues, IBM Plex Serif/Sans/Mono, editorial utilities, `MotionConfig reducedMotion="user"`. Details in `docs/DESIGN_SYSTEM.md`.
- One tiny API client in `src/lib/api.ts`. All data comes from the API. The web app never computes risk; it only renders the server assessment and derives a display breakdown with `buildRiskBreakdown` from stored factors. `src/lib/url.ts` (`safeExternalUrl`) allows only `https:` links.

### Bundle layout (production build)

The initial entry chunk contains only the shell, auth and shared UI. Pages and heavy parts (`vulntrace`, `privilege`, `attackmap`, `ghostprint`, `exposure`, `graph`, `reports`, `finding-detail`, `finding-card`, `risk-panel`, `graph-container`, `dependency-graph`, `cytoscape.esm`) are emitted as separate lazy chunks; the ATTACKMAP graph container is loaded lazily inside the ATTACKMAP page. Measure the current sizes with `npm run build`; chunk names are hashed.

## 3. Request lifecycle

1. `requestContext` assigns `X-Request-Id` and security headers: `Content-Security-Policy` (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, and `Strict-Transport-Security` only when `HSTS_ENABLED=true` and HTTPS is in use.
2. Rate limiters run next: general API limit (default 1200 requests/min per IP), upload limit on `POST /scans` (default 60 per 10 min per IP) and auth limit (30 register/login per 10 min per IP). Rejections return `429` with `Retry-After`.
3. CORS allows only configured web origins, with credentials.
3. `POST /api/v1/scans` uses a dedicated 3 MB JSON limit (2 MB manifest + escaping overhead); all other routes use 256 kB.
4. Cookie parsing and `mutationGuard`: non-GET requests must use `Content-Type: application/json` and, when an `Origin` header is present, an allowed origin.
5. `authenticate` resolves the session cookie to `{ userId, organizationId, role }`. Invalid or expired sessions are ignored.
6. Route middleware checks the permission the action needs (for example `scans:run`, `findings:triage`).
7. Handlers use `getAuth(req)` and always pass `organizationId` to data access. Organization ids from request bodies, query strings or headers are never used.
8. Errors become `{ error: { code, message, details?, requestId } }`. Unknown errors return a generic 500.

## 4. Scan and import flows (implemented)

### 4.1 VULNTRACE

1. `POST /api/v1/scans` (`scans:run`) receives `{ filename, content, engine? }`; default engine is `vulntrace`. `validateManifestUpload` checks extension, filename shape, size, NUL bytes and the upload policy, hashes the manifest, and parses it with the lockfile/`package.json` parser.
2. `hasActiveScan` rejects a second concurrent scan for the organization with `409`. A `ScanRun` (`queued`) is created with an `AuthorizedScope` (`package_lock` target, authorizing user, timestamp, manifest filename and hash).
3. The response is `202 { scan }`. Processing continues in the background:
   - Persist the scan as `running`; upsert the asset (`repository`, named after the manifest root), `software_packages` and `scan_packages` (direct/transitive, depth, dependency path).
   - `VulntraceEngine.run` queries OSV for every exact package version, fetches full records, normalizes matches and emits drafts (findings, evidence, relationships, warnings, errors, stats, status).
   - Upsert `vulnerabilities` records with source ids, ranges, references, fixed version, CVSS, severity source and source URL.
   - `core.ingest` persists evidence, findings, entity links, relationships and graph links, deduplicating by `dedupKey` and merging evidence.
   - `core.buildExposureChains` rebuilds chains from connected relationships that include findings and rewrites `chain_findings`.
   - `recomputeOrganizationRisk` scores active findings, active chains and assets, writes new `risk_assessments` rows, updates `findings.risk_score` and derives chain status `open`/`resolved`.
   - The scan finishes as `completed`, `partial` (some packages could not be checked against OSV) or `failed`, with stats, summary, duration and an audit entry.
4. The web app polls `GET /api/v1/scans/:id` until the status is terminal, then loads packages, findings and the Exposure Center.

### 4.2 PRIVILEGE

1. `POST /api/v1/scans` with `engine: "privilege"` validates the `.json`/`.csv` upload policy, parses the snapshot with `parsePrivilegeImport` and creates an `AuthorizedScope` whose target is `{ kind: 'access_snapshot', value: filename }` (remote URLs are rejected). Malformed, ambiguous or dangling records reject the request with `400 INVALID_ACCESS_IMPORT` and an issue list; no run is created and the previous snapshot stays.
2. In the background the run is persisted as `running`. `PrivilegeEngine.run` builds the access model, emits findings, file and derived evidence, and `member_of`/`grants` relationships (details in `docs/PRIVILEGE.md`).
3. `ingestPrivilegeSnapshot` replaces the organization's snapshot rows (`identities`, `access_permissions`, `roles`, `role_permissions`, `role_assignments`) in one transaction, upserts the asset from `asset_name` or the file stem, stores evidence, findings, entity links and relationships through the Core, resolves stale PRIVILEGE findings from older snapshots and removes their obsolete relationships, rebuilds chains (engine limits: 60 chains, depth 14) and recalculates risk.
4. The run finishes `completed`, `partial` or `failed` with a PRIVILEGE summary (format, file hash, reference date, counts, coverage, warnings, skipped chains, stale findings resolved).

### 4.3 ATTACKMAP

1. `POST /api/v1/scans` with `engine: "attackmap"` validates the `.json`/`.csv` upload policy, parses the model (`parseInfrastructureImport`) and creates an `AuthorizedScope` whose target is `{ kind: 'infrastructure_model', value: filename }` (remote URLs are never accepted). Malformed, ambiguous or duplicate records or unknown keys reject the request with `400` and an issue list; no run is created and the previous model stays.
2. In the background the run is marked `running`. Entities are resolved against the caller's organization only: imported assets upsert core `assets` + `attackmap_assets` (stable core asset id on repeat imports), services replace the organization's `services`, imported relationships are stored in the Core `relationships` table with provenance, import hash and scan run. Unresolved cross-engine references are reported and skipped, which makes coverage partial.
3. `AttackmapEngine.run` builds bounded path drafts (`analyzeAttackPaths`, `attackmap-paths-0.1`) from the resolved model plus stored PRIVILEGE/VULNTRACE data, then emits `attack_path` findings (never verified) and derived evidence.
4. `ingestAttackmapModel` stores evidence, findings, entity links and relationships through the Core, prunes stale `attackmap_import` relationships, rebuilds exposure chains (ATTACKMAP edges and path findings excluded), calls `reconcileAttackmapPaths` to align persisted `attack_path` findings with the live analyzer and recalculates risk with `surface-risk-0.2`.
5. Live reads: `GET /attackmap/model` returns the model and graph; `GET /attackmap/paths` re-runs the bounded analyzer on stored data; `POST /attackmap/what-if` runs it on a copy with overrides and writes only the audit event `attackmap.what_if`.
6. **Path-finding reconciliation** (`modules/attackmap-reconcile.ts`): the live analyzer is authoritative. The service is called repeatedly after the model exists: from `PATCH /findings/:id/triage` for active/closed changes of VULNTRACE/PRIVILEGE findings (same transaction as the triage and risk recompute), from VULNTRACE and PRIVILEGE scan services after chain rebuild, from `PATCH /assets/:id` for model-graph asset context/criticality edits (same transaction), and from ATTACKMAP imports. It updates matching findings in place (stable ids), inserts new path findings, auto-resolves stale active path findings with a `pathState`/`autoResolved` marker, reopens auto-resolved findings when the path returns, preserves manually closed statuses, and never touches unrelated findings or other organizations. Cheap dependency checks skip organizations/paths with no possible path dependency. See `docs/ATTACKMAP.md` §4.1.
7. The run finishes `completed`, `partial` (unresolved references, skipped records or path truncation) or `failed` with an ATTACKMAP summary (format, file hash, counts, coverage, unresolved references, warnings, stats).

### 4.4 GHOSTPRINT

1. `POST /api/v1/scans` with `engine: "ghostprint"` validates the `.json`/`.csv` upload policy, parses the observation bundle with `parseGhostprintImport` (strict per-record schemas, domain normalization, PII masking, duplicate/limit checks, organization-spoof rejection) and validates explicit `asset_id` references against the caller's organization before any run is created. Invalid uploads return `400` with an issue list; nothing is stored.
2. The run is created with an `AuthorizedScope` whose target is `{ kind: 'exposure_observations', value: filename }` (no remote URLs). In one `transactionAsync` transaction the service plans domain assets (exact identifier match only: `ghostprint:domain:`, `domain:`, `hostname:`, `attackmap:`), materializes new `domain` assets, runs `GhostprintEngine` (`ghostprint-rules-0.1`, findings `inferred`, file + derived evidence), ingests through the Core, replaces the organization's `ghostprint_observations` snapshot, updates findings in place (stable id, `firstObservedAt`/`lastObservedAt`/`observationCount`), auto-resolves stale active findings, reopens auto-resolved findings, rebuilds chains and recalculates risk with `surface-risk-0.2`.
3. A failure anywhere rolls back the whole transaction; the previous observation set, findings, assets and assessments stay, and the run is marked `failed`.
4. Read endpoints: `GET /ghostprint/model` (overview), `GET /ghostprint/rules` (ruleset metadata), `GET /ghostprint/observations` (filtered, paginated, masked observations). Reports include the `ghostprint` section. See `docs/GHOSTPRINT.md`.

Engines never write to the database or the UI; the scan and import services and the Core do the persistence. On API startup, `recoverInterruptedScans` marks runs left in `queued`/`running` as `failed` (no silent resume).

## 5. Risk recomputation, triage and what-if

- **Active findings**: everything except `resolved`, `accepted_risk`, `false_positive`.
- **Active chains**: stored chains that have at least one active member finding (via `chain_findings`). Chain status is persisted as `open`/`resolved` on every recalculation, so reopening a finding reactivates its chain and assessment.
- **Recalculation triggers**: scan or import completion, triage changes, and asset updates that change criticality or context (`PATCH /assets/:id`).
- **`GET /priorities`** recomputes the ranking from stored data with the same deterministic engine without writing rows, and returns open findings and chains with their persisted assessment, filters and search.
- **What-if (`POST /prioritization/what-if`)** loads the same risk inputs, maps `packageIds` (purls) to the active findings on those packages, and runs `engine.simulateRemediation` over removed finding ids. It returns before/after items, removed findings, resolved and remaining chains, changed scores with changed factors, asset impact and remaining exposure. It never calls the recompute or write functions.
- **Asset risk view** (`GET /assets/:id/risk`) returns the asset, its latest assessment, up to 25 history rows and its linked findings with current assessments. `PATCH /assets/:id` appends new assessments when criticality or context changes and returns the new and previous assessment with history.
- **Reports** list all stored findings and chains as history; only active findings and chains with an open member carry an assessment. The P2 report document adds executive summary, coverage, exposure priorities, assets, evidence provenance, remediation and methodology; P3 adds ATTACKMAP infrastructure, potential attack paths and an optional labeled simulation section; P4 adds the GHOSTPRINT digital exposure section (observations, inferred findings with limitations and masked evidence, coverage gaps and disclaimer).

## 6. Architecture decisions

| # | Decision | Reason |
| --- | --- | --- |
| 1 | npm workspaces monorepo with three packages | Shared types without publishing; one install, one lockfile |
| 2 | `node:sqlite` (`DatabaseSync`) instead of native SQLite packages | No native build on Windows; built into Node 22.13+ |
| 3 | Contracts and pure scoring in `@surface/shared` | Single source of truth for API and web; scoring is unit-testable without a server |
| 4 | Deterministic, factor-based scoring | Explainability and reproducibility are core product requirements, not later polish |
| 5 | Express 5 | Current stable line; native async error forwarding |
| 6 | Session cookie with `HttpOnly`, `SameSite=Lax`, hashed tokens | Simple and safe for a same-site SPA; tokens stored as SHA-256 |
| 7 | Origin + JSON content-type guard instead of CSRF tokens | Blocks classic cross-site form posts with less client complexity; documented in security model |
| 8 | Org id in every tenant table and every query | Isolation is structural, not conditional |
| 9 | Engine registry with explicit `implementationStatus` | The UI can honestly say "contract only" and never fake engine output |
| 10 | Hash-based page state, no router library, lazy page chunks | Small dependency surface; Cytoscape stays out of the first paint |
| 11 | Simulated fixtures isolated in `fixtures/simulated.ts` | Design showcase cannot leak into real data flows; components label them |
| 12 | Async scan (202 + polling) in-process instead of a job queue | A scan of a typical lockfile finishes in well under a second against OSV; no extra infrastructure is justified at this scale |
| 13 | One active scan per organization | Bounds outbound OSV concurrency and avoids overlapping risk recalculation |
| 14 | Numbered forward-only migrations with `schema_migrations` | Safe upgrades for existing P0 databases; each migration runs in its own transaction |
| 15 | `chain_findings` join table | Replaces fragile `LIKE` lookups over `exposure_chains.finding_ids` and enables indexed chain queries |
| 16 | Persist a new assessment row per calculation; read the latest | Keeps history for audit and future trend views without complicating reads |
| 17 | PRIVILEGE is a snapshot-only import engine (no live IdP) | Honest, reproducible analysis from authorized data; no stored third-party credentials or live connectors |
| 18 | Snapshots replace the organization's access model atomically; stale findings resolve | One current access model avoids double-counting findings across imports; history stays in closed findings, assessments, runs and audit |
| 19 | PRIVILEGE permissions use `access_permissions`, not the global P0 `permissions` table | The P0 table has a global unique key on `key`; access permissions are organization-scoped |
| 20 | Asset context is persisted on the asset and feeds existing `EntityRiskContext` | The `surface-risk-0.2` multipliers become active without changing weights; defaults keep P1 scores identical |
| 21 | CSP on API (strict) and web (Vite dev relaxed, preview strict); HSTS opt-in with HTTPS check | Compatible with the deployment (local HTTP must not be pinned; JSON API needs no browser features) |
| 22 | Dependency graph is scan-scoped and bounded (default 250, max 500 nodes) | Keeps the graph responsive and honest with a truncation flag; full inventory stays in `GET /scans/:id/packages` |
| 23 | ATTACKMAP reuses `assets` and core `relationships` with a small mapping table and `services` | Same entities and evidence graph as other engines; cross-engine paths are built from stored edges, not a second graph |
| 24 | Potential attack paths are findings scored by the existing `surface-risk-0.2` formula | Same prioritization, triage and reporting model as other engines; no incompatible scoring model, and potential paths never mix into connected-component chains |
| 25 | What-if runs the analyzer on a copy with overrides and writes only audit | Guarantees stored model, findings, relationships and assessments stay immutable under simulation

## 7. Extensibility without over-abstraction

- New engines: implement `SecurityEngine`, register it in `EngineRegistry`, add tests. No Core changes needed; package/asset resolution and evidence hashing already exist.
- New finding categories or relationship types: extend the Zod enums; update the formula only if scoring should change.
- New AI providers: implement `AiExplanationProvider`; the grounding check stays in shared code.
- Reporting: implement `ReportGenerator` for `json` and `markdown` (already provided) over stored data.
- Extraction later: the API modules map cleanly to services (auth, workspace, intelligence, prioritization, reporting) if the monolith needs to split. The background scan runner would be the first candidate for a worker process.

## 8. Configuration

All configuration is read from environment variables validated by Zod (`apps/api/src/config/env.ts`). `.env.example` lists every variable. OSV settings (`OSV_API_BASE_URL`, `OSV_TIMEOUT_MS`, `OSV_MAX_RECORDS`), AI keys and NVD keys are server-side only. P2 adds `HSTS_ENABLED`, `API_RATE_LIMIT_MAX`, `API_RATE_LIMIT_WINDOW_MS`, `SCAN_RATE_LIMIT_MAX` and `SCAN_RATE_LIMIT_WINDOW_MS` with validated defaults. The web app only reads `VITE_API_BASE_URL`.

## 9. Testing strategy

| Layer | Tool | What it covers |
| --- | --- | --- |
| Shared scoring, keys, reporting | Vitest | Determinism, confidence separation, correlation collapse, finding/asset/chain caps, what-if, dedup keys, grounding, risk breakdown, JSON/Markdown generators and P2/P3 report sections |
| API | Vitest + Supertest + in-memory SQLite + injected OSV fetch | Auth lifecycle, validation, org isolation, role checks, CSRF/origin guard, upload security, CSP/HSTS/rate limits, lockfile parsing (v1–v3, `package.json`, malformed, limits), OSV client, CVSS normalization, Core ingest/dedup, chain lifecycle, migrations incl. P0→P1→P2 upgrades, risk persistence, asset context recalculation and history, triage, what-if non-persistence, PRIVILEGE parsing/normalization/rejection/rules/provenance/import journey/stale resolution, ATTACKMAP JSON/CSV parsing, entity resolution, bounded path construction (depth, cycles, dedup, limits, performance), cross-engine evidence, what-if immutability, reports and authorization, cross-engine graph and reports, audit |
| API live integration | Vitest (`RUN_LIVE_OSV=1`) | Real OSV.dev querybatch + advisory fetch for known vulnerable and clean packages (skipped by default) |
| Web components | Vitest + React Testing Library + jsdom | Severity/verification indicators, finding card, evidence panel, risk panel and breakdown, states, safe external URLs, PRIVILEGE finding presentation, asset context dialog |
| End to end | Playwright | Smoke checks, the P1 VULNTRACE journey, the P2 PRIVILEGE + Exposure Center + asset context + Reports + Intelligence Graph journey, the cross-engine journey, the P3 ATTACKMAP journey (VULNTRACE + PRIVILEGE → model import → potential paths → evidence → what-if → reports → graph), the P4 GHOSTPRINT journey (register → preview/confirm fictional observations → partial coverage → findings and masked evidence → mapped asset and graph overlap → Exposure Center → reports), CSV/re-import validation, and 390×844 mobile overflow passes against a local mock OSV server started by `playwright.config.ts` |

Visual QA history: P2 desktop/mobile review (see P2 report); P5.1 review in `artifacts/p5-final/visual-qa.md` (superseded); **SURFACE 1.1** review in `artifacts/surface-1-1/visual-qa.md` with genuine Chromium captures at 1440×900, 1366×768, 768×1024, 390×844 and 375×812 (15 routes each, 75 matrix images plus required screenshots). Captures for that run used a local mock OSV server against a 4-engine seeded workspace; no visual inspection is claimed beyond what that record lists.
