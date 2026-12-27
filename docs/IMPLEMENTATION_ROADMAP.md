# SURFACE — Implementation Roadmap

> **Historical document note (SURFACE 1.1).** Sections below record P0–P4 delivery in their original form. Later changes: P5 added the public landing page, Command Center, Exposure Narratives, Remediation Command Center, What-If Studio, migration 6 (`p5_remediation_notes`) and split auth screens; P5.1 removed the "Design system" page and its fixtures from the app; SURFACE 1.1 added the editorial design system, grouped sidebar shell, engine mastheads, executive-briefing Command Center, judge onboarding, documentation set and a new visual QA record (`artifacts/surface-1-1/visual-qa.md`). The Gemini explanation endpoint listed as deferred remains **not implemented**; the provider class and grounding checks exist server-side only. Current status lives in `README.md`, `docs/P5_SUBMISSION.md` and `docs/JUDGE_GUIDE.md`.

## P0 — Foundation (delivered)

- npm workspaces monorepo: `@surface/shared`, `@surface/api`, `@surface/web`.
- Shared domain model for Organization, User, Asset, Identity, SoftwarePackage, Vulnerability, Role, Permission, Finding, Relationship, ExposureChain, RiskAssessment, Remediation, Evidence, ScanRun.
- Contracts for all four engines, the Intelligence Core, the Exposure Prioritization Engine, AI explanations and reporting.
- Baseline deterministic prioritization with explanation factors, correlation collapse and what-if remediation.
- Baseline Intelligence Core: evidence hashing, finding normalization and dedup, relationship merge, chain construction from connected components, graph read model.
- Auth: register, login, logout, session cookie, scrypt hashing, role permissions, rate limiting.
- Organization isolation in schema, repositories and tests.
- Security foundations: validation, origin/CSRF guard, security headers, body limit, audit log, safe upload policy, AI grounding checks.
- Design system and runnable app: Overview, Findings, Design system showcase.
- Vitest suites for shared, API and web; Playwright smoke spec; ESLint; TypeScript strict checks; production builds; documentation set.

P0 explicitly left out engine implementations, live OSV/Gemini data flows, AI route, reporting generators, attack-path inference beyond connected components, remediation UI and multi-organization membership.

## P1 — VULNTRACE vertical slice, persistent risk intelligence and Exposure Center (delivered)

1. **Scan run service and routes** — `POST /api/v1/scans` (202 + polling, async in-process worker, `AuthorizedScope`, one active scan per organization → `409`), `GET /scans`, `GET /scans/:id`, `GET /scans/:id/packages`; startup recovery marks interrupted runs failed; audit events for submission, completion and failure.
2. **VULNTRACE vertical slice** — npm `package-lock.json` v1–v3 and pinned `package.json` parsing with coverage reporting; direct/transitive classification, depth and dependency paths; OSV `querybatch` + advisory details with batching, dedup, timeout, retries and response validation; CVSS/severity normalization with explicit assumed-medium fallback; evidence with provenance; `verified` findings; `runs_on`/`depends_on`/vulnerability relationships; ingestion through `SurfaceIntelligenceCore`; package, scan-package and vulnerability persistence.
3. **Prioritization persistence** — `surface-risk-0.2`: finding, asset and chain scoring; `risk_assessments` history with factors, explanations, `source_finding_ids`, `previous_score`, `input_hash`, algorithm version and timestamps; active/inactive finding and chain lifecycle persisted on scan and triage; `GET /priorities` with filters/search; `GET /risk-assessments/:id`; `POST /prioritization/what-if` by finding or package (read-only, with before/after, changed factors, asset impact and remaining exposure).
4. **Triage and reporting** — `PATCH /findings/:id/triage` with permission check and recalculation; `GET /overview` persisted metrics; `GET /reports/exposure` JSON and Markdown from stored history with current assessments only for open items.
5. **Exposure Center UI upgrade** — Overview (real metrics, latest scan, severity distribution, top priorities, measured system status), VULNTRACE (upload, progress, history, coverage, inventory, findings, warnings), Exposure Center (ranked list, search, risk/verification/status/type filters, risk details drawer with evidence, remediation, connected entities, triage and what-if), Design system; lazy routes and lazy Cytoscape; responsive desktop/mobile layouts; loading, error and empty states.
6. **Schema hygiene** — numbered forward-only migrations (`schema_migrations`), migration 2 `p1_vulntrace_risk`, `chain_findings` join table with backfill from P0 chain JSON, `scan_packages`, new columns/indexes/unique constraints, migration tests including P0 → P1 upgrade.
7. **Testing and quality** — unit/integration tests for parsing, OSV client, normalization, Core, migrations, risk service, what-if non-persistence, reports, security (malicious uploads, oversized files, unauthorized access, cross-organization requests, invalid input), optional live OSV test, Playwright E2E journey with a local mock OSV server; production build with split chunks; lint and typecheck; browser visual QA of desktop and mobile screens.

Deviations from the original P1 sketch:

- **AI explanations route** (`POST /findings/:id/explanation`) was not built. The provider and grounding checks exist; the UI honestly shows AI as "Not configured". This moves to P2.
- **NVD enrichment** was not added; OSV is the source of truth for P1.
- **Scope enforcement** happens in the scan service and `validateScope` rather than a separate generic run-creation endpoint (`POST /scan-runs` became `POST /scans` with upload inline).
- **Attack-path inference** remained connected-component chains in P1; ATTACKMAP path analysis was delivered in P3.

## P2 — Cross-Engine Intelligence, Risk Transparency & product quality (delivered, scoped)

Delivered:

1. **Risk intelligence** — persisted `assets.context`, editable criticality/context (`PATCH /assets/:id`), recalculation on change with assessment history, previous-score comparison, risk calculation breakdown (`buildRiskBreakdown`), algorithm version disclosure. `surface-risk-0.2` weights unchanged. `asset_context` is recorded as an explanatory factor on asset assessments.
2. **Dependency intelligence** — `GET /scans/:id/graph` (bounded nodes, edges, paths, advisories, fixed versions, truncation), dependency graph tab in VULNTRACE with search and filters, node detail, chain status.
3. **PRIVILEGE vertical slice** — JSON/CSV access snapshot import, strict validation, normalization, provenance, `privilege-rules-0.1` (seven rules), inferred `access_risk` findings, `member_of`/`grants` relationships, `GET /privilege/model`, automatic resolution of stale findings on snapshot replacement, PRIVILEGE page and finding drawer.
4. **Unified Exposure Center and Intelligence Graph** — engine filter and asset grouping, engine badges, asset context dialog, unified graph node engines, cross-engine entity list.
5. **Reports** — executive summary, coverage, exposure priorities, assets, evidence provenance, remediation, methodology, limitations in JSON and Markdown, plus a Reports page.
6. **Security hardening** — API CSP, conditional HSTS, Vite CSP, general API and upload rate limits, `.csv` upload policy, safe external URL helper, asset PATCH validation, audit `asset.updated`. Persistent rate limiting, session listing/revocation and a worker process remain planned.
7. **Schema** — migration 3 `p2_cross_engine_intelligence`.
8. **Testing and documentation** — P2 API, shared, web and Playwright tests; live OSV test kept; visual QA at desktop and mobile widths; docs updated and `docs/PRIVILEGE.md` added.

Not delivered in P2 (remaining, planned):

1. **GHOSTPRINT** — identity exposure inputs (authorized identity lists, config snapshots) → `identity_exposure` / `misconfiguration` findings; privacy exposure evidence.
2. **PRIVILEGE live collection and extensions** — live identity-provider connectors, MFA state, deny policies, conditions and inheritance; `can_access` and `trusts` relationships; trend view across snapshots. The P2 slice is upload-only and rule-limited; see `PRIVILEGE.md` §7.
3. **ATTACKMAP** — delivered in P3 (see below). Persisted asset context (`internetExposed`) now also comes from ATTACKMAP imports; `privileged` still comes from manual edits.
4. **AI explanations** — `POST /api/v1/findings/:id/explanation`, per-organization rate limit, stored explanations linked to evidence hashes, UI panel with disclaimer and ungrounded state, prompt-injection tests.
5. **Score calibration** — calibrate weights with historical data under a new algorithm version; factor-level trend view.
6. **Remediation workflow** — remediation plans, owners, due dates, status transitions, linked findings, audit events; optional ticket integration (Jira/Linear) with user consent.
7. **Assessment retention** — pruning or downsampling policy for `risk_assessments` history.
8. **Operations hardening** — persistent (shared-store) rate limiting, session listing/revocation, CI dependency audit gate, worker process with durable queue, structured logs and metrics, backup guidance.
9. **Additional manifest formats** — Yarn, pnpm, SBOM (CycloneDX/SPDX), non-npm ecosystems; keep coverage reporting honest per format. NVD enrichment as a secondary source.
10. **Performance** — pagination for findings and graph at scale, retention for old scans, query-plan review of indexes, larger-manifest streaming.

## P3 — ATTACKMAP vertical slice, evidence-backed attack paths & cross-engine intelligence (delivered)

Delivered:

1. **Infrastructure import** — authorized JSON/CSV models (assets, services, explicit relationships with provenance), strict validation and issue lists, organization-scoped identifiers, limits, partial coverage reporting, file hash and import time, documented sample format (`docs/ATTACKMAP.md`, `docs/examples/`), repeat imports with upsert and stale path/relationship handling. No scanning, URL fetching or execution.
2. **ATTACKMAP engine** — registered and reported as implemented; seeds `attackmap_assets` and `services` (migration 4), stores imported edges in core `relationships` with provenance, integrates with the Core and evidence, skips/reports unresolved references, resolves stale findings on re-import.
3. **Bounded potential path analysis (`attackmap-paths-0.1`)** — deterministic BFS over explicit relationships with compatibility rules, max depth 6, 8 paths per entry, 150 paths, 20,000 expansions, cycle detection, deduplication, stable path ids, entries/destinations per defensive pattern, missing-condition labeling (`incomplete`/`hypothetical`) and assumptions. Never invents edges or proves compromise.
4. **Cross-engine integration** — exact stable-id resolution to VULNTRACE assets/packages/findings (advisory ids, CVE aliases, affected/fixed versions, evidence) and PRIVILEGE identities/roles/permissions/findings; preserves verified snapshot facts vs declared model facts vs inferred paths.
5. **Prioritization** — paths stored as `attack_path` findings scored by existing `surface-risk-0.2` with explanatory factors; ranked explanations; excluded from connected-component chains; no probability of compromise.
6. **Read-only what-if** — `POST /attackmap/what-if` for `remove_relationship`, `restrict_assignment`, `fix_vulnerability`, `remove_exposure`, `isolate_service`; before/after/eliminated paths, score changes, unresolved findings, assumptions; audit `attackmap.what_if`; nothing persisted; always labeled as simulation.
7. **UI** — ATTACKMAP page (import/coverage/history, lazy map with filters and node detail, ranked paths, path detail explaining every transition with provenance/evidence, what-if comparison, rules/limits), Overview/Exposure Center/Intelligence Graph (engine, entity type, relationship type, evidence status filters)/finding drawer/Reports integration, desktop and mobile states.
8. **Reports** — JSON and Markdown add infrastructure coverage/inventory, relationship counts, potential paths with evidence, assumptions/missing conditions and defensive options, and an optional explicitly requested, labeled simulation section; paths distinguished from incidents.
9. **Tests and docs** — API tests (`attackmap.test.ts`), updated migrations/security tests, `e2e/p3.spec.ts` full journey plus CSV/re-import and mobile tests, `docs/ATTACKMAP.md` and updated existing docs.

Not delivered in P3 (remaining):

1. **GHOSTPRINT** — identity exposure inputs → `identity_exposure` / `misconfiguration` findings; privacy exposure evidence.
2. **AI explanations** — `POST /api/v1/findings/:id/explanation`, stored explanations, UI panel.
3. **Remediation workflow** — plans, owners, due dates, ticket integrations; ATTACKMAP actions are simulations only.
4. **Live infrastructure collection / drift** — ATTACKMAP uses uploaded models only; no network discovery or cloud connectors.
5. **Cut-point / minimum-cut analysis** — remediation suggestions are per-action; optimal multi-action cut sets are not computed.
6. **Score calibration** — unchanged `surface-risk-0.2`; calibrate under a new version later.
7. **Assessment retention, persistent rate limiting, session management, worker queue, structured logs/metrics, CI audit gate, backup guidance.**
8. **Additional input formats** — YAML, cloud exports, SBOM import for ATTACKMAP; non-npm VULNTRACE ecosystems.

## P4 — Collaboration and scale (planned)

1. **Workspace management** — invitations, multiple organizations per user, custom roles backed by `roles`/`permissions`, membership audit, SSO.
2. **Graph UI** — findings overlay, chain highlighting, saved views; load Cytoscape only when the graph view is opened.
3. **Reporting** — report history and saved reports, scheduled exports, additional formats.
4. **Deployment** — container packaging, TLS reverse proxy guide, health probes, managed database option, external audit storage.

## Non-negotiable invariants (every phase)

- Engines emit drafts only; the Core is the only writer of findings, evidence and relationships.
- Verification status and knowledge type are always explicit; chains never exceed their weakest part.
- Severity, confidence and risk priority stay separate. Confidence never changes a score or band.
- Correlated findings are counted once in prioritization.
- Every score lists its factors and algorithm version, and persisted assessments keep their input hash.
- A failed external query is never shown as a clean result.
- Simulated data is labeled wherever it appears.
- Every scan target is inside an authorized scope; organization ids come only from the authenticated session.
- AI explains evidence; it never creates findings or changes scores.

## P4 — GHOSTPRINT organizational digital exposure intelligence (delivered)

Delivered:

1. **Observation import** — authorized JSON/CSV exposure observations across public information, domain/email configuration (SPF/DMARC/DKIM), document metadata and digital footprint; strict schemas, domain normalization, org-spoof and duplicate rejection, limits, PII masking, fictional samples (`docs/examples/ghostprint-demo.json`, `.csv`).
2. **Ruleset `ghostprint-rules-0.1`** — 12 documented rules (GP-001…GP-012); deterministic evaluation; findings inferred with exact triggering facts, recommendations and limitations; observation status distinguishes verified observation, inferred exposure, missing evidence and unverified hypothesis; omission is a coverage gap, not a finding.
3. **Transactional snapshot lifecycle** — migration 5 `p4_ghostprint_exposure` (`ghostprint_observations`); one transaction for domain asset materialization, Core ingest, observation replacement, finding update/reopen/auto-resolve, chains and risk; rollback on failure.
4. **Shared integration** — registered engine; `surface-risk-0.2` unchanged; exact stable-identifier asset mapping (`ghostprint:domain:`, `domain:`, `hostname:`, `attackmap:` and validated explicit `asset_id`); no inferred identities, permissions or attack paths; graph engine overlap from shared finding links.
5. **API** — `GET /ghostprint/model`, `/ghostprint/rules`, `/ghostprint/observations`; `POST /scans` with `engine: "ghostprint"`; report `ghostprint` section and Markdown `## Digital exposure (GHOSTPRINT)`; overview metrics.
6. **UI** — GHOSTPRINT page (overview, import preview/validation/confirm/processing/summary with gaps, findings search/filter, exposure details, ruleset, import history), finding drawer GHOSTPRINT details, Overview/Exposure Center/Intelligence Graph/Reports/navigation integration, desktop and mobile states.
7. **Tests and docs** — `apps/api/tests/ghostprint.test.ts`, migration 5 tests, `e2e/p4.spec.ts` journey + CSV/re-import + mobile, `docs/GHOSTPRINT.md`, updated architecture/contracts/data model/security/product/README, screenshots in `docs/screenshots/`.

Not delivered in P4 (remaining): live DNS/document/identity collection (GHOSTPRINT is import-only by design); AI explanations; automated remediation workflow; score calibration; assessment retention; persistent rate limiting; session management; worker queue; notifications and scheduled reports.
