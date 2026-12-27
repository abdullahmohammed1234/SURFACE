# SURFACE — Product Requirements

> **Historical document note (SURFACE 1.1).** This PRD records P0–P4 requirements as delivered at the time and is kept for history. Changes since: the P0–P2 "Design system" page was removed in P5.1 (component specimens are documented in `docs/DESIGN_SYSTEM.md` and exercised by tests); P5 added the public landing page, Command Center, Exposure Narratives, Remediation Command Center, What-If Studio, Reports additions and split auth screens (see `docs/P5_SUBMISSION.md`); SURFACE 1.1 reworked the shell, navigation, design tokens, Command Center, engine mastheads, finding detail and graph styling (see `docs/JUDGE_GUIDE.md` and `artifacts/surface-1-1/visual-qa.md`). Database migrations now run 1–6 (`p5_remediation_notes` = 6). The Gemini explanation provider remains scaffolded server code only: there is no explanation endpoint, and UI/report text is deterministic.

## 1. Product vision

SURFACE is a unified attack surface intelligence platform. It brings four specialized engines together behind one data model, one graph and one prioritization engine, so a security team can see how separate exposures connect into real risk.

The product must feel like a serious enterprise cybersecurity SaaS platform: calm, dense where it matters, honest about uncertainty and explainable in every score.

## 2. Users and jobs

| User | Primary job |
| --- | --- |
| Security analyst | Upload manifests, review normalized findings, check evidence, understand risk scores, triage findings, plan remediation |
| Security engineer / admin | Run authorized scans, inspect dependency inventory, review the audit log, export reports |
| Engineering manager / owner | Compare ranked priorities, run what-if remediation analysis, export reports |
| Viewer / auditor | Read findings, risk assessments and reports without changing data |

## 3. Engines

| Engine | Domain | Example inputs | Status |
| --- | --- | --- | --- |
| VULNTRACE | Software supply chain | npm `package-lock.json` (v1–v3), pinned `package.json` | **Implemented (P1, v0.1.0)** |
| GHOSTPRINT | Organizational digital exposure | Authorized JSON/CSV exposure observation bundles (public information, DNS/email config, document metadata, digital footprint) | **Implemented (P4, v0.1.0) — authorized observation import and documented rules** |
| PRIVILEGE | Access and permissions | Authorized JSON/CSV access snapshots (users, roles, permissions, assignments) | **Implemented (P2, v0.1.0) — scoped snapshot slice** |
| ATTACKMAP | Infrastructure and paths | Authorized JSON/CSV infrastructure models (assets, services, explicit relationships) | **Implemented (P3, v0.1.0) — authorized model import and bounded path analysis** |

All engines implement the same contract (`SecurityEngine`) and emit normalized drafts. See `ENGINE_CONTRACTS.md`, `VULNTRACE.md`, `PRIVILEGE.md`, `ATTACKMAP.md` and `GHOSTPRINT.md`.

## 4. Unified Intelligence Core

The Core is the only component that writes findings, evidence, relationships and chains to storage. It must:

- **Resolve entities** so the same real thing is one node across engines (purl for packages, asset ids for applications, vulnerability entities for advisories).
- **Normalize relationships** and deduplicate edges.
- **Handle duplicate findings** with a deterministic `dedupKey`; merge evidence; never silently drop data.
- **Preserve evidence provenance** on every finding, relationship and chain (source, record id, source URL, collected timestamp, SHA-256 content hash, scan run).
- **Construct exposure chains** and set chain verification to the weakest part.
- **Track confidence** without inflation (multiply independent confidences).
- **Persist structured relationships** (including the `chain_findings` join table) instead of parsing JSON with `LIKE`.

## 5. Exposure Prioritization Engine

- Consumes normalized findings and graph relationships; it does not collect data.
- Produces a deterministic score from 0 to 100 with a risk band and a list of factors.
- Explains every factor in plain language and records the algorithm version (`surface-risk-0.2`, unchanged weights in P1 and P2; any weight change would require a new version and preserved history).
- Never presents a heuristic risk score as a probability of compromise. Severity, confidence, verification and risk priority stay separate concepts.
- P2: persisted asset context (`internetExposed`, `privileged`, `businessImpact`, `notes`) and editable asset criticality. Changing criticality or context recalculates finding, chain and asset assessments; older rows stay as history (`previous_score` and previous-score comparison). `buildRiskBreakdown` in `@surface/shared` turns the stored factors into a step-by-step calculation breakdown shown in the UI alongside the algorithm version.
- Persists assessments for **findings, exposure chains and assets**. Each assessment stores organization id, subject, score, risk band, confidence, verification, factors, explanation, source finding ids, input hash, algorithm version and calculation timestamp.
- Keeps **severity, confidence and risk priority distinct**: confidence is reported separately and never changes the score; a high advisory severity does not automatically make an asset critical. Risk band is derived from the score (critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 20, info < 20).
- Avoids **double counting correlated findings**: findings that share a `correlationKey` are collapsed to one representative in ranking, asset scoring and chain scoring.
- Supports **read-only what-if remediation**: select vulnerable packages or findings, recalculate applicable assessments, show before/after scores, changed factors and remaining unresolved exposure. Stored findings, assessments and chains are never modified by a simulation.
- The baseline algorithm is documented in `ENGINE_CONTRACTS.md` and implemented in `packages/shared/src/prioritization/`.

## 6. Verification and knowledge types

Every item in SURFACE is one of three knowledge types:

| Knowledge | Verification statuses | Meaning |
| --- | --- | --- |
| Fact | `verified` | Proven by direct evidence |
| Inference | `inferred` | Derived by correlation; not directly observed |
| Hypothesis | `hypothetical`, `unverified` | Modeled possibility or unconfirmed report |

The UI must show these differently (label, icon, border style), not with color alone.

## 7. VULNTRACE requirements (implemented in P1)

- Accept real npm dependency manifests through the web UI and API with file type and size validation (`.json`/`.lock`, max 2 MB), safe JSON parsing and no execution or disk storage of uploads.
- Parse `package-lock.json` lockfileVersion 1, 2 and 3 with direct and transitive classification, dependency paths and depths.
- Parse `package.json` only where exact versions exist and state clearly that coverage is incomplete (ranges skipped, transitive dependencies unknown).
- Query OSV.dev `POST /v1/querybatch` with exact package versions and ecosystem `npm`, batch requests, deduplicate packages, enforce timeouts, retry 429/5xx, validate every external response and fetch full records with `GET /v1/vulns/{id}`.
- Never report a failed OSV query as "no known match". Failed queries mark the package as failed and the scan as `partial` (or `failed` when nothing usable was produced).
- Normalize advisory ids, CVE aliases, severity/CVSS, affected ranges, references and fixed versions; use an explicit assumed medium severity (confidence 0.8) when an advisory states no severity.
- Produce findings, evidence with provenance, dependency relationships, exposure chains and asset links through the Intelligence Core.
- Persist package inventory per scan and vulnerability records for the organization.
- Allow triage changes with role checks (`findings:triage`), which recalculate risk and chain status.

Detailed format support, limits and OSV behavior: `VULNTRACE.md`.

## 8. Exposure Center frontend (implemented in P1, extended in P2)

- **Overview**: latest scan status, scans, packages analyzed, open findings, exposure chains, assets, severity distribution, highest-priority exposures, persisted risk model version, measured system status. Only real persisted metrics are shown; empty workspaces show an honest empty state.
- **VULNTRACE**: upload interface (drag-and-drop or file picker), scan progress, scan history, scan detail with coverage, warnings, metric tiles, dependency inventory (direct/transitive, depth, path, findings) and vulnerability findings.
- **Exposure Center**: ranked open exposures (findings and chains), search, filters for risk level (risk band), verification, triage status and type, evidence/risk detail drawer, affected package and asset details, remediation guidance and triage control, what-if simulation, JSON and Markdown report export.
- **Risk Details**: why the finding exists, which evidence supports it, which factors set its priority, which entities are connected, which remediation is recommended, and what-if results.
- Design system page showing components with clearly labeled simulated fixtures only.
- Responsive layout for desktop and mobile widths, with visible focus, text labels paired with color and honest loading, error and empty states.
- **P2 additions**: PRIVILEGE page (upload, import rejection issues, history, coverage, access model tabs for users/roles/permissions/assignments, findings, rules card); Reports page (full report sections, JSON and Markdown downloads); Intelligence Graph page (entities, evidence-backed relationships, engine filter, search, hide-isolated, node detail, cross-engine entity section that states a shared asset is not an attack path); Exposure Center engine filter and asset grouping; VULNTRACE dependency graph tab; asset context dialog; risk calculation breakdown and previous-score chip.
- **P3 additions**: ATTACKMAP page (JSON/CSV import with validation and coverage, history, lazy infrastructure map with filters and node detail, ranked potential paths, path detail explaining every transition with provenance and evidence, read-only what-if comparison, rules/limits); Overview ATTACKMAP counts and engine card; Intelligence Graph filters for engine, entity type, relationship type and evidence status; ATTACKMAP engine filter in Exposure Center and Reports; infrastructure, attack-path and optional simulation report sections; path finding drawer.
- **P4 additions**: GHOSTPRINT page (exposure overview, JSON/CSV import with local preview, validation, confirmation, processing and completion summary including gaps, findings search/filter, exposure observation details, documented ruleset, import history); Overview observation tile and engine card; GHOSTPRINT engine filter in Exposure Center, Intelligence Graph and Reports; GHOSTPRINT digital exposure report section; GHOSTPRINT finding drawer with masked observation evidence and limitations.

## 9. AI explanations (not implemented in P1)

- Gemini is called from the server only. The API key never reaches the browser.
- Input includes the finding, its risk explanation and the evidence records.
- Output must be strict JSON with `text` and `citedEvidenceIds`.
- Citations that do not match supplied evidence make the answer ungrounded.
- AI never creates findings, changes scores or changes verification status.
- Every AI explanation shows a disclaimer. Until an explanation endpoint is implemented, the UI reports AI explanations as "Not configured".

## 10. Organization workspace and access

- Every user belongs to an organization with a role: `owner`, `admin`, `analyst`, `viewer`.
- All tenant data is scoped by `organization_id` and queried with it. Organization identifiers from the client are never trusted.
- A resource in another organization returns 404, not 403, to avoid revealing its existence.
- Actions are recorded in an append-only audit log (registration/login, asset creation and asset updates, scan submission/completion/failure, triage changes, what-if simulations, report exports).

## 11. Reporting (implemented in P1, upgraded in P2)

`GET /api/v1/reports/exposure?format=json|markdown` generates a report from stored findings, chains, assessments, scans/imports, assets and evidence for the caller's organization. P1 fields remain: algorithm version, summary counts, all stored findings and chains (history), `containsSimulatedData: false`, and a limitations list. Closed findings and chains without open findings carry no current assessment and are excluded from open risk priority.

P2 adds: `executiveSummary` (open/closed findings, verified/inferred/other verification counts, engine counts, open findings by severity, risk distribution, highest score, assets affected, chain counts); `coverage` (one entry per scan or import, including failed and partial runs with warnings and errors — coverage is never hidden); `exposurePriorities` (ranked open exposures with engine, score, band and finding severity); `assets` (criticality, context, score, previous score, engines, open findings); `evidence` (provenance list); `remediation` (recommendations per finding and chain, with fixed version when known); `methodology` (algorithm version, risk bands, weights, notes). Both formats render the same document.

## 12. P1 scope delivered

In scope for P1 (all delivered):

- VULNTRACE vertical slice with real OSV.dev integration, parsing, normalization, evidence, relationships and chains.
- Persistent, explainable risk assessments for findings, chains and assets (`surface-risk-0.2`).
- Ranked priorities, what-if simulation by finding or package, triage workflow, Overview metrics, report export.
- Numbered forward-only migrations with a `chain_findings` join table.
- Exposure Center upgrade (Overview, VULNTRACE, Exposure Center, Risk Details) with lazy-loaded Cytoscape and route-level code splitting.
- Automated tests (parsing, OSV, Intelligence Core, prioritization, security, E2E journey) and a live OSV integration test.

Out of scope for P1 (not delivered in P1; status in P2 is listed in §14):

- GHOSTPRINT, PRIVILEGE and ATTACKMAP engines. (PRIVILEGE was delivered as a scoped snapshot slice in P2, §14; ATTACKMAP was delivered in P3, §16; GHOSTPRINT was delivered in P4, §18.)
- AI explanation endpoint and UI.
- Automated remediation execution, ticket integrations, notifications, background schedulers.
- Multi-organization switching, invitations, SSO, billing.
- Calibrated scoring weights based on historical incident data.
- Windows/file-system or archive scanning; non-npm ecosystems.

## 13. Success criteria for P1

1. Real npm dependency manifests can be uploaded and parsed with honest coverage reporting.
2. OSV.dev integration retrieves genuine advisory records; failures are never shown as clean.
3. Findings, evidence with provenance, dependency relationships and chains are persisted through the Intelligence Core.
4. Risk assessments for findings, chains and assets are persisted, deterministic, explainable and versioned.
5. Ranked priorities and what-if remediation are available and verified through the API and UI.
6. Organization isolation is enforced and tested for all new endpoints.
7. Existing P0 functionality (auth, assets, design system, audit, smoke E2E) remains intact.
8. Build, lint, type checking and tests pass; browser visual review is completed and its defects are fixed; documentation is updated.

## 14. P2 scope delivered: Cross-Engine Intelligence, Risk Transparency and product quality

P2 prioritizes integration, explainability and quality over engine count. Delivered scope:

- **Risk intelligence** — persisted asset context and editable asset criticality; recalculation appends new assessments and keeps history; previous-score comparison; explicit factor explanations and calculation breakdowns; algorithm version disclosure; consistent `surface-risk-0.2` scoring across findings, chains and assets; score is a heuristic, never a probability.
- **Dependency intelligence** — scan-scoped dependency graph with direct/transitive nodes, dependency paths, vulnerable packages, advisories with references, fixed versions, evidence counts and stored chains with lifecycle status; search plus vulnerable-only and direct-only filters; explicit statements that dependency edges are not attack paths; bounded node count with a truncation notice.
- **PRIVILEGE vertical slice** — authorized JSON/CSV snapshot imports through `POST /scans` with strict validation and issue lists; normalized access model; stable ids; provenance; seven explicit rules with rules version `privilege-rules-0.1`; least-privilege recommendations that ask the owner to confirm; verified `member_of`/`grants` relationships and `inferred` `access_risk` findings; shared Intelligence Core, risk persistence, org isolation, finding drawer; no live identity provider.
- **Exposure Center** — cross-engine list, engine filter (server-side for priorities), risk ranking, asset grouping, engine badges, evidence and factor inspection, triage lifecycle, asset context editing, and cross-engine chains only from stored relationships (a shared asset is not presented as an attack path).
- **Reports** — executive summary, coverage (including failures), verified vs inferred counts, severity and risk distributions, top exposures, affected assets, evidence provenance, remediation, methodology and limitations, in JSON and Markdown.
- **Security and reliability** — API CSP, conditional HSTS, Vite CSP (strict for preview/build, relaxed for dev HMR), general API rate limit, upload rate limit, `.csv` upload policy, safe external URL helper, input validation for asset updates and access imports, `npm audit` clean, audit events for asset updates.
- **UI** — Overview, VULNTRACE, PRIVILEGE, Exposure Center, finding details, Intelligence Graph, Reports, navigation and mobile layout refined; loading, empty, error and partial states; fixtures remain labeled and confined to the Design system page.

Deferred after P2 (ATTACKMAP was delivered in P3; GHOSTPRINT was delivered in P4): live identity-provider connections; AI explanation endpoint; automated remediation workflow; score calibration and a new algorithm version; assessment retention; persistent rate limiting; notifications and scheduled reports.

## 15. Success criteria for P2

1. PRIVILEGE imports are validated, normalized, evidence-backed and isolated per organization, with honest inferred-risk labeling.
2. Risk scores explain themselves and keep history; changing asset criticality or context recalculates scores and preserves old assessments.
3. Dependency relationships are shown clearly and are never labeled as confirmed attack paths.
4. Exposure Center, Intelligence Graph and Reports work across VULNTRACE and PRIVILEGE from one stored data model.
5. Reports expose coverage gaps, failures and limitations.
6. Security headers, rate limits and upload rules are implemented and tested.
7. All P1 tests keep passing; new P2 unit, integration and E2E tests pass; visual QA at desktop and mobile widths is done; documentation is updated.

## 16. P3 scope delivered: ATTACKMAP, evidence-backed potential attack paths and cross-engine intelligence

- **Infrastructure import** — authorized JSON/CSV models with assets, services and explicit relationships (`connects_to`, `hosts`, `depends_on`, `can_access`, `administers`, `trusts`, `exposes`) and provenance; strict validation with issue lists; organization-scoped identifiers; limits; partial coverage reporting; file hash and import time; no scanning, URL fetching or execution; documented samples in `docs/examples/`.
- **ATTACKMAP engine and bounded path analysis** — registered as implemented; deterministic BFS (`attackmap-paths-0.1`) with depth/per-entry/total/expansion limits, cycle detection, deduplication and stable ids; paths labeled `potential`/`inferred` or `incomplete`/`hypothetical`, never verified; missing conditions and assumptions always shown; no invented edges.
- **Cross-engine evidence** — exact stable-id matching to VULNTRACE assets, packages and findings (advisories, affected/fixed versions, evidence) and PRIVILEGE identities, roles, permissions and findings; verified snapshot facts, declared model facts and inferred paths stay distinct.
- **Prioritization, what-if and reports** — paths scored and stored as `attack_path` findings by existing `surface-risk-0.2`; excluded from connected-component chains; read-only simulation of removing relationships, restricting assignments, fixing vulnerable dependencies, removing exposure and isolating services with audit `attackmap.what_if`; JSON and Markdown report sections for infrastructure, potential paths and optional labeled simulation.
- **UI and integration** — dedicated ATTACKMAP page (import, coverage, history, interactive map, ranked paths, path detail, what-if), Overview/Exposure Center/Intelligence Graph/Reports/finding drawer integration, engine/entity-type/relationship-type/evidence-status graph filters, desktop and mobile states.
- **Tests** — API, shared, security, migration and Playwright E2E coverage including the full journey register → import → inspect → potential path → VULNTRACE/PRIVILEGE evidence → simulate → updated results → export, plus CSV/re-import and mobile tests. P1 and P2 tests keep passing.

Deferred after P3 (GHOSTPRINT was delivered in P4): live infrastructure collection and drift; AI explanation endpoint; automated remediation execution/workflow; multi-action cut-set optimization; score calibration under a new algorithm version; assessment retention; persistent rate limiting; notifications and scheduled reports.

## 17. Success criteria for P3

1. Authorized infrastructure models are validated, normalized, stored with provenance and isolated per organization; unresolved references are reported, not guessed.
2. Potential attack paths are produced by bounded deterministic analysis over explicit relationships and linked findings, with every transition explained and no path ever labeled verified or proof of compromise.
3. VULNTRACE and PRIVILEGE evidence is linked by stable identifiers with original provenance, and no artificial cross-engine edge is created.
4. Paths are prioritized by the existing risk model with explanations, separate from connected-component chains.
5. What-if simulation shows before/after/eliminated paths and score changes without changing stored model, findings or assessments.
6. Reports include infrastructure coverage, potential paths, evidence and optional labeled simulation in JSON and Markdown.
7. All P1 and P2 functionality and tests keep passing; new unit, integration and E2E tests pass; `npm run check` and `npm run test:e2e` pass; documentation is updated.

## 18. P4 scope delivered: GHOSTPRINT organizational digital exposure intelligence

- **Authorized observation import** — JSON/CSV bundles covering public organizational information, domain/email configuration (SPF/DMARC/DKIM and verified absence vs not_collected), document metadata and digital footprint; strict validation, domain normalization, organization-spoof rejection, duplicate and limit checks, PII masking, transactional snapshot replacement with rollback, and clearly fictional samples.
- **Ruleset `ghostprint-rules-0.1`** — 12 documented rules (GP-001…GP-012) with required evidence, conditions, severity, confidence calculation, remediation and limitations; findings always `inferred`; observation status distinguishes verified observation, inferred exposure, missing evidence and unverified hypothesis. No compromise claims and no finding from omission alone.
- **Lifecycle** — re-imports update findings in place preserving history, auto-resolve stale active findings with markers, reopen auto-resolved findings, and never override manual triage.
- **Shared integration** — genuine registry engine; shared findings/evidence/risk (`surface-risk-0.2` unchanged)/chains/graph/what-if/reports; exact stable-identifier asset mapping only; no inferred identities, permissions or attack paths.
- **UI** — GHOSTPRINT page (overview, import preview/validation/confirm/processing/summary with gaps, findings search/filter, exposure details with observed/why/known/uncertain/action, ruleset, import history) and integration into Overview, Exposure Center, Intelligence Graph, Reports, finding drawer and navigation; desktop and mobile.
- **Tests and docs** — `ghostprint.test.ts`, migration 5 tests, `e2e/p4.spec.ts` journey plus CSV/re-import and mobile tests, `docs/GHOSTPRINT.md`, updated architecture/contracts/data model/security/README, and desktop/mobile screenshots.

Deferred after P4: live DNS/document/identity collection; AI explanation endpoint; automated remediation workflow; score calibration under a new algorithm version; assessment retention; persistent rate limiting; notifications and scheduled reports.

## 19. Success criteria for P4

1. GHOSTPRINT is a functional fourth engine with JSON and CSV imports, at least ten documented rules and traceable evidence/provenance.
2. Organization isolation, duplicate handling, transactional rollback and PII masking are tested.
3. Findings enter shared risk, chains, graph, Exposure Center and Reports; cross-engine relationships appear only through exact stable identifiers and unsupported relationships are not fabricated.
4. The UI supports the full workflow with honest loading, empty, error, partial and success states, and the fictional dataset works end to end.
5. P1–P3 functionality and tests keep passing; `npm run check` and `npm run test:e2e` pass; production build succeeds; documentation is updated.
