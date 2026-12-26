# SURFACE — P5 Competition Submission Package

## Product description

**SURFACE — Unified Attack Surface Intelligence**

*See your exposure. Understand your risk. Take control.*

SURFACE connects evidence from four security intelligence engines — software supply-chain vulnerabilities (VULNTRACE), identity and permissions (PRIVILEGE), infrastructure relationships and potential attack paths (ATTACKMAP), and authorized organizational digital exposure (GHOSTPRINT) — inside one organization-scoped workspace. A shared Intelligence Core normalizes entities, evidence and relationships, and the existing `surface-risk-0.2` prioritization model ranks findings and exposures. Cross-engine narratives and a read-only What-If Studio make the combined evidence explainable and actionable.

## Technical architecture summary

- **Frontend:** React + Vite + TypeScript, Tailwind-based token system, IBM Plex Sans/Serif/Mono bundled through `@fontsource`. Hash-based router with public landing, legal, auth and protected application routes. Pages are lazy-loaded.
- **Backend:** Express 5 + TypeScript, SQLite (`node:sqlite`), cookie sessions, Zod validation, organization-scoped authorization, audit logging and rate limiting.
- **Four engines:** VULNTRACE (P1), PRIVILEGE (P2), ATTACKMAP (P3), GHOSTPRINT (P4). All existing engine routes, findings, evidence and risk weights are preserved.
- **Shared Intelligence Core:** entity resolution, finding deduplication, evidence provenance, exposure chains, graph projection and centralized risk prioritization.
- **P5 additive modules:**
  - `apps/api/src/modules/p5-intelligence.ts` — Command Center aggregation, deterministically generated exposure narratives, remediation queue/details/history, read-only What-If simulation.
  - `apps/api/src/routes/p5.ts` — HTTP endpoints mounted under `/api/v1`.
  - Migration 6 (`p5_remediation_notes`) adds `finding_remediation_notes`.
  - `apps/api/src/modules/attackmap-service.ts` — multi-action read-only simulation helper.
  - `apps/api/src/routes/findings.ts` — optional triage note recorded in the existing transaction and audit log.

### P5 API endpoints

All endpoints require an authenticated session and are scoped to the caller's organization.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/command-center` | Organization overview, engine status, priority feed, recent activity and coverage limitations. Supports engine, severity, status, verification and search filters. |
| GET | `/api/v1/narratives` | Deterministic, evidence-backed cross-engine narratives ranked with existing risk/confidence. |
| GET | `/api/v1/narratives/:id` | One narrative with full explanation and traceability. |
| GET | `/api/v1/remediation/queue` | Unified remediation queue with filters, sorting, grouping and ownership/capability flags. |
| GET | `/api/v1/findings/:id/remediation` | Finding remediation detail, priority factors, related items and history. |
| POST | `/api/v1/findings/:id/remediation/notes` | Add a remediation note (requires triage permission; audited). |
| POST | `/api/v1/what-if/studio` | Read-only multi-action simulation. Never mutates findings, assets, evidence or reconciliation. |

## Feature summary

1. **Unified Command Center** (`#/overview`): real organization-scoped metrics, engine status cards, filterable priority intelligence feed, real activity from persisted records and next-step links.
2. **Cross-Engine Exposure Narratives** (`#/narratives`): generated only from actual stored links (shared assets, supported chains, explicit entity matches). Each narrative states engines, evidence, steps, verification, confidence, what is known/unknown, why it matters and next actions. No proximity-only claims and no external LLM dependency.
3. **Executive Intelligence Report** (`#/reports`): existing 10-section server-generated report plus a live cross-engine narrative section and print/Save PDF support through print CSS.
4. **Remediation Command Center** (`#/remediation`): unified queue, detail view, existing status transitions, notes, audit history, role restrictions, and existing ATTACKMAP reconciliation on status changes.
5. **What-If Studio** (`#/whatif`): add multiple supported remediation actions, compare before/after risk, affected findings/assets/paths and explanations, remove/reset; explicitly simulated and session-scoped.
6. **Public entry and auth:** public landing page (`#/`), Privacy Policy (`#/privacy`), Terms of Service (`#/terms`), combined sign-in/create-workspace flow (`#/signin`). Protected routes show the auth gate when no session exists.
7. **Visual system:** graphite/stone with burnt orange/vermilion accent, IBM Plex Serif display + IBM Plex Sans/Mono, compact grouped top navigation, responsive mobile horizontal nav, visible focus states and reduced-motion handling.

## Authentication and organization model

- Registration creates a new user, a new organization workspace and an `owner` membership in that new workspace. It never joins an existing organization.
- Sign-in uses an HttpOnly session cookie. Sessions persist across reloads; sign-out invalidates the server session and clears the cookie.
- Protected API routes use the existing auth middleware; organization isolation is preserved. Public landing/legal pages do not call organization APIs.
- **OAuth:** Google/Apple sign-in is **not implemented** in this codebase. No OAuth environment variables are configured or required. The auth screen states that email/password is the only method and does not show fake OAuth buttons. Adding OAuth later would require provider client IDs/secrets and callback URLs, plus backend token exchange; none are present today.
- Password recovery is not implemented. The auth screen says so rather than showing a nonfunctional reset control.

## Demonstration script

1. Open the public landing page at `/`. Read the hero, scroll through the four engines and the Intelligence Core, and use **Explore the Platform** to inspect the clearly labeled fictional sample demo. Verify **Privacy Policy** and **Terms of Service** links.
2. Select **Get Started**, create a new workspace, and confirm the new workspace opens with its own empty state and no preloaded data from another organization.
3. On **Command Center**, verify the honest empty state, coverage limitations and engine status.
4. Import the sample files from `docs/examples/`: a VULNTRACE manifest, a PRIVILEGE access snapshot, an ATTACKMAP model and GHOSTPRINT observations (see docs for each engine).
5. Open **VULNTRACE**, inspect a finding drawer: advisory, package/version, evidence, risk breakdown and recommendation.
6. Open **PRIVILEGE**: inspect a permission-risk finding, affected identity/role/permission facts and rule evidence.
7. Open **ATTACKMAP**: inspect the model graph and a bounded potential path; note verified relationships versus potential conclusions.
8. Open **GHOSTPRINT**: inspect authorized observations, masking, finding rule, coverage limits and unassessed areas.
9. Open **Exposure Narratives**: select a narrative and trace engines, assets, findings, evidence, correlation steps, known/unknown statements and verification/confidence.
10. Open **Remediation**: filter/sort/group, open a finding, move status, add a note and review history. Confirm Command Center metrics and any reconciled ATTACKMAP paths update.
11. Open **What-If Studio**: add two or more supported actions, compare before/after risk and affected paths, remove one, reset, and confirm persisted findings remain unchanged.
12. Open **Reports**: review the executive sections and cross-engine intelligence, then use **Print / Save PDF** to produce a clean printed report.

## Genuine differentiators

- Four distinct evidence domains in one permissioned workspace, with explicit evidence provenance and no invented cross-engine links.
- Deterministic, explainable cross-engine narratives that distinguish verified, inferred, potential and unknown facts.
- Existing heuristic risk model reused for ranking; no opaque AI score and no external LLM required.
- Read-only multi-action What-If Studio that reuses the real risk and ATTACKMAP path logic without mutating data.
- Honest product posture: empty states, coverage gaps, limitations and simulated labels are visible rather than hidden.

## Known limitations

- OAuth (Google/Apple) and password recovery are not implemented.
- What-If scenarios are session-scoped (client state) and are not persisted.
- Executive PDF export uses the browser print dialog and print stylesheet, not a server-side PDF renderer.
- The live demo on the landing page is a clearly labeled fictional sample and does not access production organization data.
- Visual QA was performed only as recorded in the P5 completion report; no formal external accessibility audit or penetration test was performed.
- Existing GHOSTPRINT scope remains authorized observation import only; SURFACE does not scan, crawl, enumerate people or collect leaked credentials.
- A pre-existing timing assertion in `apps/api/tests/attackmap.test.ts` can flake on a loaded machine; it is unrelated to P5 and passes on rerun.

## Screenshot checklist

Take these from a real seeded workspace (not fabricated):

- [ ] Public landing hero (1440×900 and 390×844)
- [ ] Fictional sample demo section
- [ ] Sign-in / create-workspace panel (desktop and mobile)
- [ ] Command Center with real seeded findings (desktop and mobile)
- [ ] VULNTRACE finding drawer with evidence/risk
- [ ] PRIVILEGE finding detail
- [ ] ATTACKMAP path/graph
- [ ] GHOSTPRINT observations/finding
- [ ] Exposure Narrative detail
- [ ] Remediation queue and detail history
- [ ] What-If Studio before/after
- [ ] Executive Report and print preview
- [ ] Privacy Policy and Terms of Service

Screenshots are not included in this package; capture them from the running product so they reflect real behavior.
