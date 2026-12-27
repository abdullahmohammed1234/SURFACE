# SURFACE — Competition Submission Package (P5.1 + SURFACE 1.1)

## Product description

**SURFACE — Unified Attack Surface Intelligence**

*See your exposure. Understand your risk. Take control.*

SURFACE connects evidence from four security intelligence engines — software supply-chain vulnerabilities (**VULNTRACE**), identity and permissions (**PRIVILEGE**), infrastructure relationships and potential attack paths (**ATTACKMAP**), and authorized organizational digital exposure (**GHOSTPRINT**) — inside one organization-scoped workspace. A shared Intelligence Core normalizes entities, evidence and relationships, and the deterministic `surface-risk-0.2` prioritization model ranks findings and exposures. Cross-engine narratives, remediation workflow, a read-only What-If Studio and an executive report make the combined evidence explainable and actionable.

SURFACE 1.1 is an additive editorial product transformation on top of P5.1: new design tokens, a grouped sidebar shell, an executive-briefing Command Center, per-engine mastheads and identities, refined finding detail, graph styling, remediation confirmation, What-If framing, a judge-facing landing walkthrough, consistent documentation and a new visual QA record. It does not change the four-engine architecture, the risk formula, engine rules, authentication, organization isolation or stored data.

## Technical architecture summary

- **Frontend:** React 19 + Vite + TypeScript. Tailwind CSS 4 token system, IBM Plex Serif/Sans/Mono bundled locally through `@fontsource`. Hash-based router with public landing, legal, auth and protected routes. Every page is lazy-loaded; Cytoscape lives in lazy chunks. Radix primitives are used only for Dialog and Slot; framer-motion handles restrained route/dialog motion with `MotionConfig reducedMotion="user"`.
- **Backend:** Express 5 + TypeScript, SQLite (`node:sqlite`, WAL), cookie sessions, Zod validation, organization-scoped authorization, audit logging, rate limiting, CSP/HSTS and origin/CSRF guard.
- **Four engines:** VULNTRACE (P1), PRIVILEGE (P2), ATTACKMAP (P3), GHOSTPRINT (P4). Engine routes, findings, evidence and risk weights are preserved.
- **Shared Intelligence Core:** entity resolution, finding deduplication, evidence provenance, exposure chains, graph projection and centralized risk prioritization (`@surface/shared`).
- **P5 additive modules:**
  - `apps/api/src/modules/p5-intelligence.ts` — Command Center aggregation, deterministically generated exposure narratives, remediation queue/details/history, read-only What-If simulation.
  - `apps/api/src/routes/p5.ts` — HTTP endpoints mounted under `/api/v1`.
  - `apps/api/src/modules/attackmap-service.ts` — multi-action read-only simulation helper.
  - `apps/api/src/routes/findings.ts` — optional triage note recorded in the existing transaction and audit log.
- **Database migrations (6 total):** 1 `baseline_p0`, 2 `p1_vulntrace_risk`, 3 `p2_cross_engine_intelligence`, 4 `p3_attackmap_infrastructure`, 5 `p4_ghostprint_exposure`, 6 `p5_remediation_notes` (`finding_remediation_notes`). P5.1 and SURFACE 1.1 add no migrations.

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

Triage (`PATCH /api/v1/findings/:id/triage`) accepts `{ status, note? }`.

## Feature summary

1. **Public landing and judge onboarding** (`#/`): editorial hero, four-step "For judges" strip, four engines (Reads / Output), Intelligence Core, a seven-stop **fictional** `Guided investigation` (Command Center, Vulnerability finding, Risky access, Modeled path, Digital exposure, Cross-engine narrative, What-if remediation), a "What is real, what is modeled" disclosure and legal links. The walkthrough is local to the page, calls no authenticated APIs and never mixes with organization data.
2. **Unified Command Center** (`#/overview`): executive-briefing layout with four emphasis figures, secondary stats, a "Most important exposure" spotlight, a `GuidedInvestigation` panel linking to engine workspaces, coverage/limitations note, four engine summaries, filterable priority feed, real activity and next steps. No overall security score is computed.
3. **Four engine workspaces** with distinct identities (masthead, accent, evidence-model note, sample-file pointer) inside one design language: VULNTRACE (upload, history, dependency inventory/graph, findings), PRIVILEGE (JSON/CSV snapshot import, access model tabs, findings, rules), ATTACKMAP (model import, infrastructure map, potential paths, path detail, what-if, rules/limits), GHOSTPRINT (observation import with local preview, coverage, findings, exposure details, ruleset).
4. **Finding detail** (`FindingDetailDrawer`): at-a-glance strip (severity, verification, confidence, risk priority) and numbered sections: why the finding exists, why this priority (factors and breakdown), connected entities, recommended remediation, what-if simulation (VULNTRACE package findings), supporting evidence, plus triage, asset context and assessment history. Engine facts stay distinct and honest.
5. **Exposure Center** (`#/exposure`), **Intelligence Graph** (`#/graph`), **Exposure Narratives** (`#/narratives`): one ranked priority list with asset grouping and context editing; stored entities/relationships with filters and cross-engine section; deterministic cross-engine narratives with steps, known/unknown facts, confidence, verification and actions.
6. **Remediation Command Center** (`#/remediation`): unified queue, detail, status transitions, notes, audit history, role restrictions, existing ATTACKMAP reconciliation. Closing a finding (`resolved`, `accepted_risk`, `false_positive`) requires an explicit second confirmation that explains the effect.
7. **What-If Studio** (`#/whatif`): three-step workflow (current state, proposed actions, simulated outcome), up to 20 supported actions, before/after risk, affected findings/assets/chains/paths, assumptions and reset. Session-scoped, read-only and explicitly simulated.
8. **Executive report** (`#/reports`): masthead, section jump navigation and full report (summary, distribution, coverage, infrastructure, digital exposure, priorities, potential paths, simulation when requested, cross-engine intelligence, assets, evidence, remediation, methodology, limitations) with JSON/Markdown downloads and print CSS.
9. **Auth and legal:** combined sign-in / create-workspace flow (`#/signin`) in a split editorial layout, Privacy Policy (`#/privacy`), Terms of Service (`#/terms`), guest gate. Protected routes never show organization data to guests.
10. **Visual system (SURFACE 1.1):** warm graphite/stone surfaces with hairline rules, burnt orange/vermilion accent, IBM Plex Serif/Sans/Mono, grouped sidebar navigation (Workspace, Engines, Intelligence, Action, Reporting), mobile scroll strip, tokenized semantic/engine colors, restrained motion and reduced-motion support. See `docs/DESIGN_SYSTEM.md`.

## Authentication and organization model

- Registration creates a new user, a new organization workspace and an `owner` membership in that new workspace. It never joins an existing organization.
- Sign-in uses an HttpOnly, `SameSite=Lax` session cookie. Sessions persist across reloads; sign-out invalidates the server session and clears the cookie.
- Protected API routes use the auth middleware; organization isolation is preserved. Public landing/legal pages do not call organization APIs.
- Roles: `owner`, `admin`, `analyst`, `viewer`; permissions checked server-side (for example `findings:triage` to change status).
- **OAuth:** Google/Apple sign-in is **not implemented**. No OAuth environment variables are configured or required. The auth screen states that email/password is the only method and shows no fake OAuth buttons. Password recovery is not implemented and is not shown as a working control.

## AI and OSV disclosure

- **AI explanations:** a `GeminiExplanationProvider` class exists at `apps/api/src/ai/gemini.ts` with grounding checks (`checkAiGrounding` in `@surface/shared`), and `GEMINI_API_KEY` / `GEMINI_MODEL` are optional server configuration. **No API route, UI control or report calls this provider.** `GET /api/v1/capabilities` reports `{ provider: 'gemini', configured: <bool>, explanationMode: 'evidence_grounded_only' }`. Cross-engine narratives, Command Center text, reports and all other product text are deterministically generated from stored data — not LLM output.
- **OSV.dev:** VULNTRACE queries OSV.dev (`OSV_API_BASE_URL`, default `https://api.osv.dev`) for the exact package versions in an uploaded manifest. Advisories are real vulnerability data; no API key is required. If OSV queries fail, the scan is marked partial and the failure is shown — never a clean result. Automated tests use a local mock OSV server (`e2e/mock-osv-server.mjs`) and the opt-in live test (`RUN_LIVE_OSV=1`). The SURFACE 1.1 visual QA capture also used the local mock OSV server against real seeded API/SQLite data; this is disclosed in `artifacts/surface-1-1/visual-qa.md` and `docs/JUDGE_GUIDE.md`.

## Demonstration script

The full judge-oriented version is in `docs/JUDGE_GUIDE.md`. Short form:

1. Open the public landing page (`#/`). Read the hero, use **Explore the Platform** to step through the seven-stop fictional guided investigation, and verify Privacy Policy and Terms of Service links.
2. Select **Get Started**, create a new workspace, and confirm the new workspace opens with its own empty state and no preloaded data.
3. On **Command Center**, verify the honest empty state, coverage limitations and engine status.
4. Import the fictional sample files from `docs/examples/`: `vulntrace-demo-package-lock.json` (VULNTRACE), `privilege-demo.json` (PRIVILEGE), `attackmap-model.json` or `.csv` (ATTACKMAP) and `ghostprint-demo.json` or `.csv` (GHOSTPRINT). VULNTRACE queries live OSV.dev when you upload the manifest.
5. Open **VULNTRACE**: inspect scan coverage, the dependency inventory/graph and a finding drawer (at-a-glance strip, advisory, dependency path, risk breakdown, fixed version, evidence, remediation, what-if).
6. Open **PRIVILEGE**: inspect a permission-risk finding, affected identity/role/permission facts and rule evidence. Note the inferred-risk notice and confirmation-oriented recommendations.
7. Open **ATTACKMAP**: inspect the infrastructure map, a bounded potential path, each transition's provenance and evidence, missing conditions, assumptions and the what-if panel.
8. Open **GHOSTPRINT**: inspect authorized masked observations, finding rules, coverage gaps and unassessed areas.
9. Open **Exposure Center** and **Intelligence Graph**: one ranked list across engines, asset grouping and context editing, stored relationships and cross-engine entities.
10. Open **Exposure Narratives**: select "Potential path: Customer Portal → Wildcard Admin" (ATTACKMAP + PRIVILEGE) and trace engines, findings, evidence, correlation steps, known/unknown facts, verification and confidence. A shared display name alone does not link two assets.
11. Open **Remediation**: filter/sort/group, open a finding, move status (confirm the closing dialog for closed statuses), add a note and review history. Confirm Command Center metrics and any reconciled ATTACKMAP paths update.
12. Open **What-If Studio**: add two or more supported actions, compare before/after risk and affected paths, remove one, reset, and confirm persisted findings remain unchanged.
13. Open **Reports**: review the sections and section jump navigation, export JSON/Markdown or use **Print / Save PDF**.

## Genuine differentiators

- Four distinct evidence domains in one permissioned workspace, with explicit evidence provenance and no invented cross-engine links.
- Deterministic, explainable cross-engine narratives that distinguish verified, inferred, potential and unknown facts; no LLM dependency.
- Explainable heuristic risk model reused for ranking (`surface-risk-0.2`); no opaque score, no probability-of-compromise claim and no invented overall security score.
- Read-only multi-action What-If Studio reusing real risk and ATTACKMAP path logic without mutating data.
- Honest product posture: empty states, coverage gaps, limitations, evidence-model notes and simulated labels are visible rather than hidden.
- Editorial product design that treats each engine as a distinct workspace inside one coherent platform.

## Known limitations

- OAuth (Google/Apple) and password recovery are not implemented.
- AI explanations are scaffolded (server class + grounding checks) but not enabled in the product; no endpoint or UI calls the provider.
- What-If Studio scenarios are session-scoped (client state) and not persisted.
- Executive PDF export uses the browser print dialog and print stylesheet, not a server-side PDF renderer.
- The live demo on the landing page is a clearly labelled fictional sample and does not access organization data.
- PRIVILEGE, ATTACKMAP and GHOSTPRINT analyze authorized imported snapshots only; no live IdP, network scanning or external collection. VULNTRACE is the only engine that makes outbound queries (to OSV.dev).
- Rate limits are in memory per API process; sessions and scans run inside a single API process with SQLite.
- Validation performed: lint, typecheck, shared/API/web unit and integration tests, production build, Playwright E2E, and a screenshot-based visual QA record. **No penetration test or formal security audit was performed.**
- A pre-existing timing assertion in `apps/api/tests/attackmap.test.ts` can flake on a heavily loaded machine; it is unrelated to P5 and passes on rerun.

## Screenshots and visual QA

Current genuine screenshots, the full 15-route × 5-viewport matrix and the SURFACE 1.1 visual QA record live in:

- `artifacts/surface-1-1/visual-qa.md` — QA record, defects found and fixed, disclosure of mock OSV use.
- `artifacts/surface-1-1/screenshots/` — required screenshots referenced in the QA record.
- `artifacts/surface-1-1/visual-matrix/` — all route/viewport captures.

The older `artifacts/p5-final/` set is the superseded P5.1 QA record and is kept for history only. `docs/screenshots/` holds `ghostprint-desktop.png` and `ghostprint-mobile.png`; both are regenerated by the P4 Playwright spec on each E2E run (last refreshed during the SURFACE 1.1 validation run) and are secondary to the `artifacts/surface-1-1/` set.
