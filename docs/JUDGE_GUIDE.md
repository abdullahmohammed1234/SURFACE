# SURFACE — Judge Guide

*See your exposure. Understand your risk. Take control.*

This guide is the short path through SURFACE for judges and reviewers. It takes about ten minutes to read and does not require the architecture documents.

## 1. What SURFACE is

SURFACE is a security intelligence platform that unifies four evidence domains inside one organization-scoped workspace:

| Engine | Question it answers | Input | Evidence status |
| --- | --- | --- | --- |
| **VULNTRACE** | Which exact package versions are exposed to known vulnerabilities, and through which dependency path? | `package-lock.json` (v1–v3) or pinned `package.json` | Findings `verified` against OSV.dev advisories |
| **PRIVILEGE** | Where does an access snapshot concentrate risk — wildcards, admin rights, separation-of-duties conflicts, stale or over-privileged access? | JSON bundle or CSV snapshot (users, roles, permissions, assignments) | Rules evaluated on uploaded facts; findings `inferred` |
| **ATTACKMAP** | Which potential paths connect internet-exposed services, assets, identities and vulnerable packages in the modeled infrastructure? | JSON or CSV infrastructure model (assets, services, explicit relationships) | Model relationships are declared facts; paths are `inferred` or `hypothetical` |
| **GHOSTPRINT** | What does authorized digital-exposure evidence show about public information, domain/email configuration, document metadata and digital footprint — and what was not assessed? | JSON or CSV observation bundle | Observations are facts (masked); findings are always `inferred` |

A shared **Intelligence Core** normalizes entities, deduplicates findings, stores evidence provenance, connects findings from different engines through stored entities and builds exposure chains. The deterministic `surface-risk-0.2` model ranks open findings, chains and assets so users know what to review first. It is a remediation-priority heuristic, **not** a probability of compromise; confidence is reported separately and never changes a score.

SURFACE is honest about what it does not do: it does not scan networks, crawl websites, enumerate people, collect leaked credentials, connect to a live identity provider, run AI-generated explanations in the product, or claim that a modeled path is a confirmed attack.

## 2. How the Intelligence Core connects the engines

1. **Normalize** — every engine emits findings, evidence, relationships and entities in one contract (`@surface/shared`).
2. **Resolve and deduplicate** — assets, packages, identities, roles, permissions and domains are resolved by stable identifiers; repeated imports update findings in place.
3. **Store provenance** — every finding points to evidence records with source, record id, SHA-256 prefix, collection time and verification.
4. **Connect** — exposure chains come from stored relationships; cross-engine narratives are generated **only** when findings from different engines share a stored asset, chain or explicit entity link. Shared proximity or similar names never create a link.
5. **Prioritize** — findings, chains and assets receive persisted assessments with factor explanations and a step-by-step breakdown.
6. **Explain and act** — Command Center, Exposure Narratives, Remediation, read-only What-If Studio and the Executive Report all read the same stored data.

## 3. How to run the application

Requirements: Node.js 22.13+ and npm 10+ (the API uses the built-in `node:sqlite` module).

```bash
npm install
npm run dev        # API on http://127.0.0.1:4000, web app on http://127.0.0.1:5173
```

Open <http://127.0.0.1:5173>. For a production-like run, build and start the API and the web preview in two terminals:

```bash
npm run build
# terminal 1 (API):
WEB_ORIGINS=http://127.0.0.1:4173 node apps/api/dist/index.js
# terminal 2 (web preview on port 4173, proxying /api to the API):
API_PROXY_TARGET=http://127.0.0.1:4000 npm run preview -w @surface/web -- --port 4173 --strictPort
```

The database (`data/surface.sqlite` by default) is created and migrated automatically on first start (migrations 1–6). To start from an empty workspace, stop the server and delete that file, or set `DATABASE_PATH` to a new path.

No API keys are required. VULNTRACE queries the public OSV.dev API (`OSV_API_BASE_URL`, default `https://api.osv.dev`). VULNTRACE scans use the network; if OSV cannot be reached, the scan is marked partial and the failure is shown — it is never reported as clean.

For the complete automated suite:

```bash
npm run check      # lint, typecheck, shared/API/web tests, production build
npm run test:e2e   # Playwright against a local mock OSV server (needs npm run build first)
```

## 4. Access the fictional demonstration

There are two clearly separated ways to explore SURFACE.

### A. Public landing walkthrough — no account, no setup

Open the landing page (`#/`). The **Guided investigation** section is a local, static, clearly labelled **fictional sample**. It never calls authenticated APIs and never mixes with organization data. Seven stops walk one example through the product:

1. Command Center
2. Vulnerability finding
3. Risky access
4. Modeled path
5. Digital exposure
6. Cross-engine narrative
7. What-if remediation

Each stop states its engine, verification status and limits. Use the stop list or Previous/Next to move through them for a quick understanding of the product, then select **Get Started** to create your own workspace.

### B. Full workspace with the sample files in `docs/examples/`

Creating a workspace (via **Get Started**) creates a new user, a new organization and an `owner` membership. The workspace starts empty and never shows another organization's data. Sign-in is email/password only: OAuth and password recovery are not implemented, and the auth screen says so.

To populate a fictional workspace, import these clearly fictional files through the UI (or the same API the UI uses, `POST /api/v1/scans`):

| Order | File | Engine | Notes |
| --- | --- | --- | --- |
| 1 | `docs/examples/vulntrace-demo-package-lock.json` | VULNTRACE | Lockfile v3 for a fictional service `checkout-api` (lodash 4.17.20, express 4.18.2 → minimist 0.2.1, debug 2.6.9 → ms 2.0.0). Against live OSV.dev it returns the real advisories for those pinned versions. |
| 2 | `docs/examples/privilege-demo.json` | PRIVILEGE | Access snapshot for the same fictional asset name `checkout-api`, with a wildcard admin role, a disabled service account holding it, and a separation-of-duties conflict. |
| 3 | `docs/examples/attackmap-model.json` (or `.csv`) | ATTACKMAP | A fictional Customer Portal → Payments DB / Batch Worker model with an internet-exposed service and a `trusts` edge to `identity:u_carol`. It does not reference the VULNTRACE or PRIVILEGE asset records. Its potential paths pick up supporting PRIVILEGE findings through the modeled identity `u_carol` and the shared `Wildcard Admin` role — that is what produces the cross-engine narratives (ATTACKMAP + PRIVILEGE). |
| 4 | `docs/examples/ghostprint-demo.json` (or `.csv`) | GHOSTPRINT | Fictional observations in reserved `.example` domains: contacts, DNS/email configuration, document metadata and footprint records, including gaps. |

All sample files are hand-written and fictional. They are not a live assessment. In this sample workspace VULNTRACE and PRIVILEGE create separate assets (identifiers `manifest:…` and `access-snapshot:…`) that share the display name `checkout-api`; a shared name never creates a link. Cross-engine narratives appear where stored data links engines: the ATTACKMAP potential paths carry supporting PRIVILEGE findings through the shared identity `u_carol` and the `Wildcard Admin` role, producing deterministic **inferred** narratives such as "Potential path: Customer Portal → Wildcard Admin" (score 58, 2 verified edges, 6 supporting findings). No connection is asserted without a stored link.

> **OSV disclosure.** With the default configuration, VULNTRACE calls the real OSV.dev API and shows genuine advisories. Automated tests and the SURFACE 1.1 visual QA run use a **local mock OSV server** (`e2e/mock-osv-server.mjs`) so results are deterministic. Screenshots in `artifacts/surface-1-1/` were captured with that local mock; findings shown there are seeded through real API endpoints and stored in SQLite, but the advisory responses came from the mock, not from the live OSV service. The shipped sample lockfile queries live OSV.dev when you upload it in your own workspace.

## 5. Recommended investigation walkthrough

**Step 1 — Landing (2 minutes).** Read the hero and the four engines, open **Explore the Platform** and step through the seven-stop fictional guided investigation. Note the "What is real, what is modeled" section: verified, inferred and simulated are distinct.

**Step 2 — Create a workspace.** Select **Get Started**, create an account and organization. Command Center opens with an honest empty state, coverage limitations and four engine cards. Nothing is preloaded.

**Step 3 — Import the samples.** Use the engine pages or the empty-state guidance to upload the four files in §4.B. After each import, check the coverage and warnings shown by the engine.

**Step 4 — Command Center.** The four emphasis figures (open findings, critical/high, assets, verified/inferred or similar values from the API) come from `GET /api/v1/command-center`. Read the "Most important exposure" spotlight, the guided investigation, the coverage note, four engine summaries, the priority feed (filter it by engine, severity/band, status and verification) and "Do next".

**Step 5 — VULNTRACE.** Inspect the scan history, coverage and dependency inventory (direct versus transitive). Open a finding: the drawer shows the at-a-glance strip (severity, verification, confidence, risk priority), why the finding exists (advisory, CVE, CVSS, dependency path, fixed version), why this priority (factors and breakdown), connected entities, remediation and supporting evidence. Triage changes apply immediately.

**Step 6 — PRIVILEGE.** Review the access model tabs (Users, Roles, Permissions, Assignments) and a finding such as a wildcard administrative role or a separation-of-duties conflict. Note that recommendations ask the role owner to confirm; SURFACE never asserts a permission is unnecessary, and the findings are labelled inferred from an uploaded snapshot with no live IdP.

**Step 7 — ATTACKMAP.** Open the infrastructure map (search, entity/relationship filters, hide-isolated). Select an entity and read its model provenance. Inspect a ranked potential path: entry, destination, every transition with provenance and evidence, supporting findings, missing conditions, assumptions and the potential-path disclaimer. Use the what-if panel on a path to see eliminated/remaining paths at unchanged stored state.

**Step 8 — GHOSTPRINT.** Inspect the exposure overview, findings and masked observations. Note the distinction between a verified observation, an inferred exposure, a coverage gap and an unverified hypothesis; check the ruleset and limitations (`ghostprint-rules-0.1`, 12 rules).

**Step 9 — Exposure Center and Intelligence Graph.** Exposure Center ranks open findings and chains across engines in one list; "Group by asset" and "Assets & context" let you edit criticality/context and watch risk recalculate with history. Intelligence Graph shows stored entities and evidence-backed relationships; the cross-engine entities section states that a shared asset is not an attack path.

**Step 10 — Exposure Narratives.** Open "Potential path: Customer Portal → Wildcard Admin" (ATTACKMAP + PRIVILEGE). It lists engines, every step (Customer Portal `trusts` Carol Ops, Carol Ops `member_of` Wildcard Admin), the supporting PRIVILEGE findings, evidence, known/unknown facts, confidence, verification and next actions. It is deterministic and evidence-backed — not AI-generated, and it states that a modeled path does not prove compromise or live reachability.

**Step 11 — Remediation.** Filter, sort and group the unified queue. Open a finding, change its status and add a note (audit-logged). Closing a finding (`resolved`, `accepted_risk`, `false_positive`) asks for explicit confirmation before saving. Resolving a supporting finding can reconcile ATTACKMAP paths.

**Step 12 — What-If Studio.** Add one or two supported actions, run the simulation and compare current and simulated risk, findings, chains, assets and potential paths. The page is read-only: nothing stored is changed, resolved or reconciled. Reset clears the session-scoped scenario.

**Step 13 — Reports.** Review the executive report (summary, distribution, coverage, infrastructure, digital exposure, priorities, potential paths, simulation when requested, cross-engine, evidence, remediation, methodology, limitations). Use **Download JSON**, **Download Markdown** or **Print / Save PDF**.

## 6. Important limitations and security boundaries

- **No AI in the product.** A `GeminiExplanationProvider` class exists on the server (`apps/api/src/ai/gemini.ts`) with grounding checks (`checkAiGrounding` in `@surface/shared`), and `GEMINI_API_KEY` is optional. **No API route, UI control or report calls it.** `GET /api/v1/capabilities` reports the provider name and whether a key is configured; the product does not generate AI explanations. Cross-engine narratives and all other text are deterministic.
- **OSV.dev is the vulnerability source of truth.** OSV responses are real in normal use; automated tests and the visual QA capture use a local mock OSV server. A failed OSV query makes the scan partial and is never shown as a clean result. The opt-in live test is `RUN_LIVE_OSV=1 npx vitest run tests/osv.live.test.ts` in `apps/api`.
- **Imports replace snapshots per engine.** PRIVILEGE, ATTACKMAP and GHOSTPRINT analyze authorized imported data only. They do not connect to live systems. Failed imports roll back and keep the previous snapshot.
- **GHOSTPRINT scope.** Authorized observation import only. It never scans, crawls, enumerates people or collects leaked credentials. Contact values and emails are masked before storage. A missing record is a coverage gap unless a verified absence was recorded.
- **Modelled ≠ confirmed.** ATTACKMAP paths are potential paths built from explicit model relationships and linked findings; they are `inferred` or `hypothetical`, never `verified`. Dependency edges and exposure chains are not confirmed attack paths. GHOSTPRINT findings are always `inferred`.
- **Risk model.** `surface-risk-0.2` is deterministic and unchanged in SURFACE 1.1. Scores rank remediation priority, not probability of compromise. No overall security score is computed, and no metric is invented.
- **What-If.** Read-only simulations are session-scoped (client state) and never persisted; only the legacy single-action ATTACKMAP what-if writes an audit record.
- **Auth and accounts.** Email/password only; scrypt password hashing; HttpOnly `SameSite=Lax` session cookie; login/logout invalidate sessions server-side. No OAuth, SSO, invitations, multi-organization switching or password recovery. `COOKIE_SECURE=true` is recommended behind HTTPS; HSTS is enabled only when `HSTS_ENABLED=true` and HTTPS is in use.
- **Isolation and authorization.** Every API query is scoped to the caller's organization from the session; cross-organization resources return 404. Roles: `owner`, `admin`, `analyst`, `viewer`, with permission checks (for example `findings:triage` is required to change status). Mutating requests are checked by the origin/CSRF guard. Uploads are validated for type, size and structure.
- **Export and print.** Executive PDF export uses the browser print dialog and print stylesheet; there is no server-side PDF renderer.
- **GHOSTPRINT data is fictional in samples.** Use reserved `.example` domains for demos.
- **Validation performed.** Automated lint, typecheck, unit/integration tests, a production build and Playwright E2E tests are run as recorded in the README and the SURFACE 1.1 report. Visual QA is an inspected screenshot record, not an external accessibility audit or penetration test. Neither a penetration test nor a formal security audit has been performed.
- **Operational scope.** Background scans run inside the API process; rate limits are in memory per process; SQLite is a single-node datastore. This is a competition-ready deployment, not a horizontally scaled service.

## 7. Where to look next

- `README.md` — features, commands, API surface, verification counts.
- `docs/SYSTEM_ARCHITECTURE.md` — modules, data flow and design decisions.
- `docs/DESIGN_SYSTEM.md` — tokens, components, motion and accessibility rules.
- `docs/VULNTRACE.md`, `docs/PRIVILEGE.md`, `docs/ATTACKMAP.md`, `docs/GHOSTPRINT.md` — engine details and input formats.
- `docs/SECURITY_MODEL.md` — threat model and controls.
- `docs/P5_SUBMISSION.md` — submission package and demo script.
- `artifacts/surface-1-1/visual-qa.md` — SURFACE 1.1 visual QA record and screenshot inventory.
