# SURFACE 1.1 — Visual QA Record and Screenshot Inventory

Date: 2026-12-27
Scope: SURFACE 1.1 editorial transformation, judge onboarding and responsive review of the complete authenticated workspace plus public pages.
Capture script: `artifacts/surface-1-1/capture.mjs` (Playwright Chromium, `animations: 'disabled'`).
Machine: Windows, Node 22.18.0, production build (`npm run build`) served by `vite preview` behind the built API (`apps/api/dist/index.js`) and SQLite.

## 1. Method and disclosure

- **Data seeding:** one fictional organization, **Northstar Labs** (owner Maya Chen, `maya.chen@northstar.example`), was created through the real auth API and populated only through real API endpoints (`POST /api/v1/scans`) using the shipped fictional samples:
  - `docs/examples/vulntrace-demo-package-lock.json` (VULNTRACE)
  - `docs/examples/privilege-demo.json` (PRIVILEGE)
  - `docs/examples/attackmap-model.json` (ATTACKMAP)
  - `docs/examples/ghostprint-demo.json` (GHOSTPRINT)
- **OSV disclosure:** the capture ran the API against the repository's local mock OSV server (`e2e/mock-osv-server.mjs`, `OSV_API_BASE_URL=http://127.0.0.1:4322`). Advisory responses for VULNTRACE therefore came from the mock, not from live OSV.dev. All four imports, findings, risk assessments, chains, narratives, reports and screenshots were produced and stored through the real API and SQLite. In a normal workspace the same lockfile queries live OSV.dev.
- **Resulting stored dataset** (`artifacts/surface-1-1/seed-summary.json`): 4 imports; **35 open findings** (VULNTRACE 4, PRIVILEGE 13, ATTACKMAP 7, GHOSTPRINT 11); verification: 4 verified, 29 inferred, 2 hypothetical; 7 assets; 7 exposure chains; 12 GHOSTPRINT observations across 2 domains; 5 cross-engine narratives (ATTACKMAP + PRIVILEGE potential paths); 42 ranked priority rows (35 findings + 7 chains). VULNTRACE and PRIVILEGE each created a separate asset with the display name `checkout-api` (identifiers `manifest:…` and `access-snapshot:…`); they were not merged.
- **Concurrency:** capture servers ran on dedicated ports 4320–4322. `capture.mjs` stops only those ports before and after a run so the SQLite file is released between runs.
- **Automated overflow check:** for each of 15 routes at each of 5 viewports (75 page loads) the script measured `document.documentElement.scrollWidth - window.innerWidth` and `document.body.scrollWidth - window.innerWidth`; any value above 1 px was recorded as an overflow.
- **Manual visual review:** the images listed in §5 were opened and inspected after the final capture. Nothing in this record is based only on an automated check.

## 2. Viewport coverage

| Device label | Viewport | Matrix pages |
| --- | --- | --- |
| desktop | 1440 × 900 | 15 |
| laptop | 1366 × 768 | 15 |
| tablet | 768 × 1024 | 15 |
| mobile | 390 × 844 | 15 |
| small | 375 × 812 | 15 |

Routes in the matrix: `landing` (`/`), `privacy` (`/#/privacy`), `terms` (`/#/terms`), `signin` (`/#/signin`), `overview`, `vulntrace`, `privilege`, `attackmap`, `ghostprint`, `exposure`, `graph`, `narratives`, `remediation`, `whatif`, `reports`.

Matrix result: **75 / 75 captured, 0 horizontal overflows** (`MATRIX_OVERFLOWS []` in `capture.log`).
Additional checks at 390 × 844: finding drawer open **0 px** overflow (document and body); account menu opens inside the viewport; mobile nav strip remains horizontally scrollable with the next item peeking as a scroll affordance.

## 3. Screens considered and results

| Area | Required checks | Result |
| --- | --- | --- |
| Landing page | Hero hierarchy, typography, CTAs, fictional sample labels, mobile layout | PASS — inspected 1440 × 900, 1366 × 768, 768 × 1024, 390 × 844, 375 × 812 |
| Sign-in / registration | Split layout, readable form, no fake OAuth, mobile stacking | PASS — inspected desktop 1440 × 900 and 375 × 812 |
| Command Center | Briefing hero figures, spotlight, guided panel, coverage note, engine cards, feed, activity, next steps | PASS — inspected viewport, full page and mobile/tablet/small matrix |
| VULNTRACE | Masthead identity, sample pointer, upload layout, scan detail, graph, findings | PASS — inspected 1440 × 900 and 375 × 812 |
| PRIVILEGE | Masthead identity, model tabs, findings, rules | PASS — inspected 1440 × 900 |
| ATTACKMAP | Masthead, infrastructure map labels, legend, path list, path detail, provenance | PASS — inspected 1440 × 900, 768 × 1024 |
| GHOSTPRINT | Masthead, authorized-observations notice, overview, findings, masking | PASS — inspected 1440 × 900, 1366 × 768 |
| Exposure Center | Summary panel, toolbar, ranked rows | PASS — inspected 1440 × 900, 390 × 844 |
| Intelligence Graph | Node/edge readability, legend, filters, cross-engine notice | PASS — inspected 1440 × 900, 390 × 844 |
| Exposure Narratives | List/detail composition, inferred labels, steps, actions | PASS — inspected 1440 × 900 |
| Remediation | Summary strip, filters, queue, detail form, history | PASS — inspected 1440 × 900, full page, 390 × 844 |
| What-If Studio | Workflow rail, read-only warning, scenario builder, simulated results | PASS — inspected 1440 × 900, 1366 × 768, 375 × 812 |
| Reports | Masthead, section jump nav, coverage warning, summary tiles | PASS — inspected 1440 × 900, 768 × 1024, 375 × 812 |
| Finding detail dialog | At-a-glance strip, sections, wrapping, mobile drawer | PASS — inspected desktop 1440 × 900 and mobile 390 × 844 |
| Mobile navigation | Top bar, account menu, grouped scroll strip, no overlap | PASS — inspected 390 × 844; all 11 destinations exercised by the mobile E2E specs at 390 × 844 |
| Account menu | Single menu, workspace/user/role, sign out | PASS — inspected desktop and mobile |
| Privacy / Terms | Draft disclaimer, readable long-form text, mobile layout | PASS — inspected 390 × 844 and 375 × 812 |

No overlapping headers, unreadable text, broken dialogs, inaccessible controls, invented security score or unlabeled simulated figure were observed in the inspected images.

## 4. Defects found during the QA cycle and fixed

| # | Finding | Source | Fix |
| --- | --- | --- | --- |
| 1 | Narrative summary read “ATTACKMAP models a potential potential path …” when path status was `potential`. | Visual review (Exposure Narratives) | `apps/api/src/modules/p5-intelligence.ts` now builds “a potential path” / “an incomplete potential path” / “a \<status\> potential path”. Screenshot 16 and the matrix were recaptured. |
| 2 | What-If result tile labeled “Open findings” showed `42 → 40`, but the API “before/after items” set contains findings **and** exposure chains (35 findings + 7 chains). | Visual review (What-If results) | Renamed to “Findings + chains”; companion tile renamed “Total priority score”. |
| 3 | Graph explanatory copy still said “dashed cyan” / “solid green” after the new muted palette. | Visual review (Intelligence Graph, ATTACKMAP) | Copy now says “solid sage”, “dashed blue”, “dotted amber”; header comment updated. |
| 4 | Graph node labels were small at default zoom. | Visual review | Node labels 10 → 11 px, max width 96 → 112 px; edge labels 8 → 9 px; slightly brighter label colors. |
| 5 | Page header overline repeated the page name (“Intelligence / Intelligence Graph” above “Intelligence Graph”). | Visual review | Header overline is now a group label (`Workspace briefing`, `Engine workspace`, `Intelligence`, `Action workflow`, `Reporting`). |
| 6 | Sidebar card showed a person’s name under a “Workspace” overline, and the organization name appeared twice. | Visual review plus an E2E mobile visibility failure caused by the hidden sidebar copy being matched first | Sidebar card is now “Signed in” + user name + role; the organization name stays in the top-bar account summary, visible on every viewport. |
| 7 | Landing fictional sample figures did not match the seeded sample workspace (43 active / 25 critical-high / 4-of-37, “43 → 42”); the narrative stop described a VULNTRACE + PRIVILEGE shared asset that the shipped samples do not create. | Cross-check against `seed-summary.json` | Figures aligned to the seeded result (35 / 21 / 4 of 29 / 7 assets). What-If stop now shows “Current state vs. simulated outcome” instead of an invented count. Narrative stop and hero chain now use the real cross-engine narrative “Potential path: Customer Portal → Wildcard Admin” (ATTACKMAP + PRIVILEGE; 2 verified edges, 6 supporting findings, score 58). `docs/JUDGE_GUIDE.md` and `docs/P5_SUBMISSION.md` were corrected to state that shared display names do not merge assets. |
| 8 | Capture harness left Windows child processes listening on 4320–4322 after a run, locking `demo.sqlite` for the next run. | Tooling failure | `capture.mjs` stops only listeners on its three own ports in `finally` (and at start). Verified no listeners remain after the final run. |
| 9 | Early matrix screenshots (400 ms settle) caught loading skeletons on slower routes. | Visual review of matrix | Final matrix waits for `networkidle` plus 900 ms; refreshed matrix shows loaded pages (for example `attackmap-tablet-768x1024.png`, `exposure-mobile-390x844.png`). |

No functional, security or test regression was found during visual QA. No test assertion was weakened.

## 5. Required screenshots inspected

All files are in `artifacts/surface-1-1/screenshots/` (1440 × 900 unless noted). `07-command-center-full.png` (1440 × 5215) and `17b-remediation-full.png` (1440 × 3925) were viewed as downscaled JPEG previews because the PNGs exceed the image-attachment size limit; the previews were temporary and are not part of the inventory.

| File | What it shows |
| --- | --- |
| `01-landing-page.png` | Public landing page, 1440 × 900: editorial hero, evidence-chain panel, fictional-sample badge |
| `02-landing-guided-investigation.png` | Guided investigation section with the “What-if remediation” stop selected, seven stops listed |
| `03-sign-in.png` | Sign-in route, split layout, form panel |
| `04-registration.png` | Create-workspace route, split layout |
| `05-mobile-landing.png` | Landing page at 390 × 844 |
| `06-command-center.png` | Command Center briefing hero, guided investigation, engine status cards |
| `07-command-center-full.png` | Full Command Center: feed, activity, next steps |
| `08-finding-drawer.png` | Finding detail dialog from the Command Center: at-a-glance strip, triage, sections 01–02 |
| `09-vulntrace.png` | VULNTRACE workspace with masthead, sample pointer and scan detail |
| `10-privilege.png` | PRIVILEGE workspace with masthead, import card, access model |
| `11a-attackmap-masthead.png` | ATTACKMAP workspace top: masthead, import card, history |
| `11-attackmap-map.png` | ATTACKMAP infrastructure map and legend |
| `12-attackmap-paths.png` | Ranked potential attack paths with path detail |
| `12b-attackmap-path-detail.png` | Path detail: transitions, provenance, evidence, risk priority, disclaimer |
| `13-ghostprint.png` | GHOSTPRINT workspace top: masthead, authorized-observations notice, exposure overview |
| `13b-ghostprint-findings.png` | GHOSTPRINT findings list with inferred labels and confidence |
| `14-exposure-center.png` | Exposure Center summary panel and ranked list |
| `15-intelligence-graph.png` | Intelligence Graph with filters, canvas, legend and cross-engine section |
| `16-exposure-narratives.png` | Exposure Narratives master/detail with corrected summary text |
| `17-remediation.png` | Remediation workspace: summary strip, filters, queue, detail |
| `17b-remediation-full.png` | Full remediation detail: factors, calculation breakdown, evidence, related findings, form |
| `18-what-if-studio.png` | What-If Studio: workflow rail, read-only notice, scenario actions |
| `18b-what-if-results.png` | What-If simulated result: findings + chains, total priority score, explanations, notes |
| `19-executive-report.png` | Executive report masthead, section jump nav, coverage warning, summary tiles |
| `20-account-menu.png` | Account menu open with workspace, user, role and sign-out |
| `21-mobile-command-center.png` | Command Center at 390 × 844 with mobile top bar and navigation strip |
| `22-mobile-finding-drawer.png` | Finding drawer at 390 × 844 |
| `23-mobile-navigation.png` | Mobile account menu open at 390 × 844 |

Matrix images additionally inspected: `landing-laptop-1366x768`, `landing-tablet-768x1024`, `landing-small-375x812`, `signin-small-375x812`, `privacy-mobile-390x844`, `terms-small-375x812`, `overview-tablet-768x1024`, `overview-small-375x812`, `vulntrace-small-375x812`, `attackmap-tablet-768x1024`, `ghostprint-laptop-1366x768`, `graph-mobile-390x844`, `narratives-desktop-1440x900`, `remediation-mobile-390x844`, `remediation-desktop-1440x900`, `whatif-laptop-1366x768`, `whatif-small-375x812`, `reports-tablet-768x1024`, `reports-small-375x812`, `exposure-mobile-390x844`.

## 6. Screenshot inventory

### 6.1 Required screenshots — `artifacts/surface-1-1/screenshots/` (28 files)

```
01-landing-page.png
02-landing-guided-investigation.png
03-sign-in.png
04-registration.png
05-mobile-landing.png
06-command-center.png
07-command-center-full.png
08-finding-drawer.png
09-vulntrace.png
10-privilege.png
11a-attackmap-masthead.png
11-attackmap-map.png
12-attackmap-paths.png
12b-attackmap-path-detail.png
13-ghostprint.png
13b-ghostprint-findings.png
14-exposure-center.png
15-intelligence-graph.png
16-exposure-narratives.png
17-remediation.png
17b-remediation-full.png
18-what-if-studio.png
18b-what-if-results.png
19-executive-report.png
20-account-menu.png
21-mobile-command-center.png
22-mobile-finding-drawer.png
23-mobile-navigation.png
```

### 6.2 Visual matrix — `artifacts/surface-1-1/visual-matrix/` (75 files)

File pattern: `<route>-<device>-<width>x<height>.png`. Every combination below exists (15 × 5):

- Routes: `landing`, `privacy`, `terms`, `signin`, `overview`, `vulntrace`, `privilege`, `attackmap`, `ghostprint`, `exposure`, `graph`, `narratives`, `remediation`, `whatif`, `reports`.
- Viewports: `desktop-1440x900`, `laptop-1366x768`, `tablet-768x1024`, `mobile-390x844`, `small-375x812`.

### 6.3 Supporting records — `artifacts/surface-1-1/`

| File | Purpose |
| --- | --- |
| `capture.mjs` | Reproducible capture script (seed + screenshots + matrix + overflow checks) |
| `capture.log` | Final capture run log (`CAPTURE_EXIT=0`, `MATRIX_OVERFLOWS []`, mobile drawer overflow 0) |
| `seed-summary.json` | Stored dataset summary and disclosure read from the API after seeding |
| `validation/check.log` | Final `npm run check` log (lint, typecheck, shared/API/web tests, build) |
| `validation/e2e.log` | Final Playwright E2E log (19 passed) |
| `visual-qa.md` | This record |

## 7. Limits of this QA

- This is a screenshot-based visual review at the five specified viewports in Chromium. It is not a cross-browser test, a screen-reader audit or a formal accessibility audit.
- Only the routes listed above were captured; form validation errors, rejected-import panels, empty workspaces and some dialogs were exercised by the automated web/E2E suites, not individually screenshot-reviewed in this cycle.
- The mobile navigation is a horizontally scrollable strip; the next item peeks at 390 px and 375 px. Every destination is reachable and was clicked in the mobile E2E tests; no destination is hidden.
- Advisory responses in these screenshots came from the local mock OSV server, as disclosed in §1.
- Capture timestamps inside the UI (for example “Dec 26, 2026, 09:04 PM” in report headers) reflect the sandbox clock at capture time; the QA date is 2026-12-27.
