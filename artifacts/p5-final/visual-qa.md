# P5.1 Visual QA Record

Date: 2026-12-26. All images come from the running built application with one seeded fictional organization (`Northstar Labs`) and real stored results from all four engines. The capture script is `artifacts/p5-final/capture.mjs`. No application output was edited or mocked for screenshots.

## Required screenshot set (inspected)

| Screenshot | Page | Viewport | Result | Notes |
| --- | --- | --- | --- | --- |
| `screenshots/01-landing-page.png` | Public landing hero | 1440×900 | PASS | Hero, CTAs, four-engine labels and fictional-data label readable. |
| `screenshots/02-landing-product-demo.png` | Landing demo section | 1440×900 | PASS after fix | Demo heading was hidden behind the sticky header after anchor scrolling. Added `scroll-mt-16`; recaptured and re-inspected. |
| `screenshots/03-sign-in.png` | Sign-in | 1440×900 | PASS | Combined flow, email/password, visibility control, no fake OAuth buttons. |
| `screenshots/04-registration.png` | Registration | 1440×900 | PASS | Combined flow switched to create-workspace mode. |
| `screenshots/05-command-center.png` | Command Center | 1440×900 | PASS after fix | Desktop navigation clipped “Design system” at 1440px. Changed full labels to 2xl breakpoint; recaptured and re-inspected. |
| `screenshots/06-vulntrace.png` | VULNTRACE | 1440×900 | PASS | Scan result, package summary and findings readable. |
| `screenshots/07-privilege.png` | PRIVILEGE | 1440×900 | PASS | Access snapshot summary, coverage and model readable. |
| `screenshots/08-attackmap.png` | ATTACKMAP | 1440×900 | PASS | Infrastructure model graph and path workspace visible without page overflow. |
| `screenshots/09-ghostprint.png` | GHOSTPRINT | 1440×900 | PASS | Findings with inferred/verified status, evidence and risk readable. |
| `screenshots/10-intelligence-narrative.png` | Narrative detail | 1440×900 | PASS after fix | Suggested actions repeated the same potential-path sentence twice. Deduplicated actions; recaptured and re-inspected. |
| `screenshots/11-remediation.png` | Remediation queue | 1440×900 | PASS | Summary counters, filters and queue visible. |
| `screenshots/12-what-if-studio.png` | What-If Studio | 1440×900 | PASS after fix | Mixed-engine remediation scenario previously failed for non-VULNTRACE findings. Fixed backend simulation; before/after result and explanations now render. |
| `screenshots/13-executive-report.png` | Executive report | 1440×900 | PASS | Report header, actions, coverage warning, summary and charts readable. |
| `screenshots/14-mobile-command-center.png` | Mobile Command Center | 390×844 | PASS | Single-column metrics, readable figures, no page overflow. |
| `screenshots/15-mobile-navigation.png` | Mobile navigation + account menu | 390×844 | PASS | Mobile tab bar and account menu usable; sign-out visible. |
| `screenshots/16-finding-drawer.png` | Finding detail dialog | 1440×900 | PASS | Dialog fits viewport, close control visible, content readable. |
| `screenshots/17-account-menu.png` | Workspace/account menu | 1440×900 | PASS | Menu stays inside viewport and exposes account, role and Sign out. |

## Additional viewport matrix

`artifacts/p5-final/visual-matrix/` contains 75 rendered screenshots: 15 routes × 5 viewports.

Routes: landing, Privacy Policy, Terms of Service, sign-in, Command Center, VULNTRACE, PRIVILEGE, ATTACKMAP, GHOSTPRINT, Exposure Center, Intelligence Graph, Narratives, Remediation, What-If Studio, Reports.

Viewports: 1440×900, 1366×768, 768×1024, 390×844, 375×812.

Automated checks across all 75 renders:
- Document and body scroll width never exceeded viewport width (0 overflows).
- Public pages were rendered in a guest context; application pages were rendered with the seeded session.
- Lazy-loaded pages can show their documented skeleton loading state when captured quickly; this is expected loading feedback, not an error.

Pages from this matrix that were manually inspected as images:
- Privacy Policy at 1366×768: PASS — readable legal draft, clear header and hierarchy.
- Command Center at 768×1024: PASS — two-column metrics, sticky header and horizontally scrollable navigation.
- Command Center at 375×812: PASS — readable metrics, no horizontal page overflow.
- GHOSTPRINT at 390×844: PASS — coverage overview and authorized-observation notice readable.
- Remediation at 390×844: PASS — summary grid and filters usable.
- Reports at 375×812: PASS — report actions and warning readable.
- Narratives and What-If at 390×844: loading skeletons observed; required loaded desktop screenshots were inspected separately.

## Defects found and fixed in P5.1

1. **Sign-out did not invalidate the server session.** `handleSignOut` called `POST /auth/logout` without a JSON body; the state-changing request guard rejected it. UI state cleared but the HttpOnly session cookie and server row stayed valid. Fixed in `apps/web/src/App.tsx`; browser regression test in `e2e/auth.spec.ts`.
2. **Direct navigation between sign-in and registration URL modes kept the old form mode.** `AuthPanel` kept its initial state. Fixed with `key={route.mode}` in `apps/web/src/App.tsx`; covered by auth E2E.
3. **What-If remediation failed for GHOSTPRINT/PRIVILEGE findings.** UI offered them, but backend passed every finding to the ATTACKMAP simulator, which only accepts VULNTRACE targets. Fixed in `apps/api/src/modules/p5-intelligence.ts`; API regression test added in `apps/api/tests/p5.test.ts`.
4. **Desktop navigation clipped “Design system” at 1440px.** Full labels are now shown at the 2xl breakpoint; shorter labels are used at 1440 and below. `apps/web/src/components/domain/app-shell.tsx`.
5. **`Explore the Platform` anchor hid the demo heading under the sticky header.** Added scroll margin in `apps/web/src/pages/landing.tsx`.
6. **Duplicate suggested action in shared-asset narratives.** Deduplicated in `apps/api/src/modules/p5-intelligence.ts`.

## Remaining visual issues

- Mobile navigation is a horizontal scroll strip. The next tab is partially visible at the right edge on narrow screens as a scroll cue. All tabs are reachable and have 40px touch targets; this is intentional.
- No manual image inspection was performed for every one of the 75 matrix images. All required 17 screenshots were inspected, the matrix was checked automatically for overflow, and the matrix pages listed above were inspected manually.
