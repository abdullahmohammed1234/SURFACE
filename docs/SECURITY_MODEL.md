# SURFACE — Security Model

P2 builds on the P0 and P1 foundations. Implemented behavior is described in the present tense. Items marked **P2** were delivered in P2; remaining work is marked **Planned**.

## 1. Principles

1. **Tenant isolation is structural.** Every tenant table has `organization_id`; every query passes the authenticated organization id.
2. **Least privilege.** Workspace roles grant explicit permissions.
3. **Server-side secrets only.** Session secrets, OSV/NVD configuration and any future `GEMINI_API_KEY` live on the server. The browser bundle reads only `VITE_API_BASE_URL`.
4. **Validate everything.** Zod schemas validate request input. External API responses (OSV) are validated before use. Unknown fields are rejected (`.strict()` on scan, triage and what-if bodies).
5. **Honest data.** No fabricated findings; failed external queries are never reported as clean; assumed severity is labeled.
6. **Authorized targets only.** A scan run cannot exist without an `AuthorizedScope`; OSV is queried only for packages extracted from the manifest the user uploaded.
7. **Audit what changes.** Mutations and auth events append audit entries.

## 2. Organization isolation

- After authentication, `req.auth = { userId, organizationId, role }` comes from the session row joined with the user's membership.
- Organization ids from request bodies, query parameters or headers are never used. All repositories, `SurfaceIntelligenceCore`, the risk service, scan service and report route take `organizationId` from `getAuth(req)` and include `WHERE organization_id = ?` (or insert it).
- Lookups by id for another organization return `404 NOT_FOUND`, not `403`, so existence is not leaked. This covers assets, scans, scan packages, findings, evidence, risk assessments and chains; what-if with a foreign finding or package id returns `400` without revealing which organization owns it.
- Deduplication is scoped by organization: the same vulnerability in two organizations is two findings (`UNIQUE(organization_id, dedup_key)`). Package purls, vulnerabilities, evidence, chains and risk assessments are similarly unique per organization.
- Tests: `apps/api/tests/isolation.test.ts` (assets, findings, evidence) and `apps/api/tests/scan-security.test.ts` (scan, packages, finding detail, evidence, assessment, priorities, what-if, triage, chains, overview, report, audit logs across two organizations with the same fixture lockfile; foreign ids return 404/400 and never leak findings). P2 adds `apps/api/tests/privilege.test.ts` (PRIVILEGE model, imports, findings, asset risk/edit and reports across organizations) and `apps/api/tests/cross-engine.test.ts` (unified priorities, graph engines, report scope across organizations).
- **Limitation:** each user has exactly one organization (the first membership). Multi-organization switching and invitations are not implemented.

## 3. Authentication

- Passwords: at least 12 characters, at most 200, hashed with scrypt (`N=16384, r=8, p=1`, 64-byte key, random 16-byte salt). Format `scrypt$N$r$p$salt$hash`. Verification uses `timingSafeEqual`.
- Login failure returns one generic message and runs a hash check even for unknown emails to keep timing similar.
- Sessions: 32 random bytes (base64url) in an `HttpOnly`, `SameSite=Lax`, `Path=/` cookie; `Secure` when `COOKIE_SECURE=true`. Only the SHA-256 of the token is stored. Expired sessions are deleted when presented.
- Logout deletes the session row and clears the cookie.
- Registration and login are rate limited in memory (30 requests per 10 minutes per IP); general API and upload routes have their own limits (see §7).
- **Planned:** persistent (shared-store) rate limiting, account lockout, email verification, password reset, MFA, session listing and revocation, SSO.

## 4. CSRF and CORS

- CORS allows only origins from `WEB_ORIGINS`, with credentials; `Content-Disposition` is exposed for report downloads. Default: `http://localhost:5173,http://127.0.0.1:5173`.
- `mutationGuard`: every state-changing request (`POST`, `PATCH`, `PUT`, `DELETE`) must have `Content-Type: application/json` (else `415`), and, when an `Origin` header is present, it must be an allowed origin (else `403`). HTML forms cannot send `application/json`, which blocks classic CSRF.
- Combined with `SameSite=Lax`, cross-site state changes need a preflighted fetch from an allowed origin.
- **Planned:** add double-submit CSRF tokens if the web app is ever hosted on a different site than the API.

## 5. Authorization

Permissions are defined in `apps/api/src/auth/permissions.ts`:

| Permission | owner | admin | analyst | viewer |
| --- | :-: | :-: | :-: | :-: |
| `organization:read` | ✓ | ✓ | ✓ | ✓ |
| `organization:manage` | ✓ | ✓ | | |
| `assets:read` | ✓ | ✓ | ✓ | ✓ |
| `assets:write` | ✓ | ✓ | ✓ | |
| `findings:read` | ✓ | ✓ | ✓ | ✓ |
| `findings:triage` | ✓ | ✓ | ✓ | |
| `scans:run` | ✓ | ✓ | ✓ | |
| `audit:read` | ✓ | ✓ | | |

Route guards:

- Upload a manifest or access snapshot (`POST /scans`), run a scan or PRIVILEGE import: `scans:run`.
- Read scans, packages, scan dependency graphs, the access model (`GET /privilege/model`), findings, evidence, chains, graph, priorities, risk assessments, overview, reports, and run what-if: `findings:read`.
- Change triage: `findings:triage` (viewers get `403`; the UI disables the triage control for viewers).
- Create assets and edit criticality, environment, owner or context (`POST /assets`, `PATCH /assets/:id`): `assets:write` (viewers get `403`).
- Audit log: `audit:read` (owner/admin).

Denied actions return `403 FORBIDDEN` with the role and missing permission. Tests in `scan-security.test.ts` and `privilege.test.ts` verify that a viewer cannot import snapshots, edit assets or triage, and that unauthenticated calls return `401`.

## 6. Input validation and output safety

- `parseInput(schema, data, source)` returns validated data or throws `400 VALIDATION_FAILED` with `{ source, issues: [{ path, message, code }] }`.
- Default request bodies are limited to 256 kB; `POST /api/v1/scans` has a dedicated 3 MB JSON body limit to carry a 2 MB manifest plus escaping overhead. Larger bodies return `413`. Oversized manifests (> 2 MB of content) return `400`/`413` and never reach the parser.
- Malformed JSON returns `400 BAD_REQUEST`; an unsupported manifest extension returns `415`; an invalid or non-JSON manifest returns `400` with the parser reason.
- Unknown `/api/*` routes return JSON `404`. Unhandled errors return a generic `500 INTERNAL` with the request id; details are logged on the server only and scan error logs contain only the scan id and a truncated message, not manifest contents.
- `PATCH /assets/:id` validates `criticality`, `environment`, `owner` and `context` with a strict Zod schema (unknown keys rejected, length and enum limits). Invalid asset ids return `404`; foreign organization ids also return `404`.
- **OSV references are untrusted external data.** Only `https:` URLs are kept during normalization (HTTP, `javascript:`, `data:` and `file:` are dropped, capped at 25 references × 500 chars). React escapes all rendered text; no `dangerouslySetInnerHTML` is used. External links use `target="_blank" rel="noreferrer noopener"` and pass through `safeExternalUrl` (`apps/web/src/lib/url.ts`, accepts only `https:` URLs) before rendering, including evidence source links, finding source links and dependency-graph advisories.
- OSV responses are validated structurally (batch results array length must equal the query count, ids must be strings, detail record id must match the requested id, non-JSON or invalid payloads are failures). Advisory titles, details and remediation text are length-limited before storage/display.
- Report downloads use `Content-Disposition: attachment`.

## 7. Secure configuration

- `apps/api/src/config/env.ts` validates every variable with Zod and fails fast with a readable message. `.env` is git-ignored; `.env.example` documents every key with empty secrets.
- `NODE_ENV=production` suppresses verbose error logs in responses.
- The server binds to `127.0.0.1`. Put a TLS-terminating reverse proxy in front for production, then set `COOKIE_SECURE=true` and HTTPS origins.
- Headers on every API response: `X-Request-Id`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-site`, `Cache-Control: no-store`. `X-Powered-By` is removed. The API only returns JSON, Markdown and files, so the policy allows no browser loads at all.
- **HSTS (P2):** `Strict-Transport-Security: max-age=31536000; includeSubDomains` is sent only when `HSTS_ENABLED=true` AND the deployment is HTTPS-compatible (`COOKIE_SECURE=true` or `NODE_ENV=production`). Plain-HTTP local setups are never pinned. The variable is opt-in (default `false`).
- **Web CSP (P2):** `apps/web/vite.config.ts` sets `Content-Security-Policy` for the built app and preview: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'` (inline styles are needed for React style attributes and graph layout). The dev server adds `'unsafe-inline'` for the React refresh preamble and `ws://127.0.0.1:* ws://localhost:*` for HMR. A production reverse proxy should send the strict policy with the production API origin in `connect-src`. The API policy and HSTS behavior are covered by `apps/api/tests/security.test.ts`; the Playwright suite runs the built app through the Vite preview server, which serves the strict policy.
- **Rate limits (P2):** in-memory fixed-window limiters keyed by client IP with a bounded map (expired entries cleaned above 5,000 keys); rejected requests get `429 RATE_LIMITED` and `Retry-After`. Settings: general API `API_RATE_LIMIT_MAX` per `API_RATE_LIMIT_WINDOW_MS` (default 1200 per 60 s), upload `SCAN_RATE_LIMIT_MAX` per `SCAN_RATE_LIMIT_WINDOW_MS` on `POST /api/v1/scans` (default 60 per 10 min), auth 30 register/login per 10 min. Limits are per API process; a shared store is planned.

## 8. File upload handling (VULNTRACE, PRIVILEGE and ATTACKMAP, implemented)

`POST /api/v1/scans` accepts `{ filename, content }` JSON only. The manifest is handled as follows (`apps/api/src/upload/safeUpload.ts`, `apps/api/src/engines/vulntrace/service.ts`):

- Maximum content size 2 MB (2,097,152 characters); the route body limit is 3 MB; larger payloads return `413`.
- Filename: 1–160 chars, must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`; no path separators, `..`, NUL bytes or control characters. The stored/displayed name is metadata only and is never used as a filesystem path.
- Extension must be `.json` or `.lock` (case-insensitive); anything else returns `415`. The content type is not trusted — content is validated by parsing.
- Content must be non-empty, contain no NUL bytes and its UTF-8 byte length must match the declared size. The server computes SHA-256 over the content for evidence and scan provenance.
- Uploaded files are **never written to disk, never extracted as archives and never executed**. Parsing is JSON-only with package/edge caps (5,000 packages, 20,000 edges) so a large manifest cannot allocate unbounded data. A file over the package cap is rejected with a `TOO_MANY_PACKAGES` error; extra edges beyond 20,000 are dropped with a warning.
- Duplicate package entries are merged; invalid JSON or malformed package structures reject the upload before any scan run is created.
- No remote URL, repository URL or arbitrary scan target is accepted.
- Covered by `apps/api/tests/security.test.ts`, `lockfile.test.ts` and `scan-security.test.ts` (malicious names, NUL bytes, oversized content, bad extension, cross-org ids, unauthenticated requests, viewer role, invalid triage/what-if input).
**PRIVILEGE access snapshots (P2):** `POST /api/v1/scans` with `engine: "privilege"` accepts `.json` and `.csv` files (max 2 MB) under the same filename, NUL-byte and size rules. The upload is parsed as data only and is never written to disk or executed. CSV parsing is RFC 4180-style with quote/escape handling, BOM stripping, a maximum of 12,000 data rows and strict header checks (known columns, no duplicates, `record_type` required). JSON accepts only the documented keys with strict unknown-key rejection. Record limits: 2,000 users, 500 roles, 2,000 permissions, 5,000 assignments, 5,000 role-permission links, at most 200 permissions per role. Every invalid, duplicate, ambiguous or dangling record rejects the whole import with an issue list (up to 30 issues plus an overflow note) and stores nothing. Tests: `apps/api/tests/privilege.test.ts` (malformed JSON/CSV, unknown keys/columns, dangling references, duplicates, limits, size/extension policy).
**ATTACKMAP infrastructure models (P3):** `POST /api/v1/scans` with `engine: "attackmap"` accepts `.json` and `.csv` files (max 2 MB) under the same filename, NUL-byte and size rules. Files are parsed as data only and are never written to disk or executed. JSON accepts only the documented keys with strict unknown-key rejection; CSV uses strict header checks and requires every non-applicable column to be empty. Limits: 1,000 assets, 3,000 services, 10,000 relationships, 15,000 CSV rows, 40 listed issues. Duplicate/colliding identifiers, self-loops, bad enums and unresolved local references reject the upload before a run is created; unresolved cross-engine references and skipped records are reported as partial coverage. No remote URL or arbitrary target is accepted. Covered by `apps/api/tests/attackmap.test.ts`.
**GHOSTPRINT exposure observations (P4):** `POST /api/v1/scans` with `engine: "ghostprint"` accepts `.json` and `.csv` files (max 2 MB) under the same filename, NUL-byte and size rules. Files are parsed as data only; URLs in observations are stored as provenance and never fetched. JSON accepts only documented keys with strict unknown-key rejection and per-record metadata schemas; CSV uses strict header checks and requires the `record_type` column. Limits: 2,000 observations, 4,000 CSV rows, 600-character descriptions, 1,500-character evidence, 4,000-character metadata JSON, 40 listed issues. Unsupported record types, bad enums/dates/hostnames, duplicate observations, future/empty dates, organization-spoofing `organization_id` values and unknown or foreign `asset_id` references reject the upload before a run is created. Contact values and email addresses in description/evidence are masked on import; original personal contact values are never stored. The import is transactional and replaces the observation snapshot atomically. Empty imports and header-only CSVs are rejected and never treated as proof of absence. Covered by `apps/api/tests/ghostprint.test.ts` and `e2e/p4.spec.ts`.
- **Planned:** store uploads outside the web root (or in object storage) if original files must be retained, sandbox archive scanning for future formats.

## 9. Authorized security-data processing

- `ScanRun.scope` is an `AuthorizedScope`: `{ scopeId, authorizedByUserId, authorizedAt, authorizationRef, targets: [{ kind: 'package_lock', ... }] }`. The scan service creates it from the authenticated user and the uploaded manifest hash/filename; a run cannot exist without it.
- `VulntraceEngine.validateScope` rejects empty scopes and targets other than `package_lock` / `manual_input`.
- OSV.dev is queried only for package name/version/ecosystem coordinates extracted from the uploaded manifest. SURFACE does not contact package registries, repositories or other targets, does not fetch arbitrary URLs, does not scan networks and does not execute package code.
- Outbound requests go only to `OSV_API_BASE_URL` (default `https://api.osv.dev`, server-side configuration, never client-supplied). Tests inject a mock fetch or point the base URL at a local mock server.
- PRIVILEGE makes **no outbound requests** at all. Its `AuthorizedScope` target is `{ kind: 'access_snapshot', value: filename }` built from the authenticated user and the uploaded file; remote URLs are rejected by `validateScope`. The uploaded file is treated as an authorized access snapshot and is the only data source; findings are labeled `inferred`.
- ATTACKMAP also makes **no outbound requests**. Its `AuthorizedScope` target is `{ kind: 'infrastructure_model', value: filename }`; it never scans networks, resolves hosts or fetches URLs. Path findings are `inferred` or `hypothetical`, never `verified`. Imported relationships are declared facts of the authorized model backed by file evidence, not live-verified observations.
- Interrupted scans (`queued`/`running` at startup) are marked `failed`; no background work resumes silently.

## 10. Auditability

- `recordAudit` appends `{ id, organizationId, actorUserId, action, resourceType, resourceId, metadata, ip, createdAt }`.
- Events implemented: `auth.register`, `auth.login`, `auth.login_failed`, `auth.logout`, `asset.created`, `asset.updated` (changed fields, previous and new criticality, whether risk was recalculated), `scan.started`, `scan.completed`, `scan.failed` (these three include the engine, so PRIVILEGE and ATTACKMAP imports are recorded too), `finding.triage_changed` (from/to status), `prioritization.what_if` (target counts), `attackmap.what_if` (action, target id, before/after path counts, eliminated count and score changes), `attackmap.reconciled` (trigger, changed finding/asset id, paths, inserted/updated/reopened/resolved counts, path rules version), `attackmap.reconcile_failed` (trigger, changed finding/asset id, error summary; recorded outside a rolled-back triage/asset transaction or when a scan reconciliation fails), `report.exported` (format, whether a simulation was included); `finding.note_added` (remediation note, P5) and `prioritization.studio_simulation` (What-If Studio action count and target ids, P5; read-only — the simulation request is audited but stored findings, assets, evidence and reconciliation are unchanged).
- Audit metadata stores ids, counts, statuses and formats — not manifest content or secrets.
- The audit log is read-only through the API (`GET /api/v1/audit-logs`, `audit:read`).
- **Limitation:** the audit log is in the same SQLite database. Production should ship entries to append-only external storage.

## 11. AI safety

- **AI is scaffolded only (SURFACE 1.1):** `GeminiExplanationProvider` and the shared grounding checks exist server-side, and `GEMINI_API_KEY` is optional. No API route, UI control or report calls the provider; product text (including cross-engine narratives) is deterministic. `GET /api/v1/capabilities` reports the provider name, whether a key is configured and `explanationMode: 'evidence_grounded_only'`. (An older `/overview` page component that displayed the provider status is no longer routed; the Command Center does not show an AI status tile.)
- AI never creates findings, never changes scores and never changes verification status.
- The prompt contains only the finding, its risk explanation and supplied evidence, and instructs the model to answer only from that evidence.
- Output must be strict JSON. Non-JSON or empty output is discarded (`AiGroundingError`).
- `checkGrounding` marks answers ungrounded when citations do not match supplied evidence.
- **Planned:** AI explanation endpoint with per-organization rate limits, prompt-injection resistance tests, stored explanations linked to evidence hashes, UI disclaimer.

## 12. Known security limitations (P3)

| Area | Limitation | Planned handling |
| --- | --- | --- |
| Rate limiting | In-memory, per process (general API, uploads, auth); scans are also bounded by one active scan or import per organization | Shared store (for example Redis) for multi-process deployments |
| Sessions | No rotation on privilege change, no idle timeout | Rotate on login/password change; idle + absolute TTL |
| CSRF | Origin + content-type guard, no tokens | Double-submit token if cross-site hosting is needed |
| SQLite | File permissions and backups are deployment responsibilities | Managed storage, encrypted backups (deployment) |
| Audit log | Same database as app data | Ship to append-only storage |
| Reports | Downloads are JSON/Markdown attachments; Markdown table cells are escaped for pipes/newlines | Recheck when new formats such as CSV are added |
| CSP / HSTS | API and web CSP set; HSTS is opt-in and requires HTTPS (`COOKIE_SECURE=true` or production); web CSP allows inline styles and local API origins in `connect-src` | Tighten `connect-src` to the deployed API origin at the reverse proxy; nonce-based styles if inline styles are removed |
| Scan job | Runs in the API process; a crash marks the scan failed | Move to a worker process with a durable queue |
| Cross-org composite foreign keys | Enforced by application queries, not composite FKs | Consider composite FKs in a later migration |
| Dependency supply chain | `npm audit` reported 0 vulnerabilities at P2 delivery | CI audit gate + lockfile review |
| PRIVILEGE rules | Snapshot-only and rule-limited (7 rules); no live IdP data, MFA state or policy conditions; findings are inferred | Live connectors and policy-aware rules (planned) |
| ATTACKMAP scope | Paths cover only uploaded model relationships and same-organization linked findings; no network discovery, drift detection or live verification of imported relationships; bounded search can truncate large models (reported) | Treat imported models as declared facts, review with model owners; expand model coverage over time |
| GHOSTPRINT | Snapshot-only and rule-limited (12 rules, `ghostprint-rules-0.1`); no DNS resolution, crawling, URL fetching, document content inspection or live collection; findings inferred from supplied observations; coverage gaps are not proof of absence | Authorized connectors and scheduled observation imports if requested; keep findings explicitly inferred |
