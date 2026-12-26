# GHOSTPRINT — organizational digital exposure intelligence (P4)

GHOSTPRINT is SURFACE's fourth implemented engine. It identifies, classifies and prioritizes **organizational digital exposure** from **authorized observation bundles** supplied by the organization as JSON or CSV.

> **GHOSTPRINT does not perform arbitrary external reconnaissance.** It never scans networks or hosts, crawls websites, enumerates people, collects leaked credentials, attempts authentication or exploits services. Every fact comes from the imported observations, and every finding is inferred from a supplied record. Public exposure alone is never presented as compromise, breach or unauthorized access.

| Property | Value |
| --- | --- |
| Engine id | `ghostprint` |
| Engine version | `0.1.0` |
| Ruleset version | `ghostprint-rules-0.1` (12 rules) |
| Migration | 5 (`p4_ghostprint_exposure`) |
| Input | `.json` or `.csv` observation bundle, max 2 MB, at most 2,000 observations (4,000 CSV rows) |
| Finding categories | `identity_exposure`, `misconfiguration` |
| Verification | findings are always `inferred`; observations and file evidence are `verified` facts of the upload |
| Risk model | shared `surface-risk-0.2`, weights unchanged |

Samples (clearly fictional, reserved `.example` domains, invented values only):

- [docs/examples/ghostprint-demo.json](examples/ghostprint-demo.json) — 12 observations across two domains; 11 findings and 1 coverage gap (CAA `not_collected`).
- [docs/examples/ghostprint-demo.csv](examples/ghostprint-demo.csv) — the same 12 observations in CSV form.

## 1. Scope and exposure areas

| Category | Record types | What it covers |
| --- | --- | --- |
| `public_information` | `public_contact`, `internal_metadata`, `public_document`, `information_disclosure`, `internal_system_reference` | Publicly exposed organizational contacts; exposed internal/non-public metadata; public documents containing organizational information; authorized assessment disclosures; public references to internal systems |
| `domain_email` | `dns_observation` | SPF, DMARC and DKIM observations (`record = spf \| dmarc \| dkim`, plus `caa`/other records kept for coverage). Missing evidence is distinguished from verified absence |
| `metadata_documents` | `document_metadata` | Document metadata revealing authoring paths, software, internal hostnames or other internal fields |
| `digital_footprint` | `digital_footprint`, `domain_identity`, `obsolete_record` | Public organizational endpoints and service references, unexpected public references to internal assets, duplicate or inconsistent domain identity records, potentially outdated public records |

### Absence versus missing evidence

A record that was not supplied is **unknown**. GHOSTPRINT never turns an omitted record into a finding. DNS observations must state `presence: "absent_verified"` to support a missing-record finding; `presence: "not_collected"` produces a **coverage gap** and **no finding**. Empty imports and header-only CSVs are rejected; they are never proof that no exposure exists.

## 2. Import contract

Upload through the GHOSTPRINT page or `POST /api/v1/scans`:

```json
{ "engine": "ghostprint", "filename": "ghostprint-demo.json", "content": "<file text>" }
```

Accepted files: `.json` or `.csv`, max 2 MB, one active import per organization (`409` if another scan/import is running), upload rate limit applies. The file is parsed as data only. The response is `202` with a scan run that is processed in the background; poll `GET /api/v1/scans/:id`. The upload is validated synchronously first: malformed imports return `400` with `error.details.reason = "INVALID_GHOSTPRINT_IMPORT"` and an `issues` list, and no run or partial observation set is created.

### 2.1 JSON bundle

Top-level object (unknown keys are rejected):

| Field | Required | Notes |
| --- | --- | --- |
| `schema_version` | no | If present, must be `ghostprint-observations-0.1` |
| `organization_id` | no | If present, must equal the caller's organization from the session. A different id is rejected as organization spoofing |
| `asset_name` | no | Label recorded in file evidence |
| `reference_date` | no | `YYYY-MM-DD`; default reference date for observations and the import |
| `source`, `collection_method` | no | Defaults for observations that omit them |
| `coverage` | no | `{ complete?: boolean, mode?: "snapshot" \| "partial" \| "incremental", note?: string, domains?: string[], categories?: string[], methods?: string[] }` — declared coverage metadata and assessed scope (see §3) |
| `observations` | **yes** | Non-empty array of observation objects (at most 2,000) |

Each observation:

| Field | Required | Notes |
| --- | --- | --- |
| `id` | no | Stable external id (`[A-Za-z0-9][A-Za-z0-9._:@-]{0,119}`); unique per import when supplied |
| `record_type` | **yes** | One of the ten supported record types; anything else is rejected |
| `organization_id` | no | Must match the session organization (spoofing protection) |
| `domain` | **yes** | Normalized to lower-case ASCII/punycode, trimmed; invalid hostnames rejected |
| `asset_id` | no | Existing asset id in the **same organization**. Unknown or foreign ids reject the upload before any run is created |
| `source` | **yes** | Where the record came from (short text) |
| `source_url` | no | `https` only; stored as inert evidence and never fetched by the server |
| `observed_at` | **yes** | ISO date or date-time; not in the future relative to reference date where required |
| `reference_date` | no | Falls back to top-level `reference_date` |
| `description` | **yes** | What was observed (max 600 chars) |
| `evidence` | **yes** | The supporting detail (max 1,500 chars) |
| `metadata` | **yes** (shape depends on record type) | Strict per-type schema, snake_case keys |
| `confidence` | no | 0..1; when omitted rules use their documented default |
| `collection_method` | **yes** | `manual_assessment`, `authorized_export`, `document_review`, `dns_resolver`, `third_party_report`, `other` |

### 2.2 CSV bundle

Header row uses any subset of these columns (unknown columns rejected):

`record_type, id, domain, asset_id, source, source_url, observed_at, reference_date, description, evidence, metadata, confidence, collection_method`

Required columns: `record_type, domain, source, observed_at, description, evidence, collection_method`. `metadata` is a JSON object encoded as a CSV cell. The first line may not be empty; a header-only file is rejected. Row limit: 4,000 rows (plus header).

### 2.3 Per-record metadata schemas

| Record type | Required metadata keys |
| --- | --- |
| `public_contact` | `contact_type` (`role \| generic \| department \| personal`), `exposed_field` (`email \| phone \| name \| other`), optional `value` (masked on import) |
| `internal_metadata` | `indicator` (`hostname \| technology \| internal_email \| organizational_identifier \| other`), `classification` (`public \| internal \| confidential \| unknown`), optional `value` (masked) |
| `public_document` | `title`, `classification` (`public \| internal \| confidential \| unknown`), `contains_organizational_info` (boolean), optional `url` |
| `information_disclosure` | `summary`, `disclosed` (`organization \| infrastructure \| identity \| other`) |
| `internal_system_reference` | `hostname`, `reference_kind`, optional `referenced_in` |
| `dns_observation` | `record` (`spf \| dmarc \| dkim \| caa \| other`), `presence` (`present \| absent_verified \| not_collected`); with `present`: for SPF `permissive` (boolean) and optional `all_mechanism`; for DMARC `policy` (`none \| quarantine \| reject`); for DKIM optional `selector`, `key_bits`; optional `selector`/`record_value` text |
| `document_metadata` | `title`, `metadata_fields` (non-empty array of field names), `contains_internal_info` (boolean), `classification`, optional `internal_hostname`, `software` |
| `digital_footprint` | `endpoint`, `service`, `exposure` (`public \| internal \| unknown`), `expected_public` (boolean), optional `internal_asset_reference` |
| `domain_identity` | `identity_type`, `canonical`, `observed`, `issue` (`duplicate \| inconsistent \| other`) |
| `obsolete_record` | `record_kind`, `last_verified_at` (date), `still_public` (boolean) |

### 2.4 Validation, PII and provenance

- **PII minimization:** contact-style values (`value` in `public_contact` and `internal_email` in `internal_metadata`) are masked on import. Email addresses and international phone-like numbers found in `description`, `evidence`, `source` or any metadata string are masked before fingerprinting and storage (`support@acme-fictional.example` → `s***@acme-fictional.example`). Original unmasked contact values are never stored, returned, logged or echoed in validation errors. Stored observations therefore already contain masked text.
- SHA-256 of the uploaded content is stored as file evidence with the real uploaded byte size, file name, format, reference date, counts, declared coverage and resolved coverage scope.
- Duplicate observations in one import (same record type, external id, domain, description and metadata) are rejected. Across imports, the observation fingerprint (`hash(recordType, externalId, domain, description, metadata)` — excluding timestamps and evidence so re-observations dedupe) identifies the same observation.
- Unknown record types, unsupported schemes, unsupported enum values, bad dates, oversized fields and invalid hostnames reject the whole import with an issue list (max 40 listed).
- `observed_at`/`reference_date` may not be empty; `domain` is normalized consistently across every record type.

## 3. Coverage semantics, transaction and snapshot lifecycle

### 3.1 Coverage modes

Every import resolves an explicit coverage scope from `coverage` metadata or from the observations themselves:

| Mode | Declared as | Assessed scope | Observations stored | Missing findings auto-resolved? |
| --- | --- | --- | --- | --- |
| `snapshot` (full authoritative) | `coverage.mode = "snapshot"` or `coverage.complete = true` | Whole organization when no categories/domains are declared; otherwise the declared categories/domains | Whole organization replaced when unscoped; otherwise only the assessed categories/domains are replaced and the rest kept | Yes, inside the assessed scope only. Unscoped full snapshot resolves all missing GHOSTPRINT findings |
| `partial` (default) | `coverage.mode = "partial"` or `coverage.complete = false`, or no coverage metadata (JSON without coverage, CSV) | Declared `coverage.categories`/`coverage.domains` when supplied, else the categories and domains present in the upload | Only observations inside the assessed scope are replaced; observations outside it are kept | Yes, inside the assessed scope only (an active `open` finding absent from the import whose category and domain are both covered); everything outside is preserved as unassessed |
| `incremental` | `coverage.mode = "incremental"` | The uploaded observations only | Merged by fingerprint: matching fingerprints are replaced, all other stored observations are kept | Never |

Rules:

- Declared coverage must include every uploaded observation; an observation outside declared `categories` or `domains` rejects the import (`INVALID_GHOSTPRINT_IMPORT`). `mode = "snapshot"` conflicts with `complete = false`, and `mode = "partial"` conflicts with `complete = true`.
- A partial DNS import therefore cannot resolve document, contact or footprint findings, and a domain-limited import cannot resolve findings for other domains. A partial or incremental import with no gaps still reports scan status `partial`, because it is not a complete whole-organization snapshot.
- Auto-resolution applies only to findings with triage status `open`. Manual triage (`triaged`, `in_remediation`, `resolved`, `accepted_risk`, `false_positive`) is never overwritten. Auto-resolved findings keep `details.autoResolved`, `staleReason`, `staleAt` and `staleCoverage` and reopen with the same id when the observation reappears.
- `firstObservedAt` is the earliest and `lastObservedAt` the latest observation timestamp, so out-of-order imports do not move history backwards; `observationCount` increments and evidence is append-only.
- The scan summary stores `coverage.mode`, `categories`, `domains`, `fullOrganization`, `scopeSource` and `preservedOutOfScope`. No new table is required: scope lives in `scan_runs.summary` JSON, and the latest successful import's scope is used by reports. Reports also list open findings outside that scope as unassessed and mark auto-resolved findings with their reason.

### 3.2 Transaction lifecycle

A GHOSTPRINT import is one atomic transaction (`transactionAsync` in `apps/api/src/db/database.ts`):

1. Validate the upload (synchronous, before a run exists), including coverage consistency and organization-scoped `asset_id` references.
2. In the background, inside a single transaction: plan and materialize domain assets, ingest file and derived evidence, ingest findings through the shared Intelligence Core, replace or merge observations according to the coverage mode, update/create/reopen findings, auto-resolve only in-scope missing open findings, rebuild exposure chains and recalculate risk (`surface-risk-0.2`).
3. If any step fails, the transaction rolls back: the previous observation set, findings, assets and assessments stay exactly as they were; the scan run is marked `failed` with a note that the previous snapshot was kept. The UI states that the overview shows the earlier snapshot, not data from the failed import.

The stored observation set represents the **current** authorized snapshot (or the merged snapshot for partial/incremental imports). Findings are not wiped on re-import: the same exposure observed again updates the existing finding in place (stable id, history window updated, `observationCount` increments, evidence appended).

## 4. Detection rules (`ghostprint-rules-0.1`)

Every rule is documented in code (`apps/api/src/engines/ghostprint/rules.ts`) and returned by `GET /api/v1/ghostprint/rules` with ID, name, description, required evidence, conditions, severity, confidence calculation, remediation and known limitations. Each finding explains exactly which supplied observation and facts triggered the rule. At most one finding is produced per observation; the finding fingerprint is stable across re-imports.

| Rule | Name | Trigger | Severity | Default confidence |
| --- | --- | --- | --- | --- |
| GP-001 | Public organizational contact exposure | `public_contact` (`personal` → medium; role/generic/department → low) | low/medium | observation confidence, else 0.6 |
| GP-002 | Internal hostname or infrastructure metadata disclosure | `internal_system_reference`, or `internal_metadata` (internal/confidential) with indicator hostname/technology/other | medium | else 0.7 |
| GP-003 | Sensitive document metadata disclosure | `document_metadata` with `contains_internal_info=true` (not internal/confidential documents — GP-011) | medium | else 0.75 |
| GP-004 | Organizational information disclosure in public records | `information_disclosure`; or `public_document` with `contains_organizational_info=true` and classification public/unknown | medium (high for infrastructure disclosures) | else 0.65/0.75 |
| GP-005 | SPF configuration weakness supported by evidence | `dns_observation` record=spf: `absent_verified`, or `present` with `permissive=true` or all mechanism pass/neutral | medium | else 0.8 absent / 0.7 permissive |
| GP-006 | DMARC configuration weakness supported by evidence | `dns_observation` record=dmarc: `absent_verified`, or `present` with `policy=none` | medium | else 0.8 absent / 0.7 p=none |
| GP-007 | DKIM configuration evidence gap or weakness | `dns_observation` record=dkim: `absent_verified`, or `present` with `key_bits < 1024` | low (medium for weak key) | else 0.8 absent / 0.7 weak key |
| GP-008 | Unexpected public organizational service reference | `digital_footprint` with `exposure=public` and `expected_public=false` | medium | else 0.65 |
| GP-009 | Duplicate or inconsistent domain identity record | `domain_identity` | low | else 0.7 |
| GP-010 | Potentially obsolete public organizational record | `obsolete_record`, `still_public=true`, `referenceDate - last_verified_at > 365 days` | low | else 0.6 |
| GP-011 | Sensitive public document exposure | `public_document` classified `internal` or `confidential` | high | else 0.75 |
| GP-012 | Internal email or organizational identifier disclosure | `internal_metadata` (internal/confidential) indicator internal_email/organizational_identifier | medium | else 0.65 |

The rule table above is a summary; the API and `rules.ts` are authoritative for full conditions and wording.

**Conservatism and limitations**

- A missing record is not a vulnerability. Only `absent_verified` supports an absence finding; `not_collected` is a gap.
- A public email address is not a security incident; a public document is not automatically sensitive; a DNS observation is not proof of successful spoofing.
- Findings never claim compromise, breach, attacker access or account takeover. DNS rules state that the configuration weakness is a permissive configuration, not proof that spoofing occurred.
- GHOSTPRINT evaluates only the supplied observations. Unlisted pages, domains, hosts and selectors are not checked.
- A field that is public is not "removed" from the model; obsolescence (GP-010) is computed from supplied dates only.
- Rules that could not fire (public/unknown records with no sensitive indicator, CAA and other records, `not_collected` DNS records) stay stored as observations and are listed as coverage gaps; they are not findings.

## 5. Findings, evidence and provenance

- Findings enter the shared Intelligence Core with category `identity_exposure` or `misconfiguration`, engine `ghostprint`, verification `inferred`, stable id and dedup key `GP-xxx:<observationFingerprint>` (plus primary entity). The same observation never produces duplicate findings.
- `details` carries `rule` (`code`, `name`, `description`), `rulesVersion`, `facts` (the exact triggering facts), `recommendation`, `limitations`, `observation` (masked description/evidence/metadata, domain, source, sourceUrl, observedAt, referenceDate, collectionMethod, fingerprint), `observationStatus`, `snapshotFile` (file name, content hash, reference date), `firstObservedAt`, `lastObservedAt`, `observationCount`, plus auto-resolution markers when stale.
- `observationStatus` distinguishes `observed` (verified observation fact), `inferred_exposure` (inferred from a supplied observation), `missing_evidence` (verified absence / gap that is reported, not hidden) and `unverified_hypothesis` (reserved). Findings themselves are always `inferred`.
- Evidence per import: one immutable **file** record (`verified`, SHA-256, counts, coverage) and one **derived** record per finding (`inferred`, rule details, observation, facts, file hash, rules version). Evidence is append-only; repeated imports add new evidence without rewriting history.
- `firstObservedAt`/`lastObservedAt` are preserved across re-imports; stale findings auto-resolved by an import keep their history and are excluded from open risk priority.

## 6. Shared Intelligence Core, risk and cross-engine mapping

- Registered as a genuine engine in `apps/api/src/engines/registry.ts`; `GET /api/v1/capabilities` reports GHOSTPRINT as `implemented`.
- Findings, evidence, entity links, exposure chains and risk assessments flow through the existing Core and `surface-risk-0.2`. No scoring weight or algorithm version changed. GHOSTPRINT findings are inferred and receive the existing inferred verification adjustment; the score is a heuristic remediation priority, never a probability of compromise.
- Every import creates/reuses one core asset of type `domain` per normalized domain (identifier `ghostprint:domain:<domain>`), unless an existing asset matches exactly.
- **Exact stable-identifier mapping only.** A domain maps to an existing asset only when that asset has one of these exact identifiers in the same organization: `ghostprint:domain:<domain>`, `domain:<domain>`, `hostname:<domain>`, `attackmap:<domain>`. A validated explicit `asset_id` on an observation adds that existing asset as a related affected entity. Display names, similar domains or shared names never create a link.
- Hostname hints in `internal_system_reference` (`hostname`), `document_metadata` (`internal_hostname`) and `digital_footprint` (`endpoint`) are checked against the same exact identifier candidates only.
- Public organizational identity records never become PRIVILEGE identities or permissions. A public email address does not establish account access. Matching domains never create attack paths or extra relationships; the Graph shows engine overlaps on an asset only when findings from both engines affect that exact entity.
- Exposure Center, Intelligence Graph, finding drawer, Overview, Scan history and Reports include GHOSTPRINT through the same shared models. Cross-engine relationships are covered by `apps/api/tests/ghostprint.test.ts` (including a test that an unrelated asset with a matching display name is not linked).

## 7. API

All routes require a session cookie and are scoped to the caller's organization.

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| POST | `/api/v1/scans` | `scans:run` | `{ engine: "ghostprint", filename, content }`; 202 async, 400 invalid import with issue list, 409 active run |
| GET | `/api/v1/scans?engine=ghostprint` | `findings:read` | Import history for the workspace |
| GET | `/api/v1/scans/:id` | `findings:read` | Summary, counts, coverage (`complete`, `note`, `gaps`, `provided`, `mode`, `categories`, `domains`, `fullOrganization`, `scopeSource`, `preservedOutOfScope`), warnings, file name/hash, reference date |
| GET | `/api/v1/ghostprint/model` | `findings:read` | Overview: domains, observation counts by category/record type/domain, confidence distribution, finding counts by severity/rule, auto-resolved count, latest import, rules version, limits, disclaimer |
| GET | `/api/v1/ghostprint/rules` | `findings:read` | Versioned ruleset with full rule metadata, supported record types, categories and collection methods |
| GET | `/api/v1/ghostprint/observations` | `findings:read` | Stored observations (masked) with `domain`, `category`, `recordType`, `q`, `limit` (1–500, default 200), `offset`; each item includes `findingId` (null for gaps/context) and provenance |
| GET | `/api/v1/findings?engine=ghostprint` | `findings:read` | Shared findings list, filters `severity`, `verification`, `status`, `q` |
| GET | `/api/v1/findings/:id` | `findings:read` | Shared detail: evidence, assessment, affected assets, chains, rule details in `details` |
| GET | `/api/v1/reports/exposure?format=json\|markdown` | `findings:read` | Adds `ghostprint` section (coverage mode/scope from the latest successful import, unassessed/preserved counts, counts, rules version, domains, observations, findings with limitations, recommendations and auto-resolution reasons, disclaimer); Markdown renders `## Digital exposure (GHOSTPRINT)` |
| GET | `/api/v1/overview` | `findings:read` | Metrics include `ghostprintObservations`, `ghostprintDomains`, `ghostprintFindingsOpen` |

Errors follow existing conventions: `{ error: { code, message, details?, requestId } }`. Missing/foreign resources return `404`; validation errors return `400`; viewer role receives `403` for imports/triage.

## 8. UI

The GHOSTPRINT page (`#/ghostprint`) provides:

- **Overview:** observation, domain and open-finding counts, auto-resolved findings, coverage and reference date, open findings by severity, observation categories, confidence distribution, ruleset version, disclaimer.
- **Import workflow:** drag-and-drop or file picker for JSON/CSV, local preview (file name, size, detected observation count, category and record-type summaries, sample records with contact data masked for display) with local schema/header validation that blocks confirmation for invalid data, server validation with issue list, explicit **Confirm import**, processing state, and a completion summary with counts, coverage mode/scope, preserved out-of-scope findings, coverage gaps (expanded) and warnings. A failed import states that the previous snapshot was kept. Read-only roles cannot import.
- **Findings:** search by title/rule/domain/tag, severity filter, open/closed filter, severity, inferred verification, triage status, risk score badge, first/last observed and observation count; opening a finding uses the shared finding drawer with GHOSTPRINT rule, triggering facts, supplied observation (masked), recommendation, limitations and evidence.
- **Exposure details:** stored observations filtered by domain, category and free text. Each card shows what was observed (masked evidence and metadata), why it matters, what is known (source, method, timestamps, provided URL), what remains uncertain (inferred finding vs stored gap/context, no compromise claim) and the recommended action or linked finding.
- **Ruleset:** the full documented rule metadata for the active ruleset.
- **Import history:** workspace imports with status, counts, coverage and links to select an import summary.
- Reports page shows coverage mode/scope, unassessed findings kept from earlier imports and auto-resolved historical records with their reason.
- Loading, empty, error, partial-coverage and success states are explicit. No fabricated metrics or demo findings are shown; the fictional dataset is only used when the user imports it.

Integrated places: main Overview (engine card, metrics tile, latest activity and wording), sidebar/mobile navigation, Exposure Center engine filter and empty state, Intelligence Graph engine filter and engine counts, finding drawer, Reports section, and scan history.

## 9. Security and authorization

- Every query is scoped to the organization from the session; uploads cannot choose another organization. A foreign `organization_id` is rejected as spoofing; a foreign or unknown `asset_id` is rejected before a run is created.
- Organization isolation is tested for findings, scans, observations, model, what-if and reports.
- Upload safeguards: extension/type policy (`.json`/`.csv`), 2 MB size limit, row/observation/field limits, NUL-byte rejection, body-size limits, rate limits, no execution or network fetch of uploaded content.
- Contact PII is masked before persistence; the API returns only masked observations. External URLs are rendered only through the safe-URL helper.
- Security headers, CSRF/origin checks, audit events (`scan.started`, `scan.completed`, `scan.failed` include engine `ghostprint`) and RBAC are inherited from the platform.

## 10. Data coverage requirements and limitations

- Coverage depends entirely on what the organization supplies. A complete DNS/email picture needs explicit observations for SPF, DMARC and DKIM per domain (and CAA if wanted); a complete public-information picture needs observations for the pages, documents and directories in scope.
- The importer records declared coverage (`coverage.complete`, domains, methods) and computed gaps. If declared coverage is `false` or any gap exists, the import status is `partial`; gaps are shown in the API, UI, reports and Markdown.
- `partial` does not mean "no exposure in the gaps". Absence of evidence is not evidence of absence.
- Only the supplied snapshot is stored; older observation snapshots are replaced. Finding history, evidence and auto-resolved statuses are retained.
- GHOSTPRINT does not resolve DNS, fetch URLs, inspect document contents, verify domain ownership or detect live changes. Rules are deterministic heuristics with documented limitations, not legal or compliance advice.
- Observed URLs are stored as provenance only; SURFACE never follows them.

## 11. Tests

- `apps/api/tests/ghostprint.test.ts` — parser (JSON/CSV, strict schemas, domain normalization, spoof rejection, duplicates, empty, limits, PII masking), ruleset metadata and deterministic evaluation, API journey (import, findings, evidence, risk, report), repeated import lifecycle (update in place, auto-resolve, reopen, manual triage preserved), transaction rollback (SQLite trigger), cross-engine exact mapping and no fabricated relationships, organization isolation/authorization/what-if immutability, CSV and report JSON/Markdown evidence and uncertainty, validation errors.
- `apps/api/tests/migrations.test.ts` — migration 5 (`p4_ghostprint_exposure`) on fresh and upgraded databases.
- `e2e/p4.spec.ts` — 12-step journey (register, empty GHOSTPRINT, malformed reject, preview/confirm fictional dataset, partial coverage, 11 findings, finding evidence/masking, affected asset, graph overlap, Exposure Center, reports JSON/Markdown), CSV/re-import, and 390×844 mobile passes with screenshots in `docs/screenshots/`.
