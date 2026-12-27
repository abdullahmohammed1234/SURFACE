# VULNTRACE — Software Supply-Chain Intelligence (P1)

VULNTRACE is the first implemented SURFACE engine (`engine id: vulntrace`, `version: 0.1.0`). It turns an uploaded npm dependency manifest into OSV-backed findings, evidence, dependency relationships, exposure chains and persistent risk assessments.

A fictional sample manifest for a guided walkthrough lives at [`docs/examples/vulntrace-demo-package-lock.json`](examples/vulntrace-demo-package-lock.json) (lockfile v3 for a fictional service `checkout-api`). Uploading it in a normal workspace queries live OSV.dev for the pinned versions; automated tests and the SURFACE 1.1 visual QA capture use a local mock OSV server.

Source: `apps/api/src/engines/vulntrace/` (`lockfile.ts`, `osv.ts`, `normalize.ts`, `cvss.ts`, `engine.ts`, `service.ts`). Shared and API tests: `apps/api/tests/lockfile.test.ts`, `osv.test.ts`, `osv.live.test.ts`, `cvss-normalize.test.ts`, `scan.test.ts`, `scan-security.test.ts`.

## 1. Supported input

| Input | Support | Coverage reported |
| --- | --- | --- |
| `package-lock.json` / npm-shrinkwrap with `lockfileVersion` 1 | Full: packages and dependency edges from the nested `dependencies` tree | `complete: true` when exact versions were extracted |
| `package-lock.json` with `lockfileVersion` 2 | Full: `packages` map (plus the v1-compatible `dependencies` tree) | `complete: true` |
| `package-lock.json` with `lockfileVersion` 3 | Full: `packages` map | `complete: true` |
| `package.json` with exact pins (`"lodash": "4.17.20"`, no `^`, `~`, `x`, ranges, tags or URLs) | Limited: direct dependencies only, no transitive dependencies and no dependency edges | `complete: false` always; `declared`, `exact` and `skippedRanges` counts explain the gap |
| `yarn.lock`, `pnpm-lock.yaml`, remote URLs, archives | Not supported | Upload is rejected or the manifest is reported with an explicit error |
| Anything that is not JSON | Rejected with `400` and the parse reason | — |

Coverage is stored on every scan as `summary.coverage` `{ complete, declared, exact, skippedRanges, transitiveUnknown, note }`. The UI shows a green "Complete coverage" line only when `complete` is true; otherwise it shows a warning with the generated `note`. `package.json` never pretends to provide complete dependency coverage.

### Upload validation

- `POST /api/v1/scans` body `{ filename, content }`: both strings, filename ≤ 160 chars, content ≤ 2 MB (2,097,152 characters). The route has its own 3 MB JSON body limit; larger bodies return `413`.
- Extension must be `.json` or `.lock` (case-insensitive); anything else returns `415`.
- Filename must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`; no path separators, `..`, NUL bytes or control characters. The filename is metadata only and is never used as a filesystem path.
- Content is validated by `validateUpload` (non-empty, no NUL bytes, size matches UTF-8 byte length, SHA-256 content hash) and parsed as JSON. Uploaded files are never written to disk and never executed.
- No remote URL or arbitrary target is accepted.
- One active scan per organization at a time; a second upload returns `409`. A scan interrupted by a process restart is marked `failed` at startup.

### Parser limits

| Limit | Value |
| --- | --- |
| Manifest size | 2 MB |
| Packages per manifest | 5,000 (`TOO_MANY_PACKAGES`) |
| Dependency edges | 20,000 (extra edges dropped with a warning) |

Duplicate package entries (same name and exact version) are merged into one package with its shortest dependency path. Version strings are accepted only as exact semver: leading `=` and `v`/`V` are stripped; ranges, tags and URLs are never guessed. Lockfile formats are reported as `package-lock-v1`, `package-lock-v2`, `package-lock-v3` and `package-json`.

## 2. Dependency extraction and classification

- **purl** is the package identifier built by `buildPurl`: `pkg:npm/<encoded name>@<encoded version>` (for example `pkg:npm/lodash@4.17.20`, scoped names encode `@` as `%40`).
- **Direct dependencies** are declared by the root application (lockfile root entry / root `dependencies`, or `package.json` dependency sections).
- **Transitive dependencies** are reached through dependency edges. Each package stores `direct`, `depth` and `dependencyPath` (array of package names from the application root), for example `express → debug → ms`.
- **Asset**: each uploaded manifest is linked to a `repository` asset named after the manifest root (`name` + `version` when present). The asset id and name are stored in the scan summary and on every finding (`affectedEntities`).
- **Relationships** persisted by the Core: `depends_on` from the asset to each direct package (confidence 0.98), `depends_on` between packages from manifest edges (confidence 0.95) and `affects` from the vulnerability entity to the affected package (confidence 0.95). Every relationship carries verification, confidence and evidence references.

## 3. OSV.dev integration

| Aspect | Behaviour |
| --- | --- |
| Batch query | `POST {OSV_API_BASE_URL}/v1/querybatch` with `{ queries: [{ version, package: { name, ecosystem: "npm" } }] }` |
| Exact versions only | A package is queried only with an exact normalized version; ranges are skipped and counted in coverage |
| Batch size | 100 packages per request by default (clamped to 1,000); packages are sorted by purl for deterministic batches |
| Duplicate avoidance | Unique by purl before querying; `stats.duplicateQueriesAvoided` records skipped duplicates |
| Advisory details | `GET {OSV_API_BASE_URL}/v1/vulns/{id}` for every unique advisory id; at most 4 concurrent detail requests |
| Record cap | `OSV_MAX_RECORDS` (default 500) advisory records per scan. Advisories beyond the cap mark their packages as failed queries with an explicit error |
| Timeout | `OSV_TIMEOUT_MS` (default 8,000 ms) per request via `AbortController` |
| Retries | Up to 2 retries for 429, 5xx, timeouts and network errors with exponential backoff (400 ms base, respects `Retry-After` up to 5 s). Other 4xx responses fail without retry |
| Response validation | `querybatch` must be an object with a `results` array of the same length; each entry must be `null` or an object; `vulns` must be an array of objects with string `id`. Detail records must be objects whose `id` matches the requested id. Invalid responses are failed queries, never "clean" |
| Timestamps | Each scan records `summary.queriedAt` (engine query time), per-finding `source.collectedAt`, and each evidence record has `collectedAt` |
| Provenance | `file` evidence stores the uploaded manifest metadata, coverage and SHA-256. Each `osv_record` evidence stores the normalized advisory, the query provenance (`/v1/querybatch`, `queriedAt`, package coordinates), source URL, record id, collected timestamp and SHA-256 content hash. Findings store `source.source = "osv.dev"`, `sourceRecordId`, `sourceUrl` (the OSV record URL) and `source.collectedAt`; every evidence record also stores `scan_run_id` |

### Package outcome semantics

- `clean` — the batch query succeeded and returned no advisory ids for the exact version, **and** all referenced detail records were retrieved. Status counts as "no known match".
- `vulnerable` — at least one advisory was matched and its detail record was retrieved and normalized.
- `failed` — the batch request failed, timed out, returned an invalid response, or all of its advisory details could not be retrieved. Failed packages are counted in `stats.packagesQueryFailed`; they are **not** treated as clean.

Scan status: `completed` when all packages were checked; `partial` when some packages failed (findings from successful queries are still stored and flagged); `failed` when the scan could not produce any usable result. A `partial` scan is surfaced with a warning in the UI and Overview.

### Advisory normalization (`normalize.ts`, `cvss.ts`)

- **Identity**: OSV `id`, CVE aliases (`CVE-…`), GHSA/OSV/NVD external id buckets. `correlationKey = <cve or osv id>@<purl>` so the same advisory on the same package is counted once.
- **Severity order**: CVSS v3.1/v3 vector → base score → band (critical ≥ 9.0, high ≥ 7.0, medium ≥ 4.0, low > 0); else `database_specific.severity`; else no stated severity → **assumed medium** with `severityAssumed: true`, `severitySource: "assumed_unknown"` and finding confidence `0.8` instead of `0.95`.
- **CVSS**: base score, vector and version are stored when a valid `CVSS_V3`/`CVSS_V31` vector parses.
- **Affected ranges and fix**: affected `events` (`introduced`, `fixed`, `last_affected`, `limit`) are preserved; `fixedVersion` is the first fixed version after the installed version when the advisory states one.
- **References**: only `https:` URLs are kept (HTTP, `javascript:`, `data:` and `file:` references are dropped), capped at 25 and 500 characters each.
- **Remediation**: `remediation = { summary, fixedVersion }`. The summary is derived from the advisory description and the fixed version (`Upgrade <name> to <fixedVersion>` or a statement that no fixed version is listed); the detail drawer adds the upgrade step text. When no fixed version exists, SURFACE says so and does not invent one.
- **Details**: truncated at 4,000 characters with an explicit ellipsis.

## 4. Findings, evidence and chains

Each normalized match becomes a `FindingDraft` with:

- category `vulnerability`, severity and confidence, verification `verified` (it is backed by a retrieved OSV record), `dedupKey` from category + advisory id + package entity, `correlationKey` as above;
- `source`: `{ engine: "vulntrace", source: "osv.dev", engineVersion: "0.1.0", sourceRecordId, sourceUrl, collectedAt }`;
- `affectedEntities`: package (`software_package`) and asset (`asset`);
- `details`: OSV id, CVE ids, CVSS, severity source and assumption flag, affected ranges, fixed version, package coordinates (name, version, purl, direct/transitive, depth, path), remediation (`summary`, `fixedVersion`), references and link;
- `evidenceRefs` to `file` evidence (uploaded manifest metadata, format, coverage and SHA-256; local key `manifest`) and `osv_record` evidence (normalized OSV record plus query provenance, fetched from `GET /v1/vulns/{id}`, source URL `https://osv.dev/vulnerability/<id>`).

The Intelligence Core hashes each evidence record (SHA-256 over canonical summary + data), stores it once, links it to findings and relationships, and deduplicates findings by `(organization_id, dedup_key)` (merging evidence, keeping the higher confidence). Ingestion runs inside a transaction; package inventory and vulnerability records are persisted before the Core ingests findings.

**Exposure chains** are built by the Core from connected relationships that include findings. For a direct dependency such as lodash the chain is `package → vulnerability`; for transitive packages the path includes the application asset, intermediate packages and the vulnerability. A chain is active while **at least one** of its member findings is active; `exposure_chains.status` is persisted as `open` or `resolved` whenever risk is recalculated. Chains are capped at 40 per recalculation.

## 5. Risk recomputation

After ingestion, VULNTRACE calls `recomputeOrganizationRisk`:

1. Loads open findings (not `resolved`, `accepted_risk` or `false_positive`), active chains, relationships and entity context. The context contains asset criticality (default `medium` for auto-created manifest assets), `inExposureChain`, and (since P2) the persisted asset context flags `internetExposed` and `privileged`. Context defaults to false, so P1 scans keep the same scores until a user records context.
2. Scores each finding, chain and affected asset with `surface-risk-0.2` and writes a new `risk_assessments` row (history is kept; previous score is recorded).
3. Updates `findings.risk_score` and the chain status.

Triage changes (`PATCH /findings/:id/triage`) call the same recalculation. Closed findings and chains without open findings keep their stored history but carry `assessment: null` in the API. Triage, priorities, what-if and reports are documented in `ENGINE_CONTRACTS.md`.

## 6. Scan statistics and provenance fields

`GET /scans/:id` returns `stats` including:

- `packagesTotal`, `directPackages`, `transitivePackages`, `packagesQueried`, `packagesClean`, `packagesVulnerable`, `packagesQueryFailed`,
- `osvRequests`, `osvBatches`, `osvDetailRequests`, `osvFailedBatches`,
- `findingsAccepted`, `findingsDuplicateMerged`, `evidenceStored`,
- `chainsBuilt`, `chainsSkipped`, `riskFindingAssessments`, `riskChainAssessments`, `riskAssetAssessments`.

`summary` includes `format`, `rootName`, `rootVersion`, `fileName`, `fileHash`, `coverage`, `assetId`, `assetName`, `directPackages`, `transitivePackages`, `queriedAt`, `warnings`, `errors`, `skippedChains` and `partial`. `scan_runs` also stores `source_file`, `source_hash`, `package_count`, `duration_ms` and `started_at` / `finished_at`.

## 6.1 Dependency graph (P2)

`GET /api/v1/scans/:id/graph?limit=N` (permission `findings:read`, `limit` 1–500, default 250; `400` for scans of other engines) returns the scan-scoped dependency graph: the application asset node and package nodes, `depends_on` edges, direct/transitive flags, depth, dependency path, vulnerable package marking, advisory summaries (references limited to `https:`), fixed versions, linked finding ids, evidence edge counts and a truncation flag when the node limit was reached. Full inventory remains in `GET /scans/:id/packages`.

The VULNTRACE **Graph** tab (`apps/web/src/components/domain/dependency-graph.tsx`, lazy-loaded) renders the graph with Cytoscape (breadth-first layout), search, "Vulnerable only" and "Direct only" filters, a truncation banner, and a node detail panel with the dependency path, advisory links (through `safeExternalUrl`), fixed versions and buttons to open linked findings. The UI states that these are dependency relationships, not confirmed attack paths or exploitability analysis.

## 7. Known limitations

- npm only. No PyPI, Maven, Go, Ruby, Yarn, pnpm, Docker or SBOM formats.
- No NVD enrichment yet; severity and remediation come from OSV records only.
- `package.json` analysis is limited to exact pins and direct dependencies; ranges are skipped and transitive coverage is unknown.
- Advisory texts and remediation are derived from OSV fields and are not tailored to the application's usage of the package.
- VULNTRACE does not collect asset criticality or context itself. Auto-created manifest assets start at `medium` without context flags; users can edit criticality and context through the asset context dialog or `PATCH /assets/:id`, which recalculates risk and appends history.
- The dependency graph is read-only and bounded (default 250 nodes, maximum 500) with a truncation flag; it shows stored dependency relationships, not package reachability or attack paths.
- Advisory records beyond `OSV_MAX_RECORDS` per scan are not retrieved; affected packages are marked as failed queries and the scan becomes `partial`.
- OSV.dev is queried synchronously in the background of the API process (no external job queue). A process crash marks running scans as failed; there is no automatic resume.
- The mock OSV server used by Playwright is test data only. Live scans call `OSV_API_BASE_URL` (default `https://api.osv.dev`).
