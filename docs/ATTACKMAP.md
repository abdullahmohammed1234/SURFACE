# ATTACKMAP — infrastructure model and potential attack-path analysis (P3)

ATTACKMAP is SURFACE's third implemented engine. It analyzes **authorized infrastructure models** (JSON or CSV) and looks for **bounded, explainable potential attack paths** over explicit relationships, linked VULNTRACE findings and PRIVILEGE access facts.

ATTACKMAP never scans networks, resolves hosts, fetches URLs, tests credentials or executes uploaded files. It does not collect data on its own; every fact comes from an uploaded model or from findings already stored in the same organization.

> A modeled path is a **potential attack path**, not proof of compromise, exploitation, attacker control of an identity or network reachability. A vulnerability does not prove reachability. A role assignment does not prove attacker control. A service dependency does not prove network connectivity. Missing relationships are never treated as proof that a relationship does not exist.

| Item | Value |
| --- | --- |
| Engine id | `attackmap` |
| Engine version | `0.1.0` |
| Path rules version | `attackmap-paths-0.1` |
| Risk algorithm | `surface-risk-0.2` (reused; weights unchanged) |
| Category | `attack_path` |
| Finding verification | `inferred` (potential) or `hypothetical` (incomplete) — never `verified` |
| Migration | 4 (`p3_attackmap_infrastructure`) |

## 1. Authorized model import

Upload through the ATTACKMAP page or `POST /api/v1/scans` with `{ "engine": "attackmap", "filename": "...", "content": "..." }`. Accepted files: `.json` or `.csv`, max 2 MB, safe file name, one active import per organization (`409` if another run is active). The file is parsed as data only. The SHA-256 hash, file name and import time are stored on the scan run and on every derived evidence record.

A successful import **replaces** the organization's current ATTACKMAP model as a full snapshot. A rejected or failed import changes nothing. Repeated imports update existing imported assets by their stable organization-scoped identifier and keep the same core asset id; relationships and paths that no longer exist are pruned or resolved as stale.

### 1.1 JSON format

Top-level keys: `asset_name` (optional label), `assets`, `services`, `relationships`. Unknown keys are rejected.

```json
{
  "asset_name": "Example production model",
  "assets": [
    {
      "id": "web-app",
      "name": "Customer Portal",
      "type": "web_application",
      "environment": "production",
      "criticality": "high",
      "internet_exposed": true,
      "description": "Customer-facing portal",
      "owner": "team-web"
    },
    { "id": "internal-db", "name": "Payments DB", "type": "server", "environment": "production", "criticality": "critical" }
  ],
  "services": [
    { "id": "svc-public-api", "name": "Public API", "service_type": "api", "host": "web-app", "port": 443, "protocol": "https", "exposure": "internet", "description": "Public API" }
  ],
  "relationships": [
    { "source": "svc-public-api", "destination": "asset:ast_example", "type": "depends_on", "provenance": "CMDB export 2026-12-01" },
    { "source": "web-app", "destination": "identity:u_carol", "type": "trusts", "provenance": "Application owner access note" }
  ]
}
```

### 1.2 CSV format

One header row, then one record per row. Every row must contain all header columns. Columns that do not apply to a record type must be empty; a non-empty non-applicable column is an error.

```
record_type,id,name,asset_type,environment,criticality,internet_exposed,owner,description,service_type,host,port,protocol,exposure,source,destination,relationship_type,provenance
asset,web-app,Customer Portal,web_application,production,high,true,team-web,Portal,,,,,,,,,
asset,internal-db,Payments DB,server,production,critical,false,,DB,,,,,,,,,
service,svc-public-api,Public API,,,,,,,api,web-app,443,https,internet,,,,
relationship,,,,,,,,,,,,,,web-app,internal-db,connects_to,Network diagram v3
```

CSV has no `asset_name` field; the file name is used as the model label (reported as a warning).

### 1.3 Field rules

| Record | Required | Optional / rules |
| --- | --- | --- |
| Asset | `id`, `name`, `type` | `environment`, `criticality` (default `medium`), `internet_exposed` (boolean; `null`/absent = not supplied), `description`, `owner`. Types: `domain`, `subdomain`, `ip_address`, `web_application`, `api`, `repository`, `cloud_resource`, `server`, `endpoint`, `other` |
| Service | `id`, `name`, `service_type`, `host` | `port` (1–65535), `protocol` (`http`, `https`, `tcp`, `udp`, `ssh`, `rdp`, `smtp`, `dns`, `other`), `exposure` (`internet`, `internal`, `restricted`, `unknown`), `description`. `service_type` is 2–40 lowercase letters, digits, `_` or `-`. `host` must be an asset id in the same model (or `asset:<ref>`). A service host creates one derived `hosts` relationship |
| Relationship | `source`, `destination`, `type`, `provenance` | Types: `connects_to`, `hosts`, `depends_on`, `can_access`, `administers`, `trusts`, `exposes`. `provenance` is the declared source of the fact (required, non-empty) |

Identifiers are trimmed, compared case-insensitively for duplicates and stored lowercase. Asset ids and service ids share one namespace inside a model. Duplicate ids, colliding asset/service ids, self-loops and duplicate relationships are rejected. Local ids are organization-scoped; ambiguous or malformed records return `400` with `error.details.issues[]` (`{ path, message }`) and nothing is stored.

### 1.4 Cross-engine references

Relationship endpoints and service hosts may use stable references:

- `asset:<key>` — core asset id, an ATTACKMAP imported asset external id, or an asset identifier `attackmap:<key>`. Exact match only, same organization.
- `service:<key>` — imported service external id (same model).
- `identity:<key>` — PRIVILEGE identity id or principal.
- `role:<key>` — PRIVILEGE role id or external id.
- `permission:<key>` — PRIVILEGE permission id or external id.
- `package:<key>` — VULNTRACE software package id or purl.

A bare id inside the model refers to a local asset or service. Any reference that cannot be resolved in the same organization is **reported and skipped** (warning, coverage `unresolvedReferences`, `skippedRelationships`, status `partial`). ATTACKMAP never guesses by display name and never resolves data from another organization.

### 1.5 Limits

| Limit | Value |
| --- | --- |
| Assets per import | 1000 |
| Services per import | 3000 |
| Relationships per import | 10000 |
| CSV rows | 15000 |
| Listed validation issues | 40 |
| Upload size | 2 MB |
| Path depth | 6 edges |
| Paths per entry point | 8 |
| Paths in total | 150 |
| BFS expansions | 20000 |

Any truncation, skipped relationship, skipped service or unresolved reference makes the scan status `partial` and is reported in coverage and warnings.

### 1.6 Sample files

- [docs/examples/attackmap-model.json](examples/attackmap-model.json)
- [docs/examples/attackmap-model.csv](examples/attackmap-model.csv)

## 2. What the engine does

1. **Validate** the upload (`validateAttackmapUpload`, `parser.ts`). Failures return `400` before a scan run is created.
2. **Resolve entities** against the organization (`service.ts`): upsert imported assets into `assets` + `attackmap_assets` (external id mapping, stable core asset id), replace `services`, build resolved relationships. Imported relationships are stored in the Core `relationships` table with `attributes.source = "attackmap_import"`, `provenance`, `importHash` and `importScanRunId`, verification `verified` (declared fact of the uploaded model, backed by file evidence, **not** live-verified), confidence `0.95`.
3. **Analyze paths** on the resolved model plus stored PRIVILEGE/VULNTRACE data (`paths.ts`).
4. **Ingest** path drafts through the Intelligence Core: each path becomes a finding with category `attack_path`, engine `attackmap`, `verification: inferred` (status `potential`, all required conditions present) or `verification: hypothetical` (status `incomplete`, missing conditions), evidence references to the model file and a derived evidence record, and details (ordered nodes/edges, provenance, assumptions, missing conditions, supporting findings, remediation).
5. **Prune stale relationships and reconcile**: obsolete `attackmap_import` relationships are pruned, then `reconcileAttackmapPaths` aligns persisted `attack_path` findings with the live analyzer (see §4.1). Active path findings whose dedup key is no longer produced are auto-resolved with a stale marker; paths that qualify again reopen.
6. **Rebuild exposure chains and recompute risk** with the existing pipeline. ATTACKMAP relationships and `attack_path` findings are excluded from connected-component exposure chains and chain scoring. Path findings are ranked as findings by the same `surface-risk-0.2` model.

`GET /api/v1/capabilities` reports ATTACKMAP as `implemented` only because the engine is registered. GHOSTPRINT is implemented in P4 (see `docs/GHOSTPRINT.md`).

## 3. Path analysis (`attackmap-paths-0.1`)

Bounded deterministic breadth-first search over stored relationships. It is not connected-component grouping and it never reuses chain output.

### 3.1 Entries and destinations

- **Entries**: assets whose effective internet exposure is true (`assets.context.internetExposed`, set from `internet_exposed` on import and recalculated from imported assets), services with `exposure = internet`, and PRIVILEGE identities.
- **Destinations**
  - software packages with at least one open VULNTRACE finding (`exposed_to_vulnerability`),
  - privileged roles or permissions from PRIVILEGE findings (`exposed_to_privilege` when reached from an internet-exposed entry; `identity_to_privileged_resource` from an identity),
  - assets with `critical` or `high` criticality reached by an internet-exposed entry (`exposed_to_sensitive_asset`).

### 3.2 Transition compatibility

Only relationships whose meaning supports the transition are followed. For example: `hosts` (asset → service), `exposes` (asset/service → asset), `connects_to` (asset/service ↔ asset/service), `depends_on` from a service to an asset/service or from a package/asset to a package, `can_access` and `administers` between assets/services or from identities/roles, `trusts` from assets/services to identities/roles, and the stored PRIVILEGE/VULNTRACE edges (`member_of`, `grants`, `depends_on` asset/package → package). An edge whose endpoint kinds or direction break the rule is ignored, not reinterpreted. Attribution edges (`affects`, vulnerability → package) are never traversed.

A relationship **created** by the current import does not yet have a stored relationship id during pre-ingest analysis; its edge carries a deterministic `relationshipKey` (`rel:<hash>`) and `relationshipId: null`. Live reads (`GET /attackmap/paths`, what-if, reports) use stored edges, so both ids are present. Simulations resolve the target by relationship id or dedup key.

### 3.3 Requirements and status

Each path records: entry, destination, ordered entities, ordered relationships with type/provenance/verification/confidence/evidence, supporting findings (engine, advisory/CVE ids, package and fixed versions, risk score, PRIVILEGE rule), assumptions, missing conditions, confidence, status, a risk assessment and defensive remediation options.

- `potential` / `inferred`: every required condition is supported (internet exposure is explicitly recorded, each edge exists, a destination has an open supporting finding where required). Confidence is the product of edge and supporting finding confidences.
- `incomplete` / `hypothetical`: a required condition is missing, for example a sensitive asset with no supporting open finding, or the VULNTRACE destination finding is not `verified`. Missing conditions are listed; no finding or edge is invented. Incomplete paths are still stored as findings (so they can be triaged) and excluded from verified claims.

Paths are never `verified`.

### 3.4 Determinism and bounds

- BFS from every entry in deterministic order; nodes and edges are sorted before traversal.
- Maximum depth 6 edges; at most 8 paths recorded per entry; at most 150 paths and 20000 expansions in total (limits are clamped to at least 1 for tests and API calls).
- A visited path cannot revisit an entity (cycle detection); the search does not follow an edge whose destination is already on the current path.
- Duplicate paths (same ordered nodes and edge keys) are removed.
- `pathId` is a stable hash of path type, entry, destination, node/edge keys and supporting finding ids, so fixing a finding removes the old path instead of leaving a stale duplicate. `dedupKey` is derived from the path id and destination.
- A hit limit sets `truncated: true`, `limitedEntries` and scan status `partial`; the list is then not exhaustive.
- Search cost is bounded by expansions and path caps; no exponential enumeration.

### 3.5 Prioritization

No new scoring model exists. Each path is scored with `scoreFinding` from `@surface/shared` (`surface-risk-0.2`) using a pseudo finding whose severity is the path severity (highest relevant severity: supporting finding severity, privilege context, or sensitive-asset criticality), the path's category (`attack_path`), confidence (separate; does not change the score) and entity context for the entry asset/service (criticality, internet exposure, privilege). Two explanatory factors with `value: 0` are added: `path_context` and `missing_conditions`. The stored assessment explains the score; the path view exposes:

- highest relevant finding severity, supporting finding risk scores, asset criticality, internet exposure, privilege context, path length, evidence confidence, missing assumptions;
- `assessment.explanation` is the ranking explanation: a path ranks above another when its context produces a higher heuristic score (higher severity, internet exposure, criticality, privileged context, supporting finding risk). Scores are remediation priority, **not** probability of compromise. The UI shows the score, factors and context side by side.

## 4. Cross-engine integration

- **VULNTRACE**: imported assets are mapped to the same core `assets` row used by a VULNTRACE scan (exact id, imported external id or `attackmap:<id>` identifier). Stored VULNTRACE `depends_on` edges from that asset to software packages are traversed by the analyzer. A package destination gets supporting VULNTRACE findings with advisory ids, CVE aliases, affected package name/version, fixed version, original evidence and risk score. VULNTRACE evidence stays linked to the original OSV records.
- **PRIVILEGE**: `identity:`, `role:` and `permission:` references resolve by exact id/principal/external id. Stored `member_of` and `grants` edges are traversed; privileged destinations are roles/permissions with open PRIVILEGE findings (wildcard or sensitive grants). Supporting findings keep their rule code/facts. Imported `trusts` edges are declared model facts; PRIVILEGE assignments remain verified snapshot facts.
- **No invented correlation**: sharing an asset or label never creates an edge. Cross-engine edges exist only when the model explicitly writes a relationship to a stable reference, or when a stored edge from the matching engine connects the matched entities.

### 4.1 Path-finding lifecycle and reconciliation

The **live bounded analyzer** (`GET /attackmap/paths` and what-if) is authoritative for the current path set. Persisted `attack_path` findings are a materialized view of that analyzer plus manual triage history. The reusable service `apps/api/src/modules/attackmap-reconcile.ts` (`reconcileAttackmapPaths`) keeps them aligned. It never replaces BFS and does not change `attackmap-paths-0.1`, `surface-risk-0.2` weights or unrelated engines.

**What makes a path qualify:** an internet-exposed asset (`assets.context.internetExposed`), an internet-exposed service (`exposure = internet`) or a PRIVILEGE identity as entry; traversable stored relationships that pass the transition rules; and a destination condition — a software package with at least one **active** VULNTRACE finding, a privileged role/permission reached from an entry, or a high/critical asset (incomplete when no active supporting finding exists). Active means status is not `resolved`, `accepted_risk` or `false_positive`. `attackmap` `attack_path` findings never support paths. `pathId` includes entry, destination, nodes, edges and supporting finding ids, so changing the supporting finding set changes the path id.

**Invalidation triggers and rules:**

| Change | Effect on persisted paths | How reconciliation runs |
| --- | --- | --- |
| VULNTRACE or PRIVILEGE finding triaged across the active/closed boundary (`open`/`triaged`/`in_remediation` ↔ `resolved`/`accepted_risk`/`false_positive`) | Paths supported only by that finding stop qualifying; paths on a role with a wildcard grant may stay eligible via the grant rule but with a changed supporting-finding set and path id | `PATCH /findings/:id/triage` calls the service in the same database transaction, only when the finding is referenced by a path or its entities touch the graph |
| Active → active triage (for example `open` → `triaged`) | No eligibility change | No reconciliation |
| PRIVILEGE snapshot import (model change, removed assignments/grants) | Privilege paths and supporting sets change | Privilege scan service reconciles after chains are rebuilt and before risk scoring |
| VULNTRACE scan import (new findings, changed evidence/confidence) | New vulnerable-package destinations or updated supporting details | VULNTRACE scan service reconciles after chains are rebuilt and before risk scoring |
| ATTACKMAP import (relationships/assets removed, replaced or restored) | Obsolete paths stop qualifying; restored paths reappear | Import service prunes stale edges, rebuilds chains and calls the same reconciliation service |
| Asset `criticality` or `context` edit (for example `internetExposed`) | Entry set and path severity/context change | `PATCH /assets/:id` reconciles in the same transaction when the asset is in the model graph |
| Triaging an `attack_path` finding itself | Manual decision, not supporting evidence | No reconciliation; the manual status is preserved |
| Finding deletion | Not supported (no delete endpoint exists); replacement/supersession is handled by re-import or triage | n/a |
| Unrelated finding or asset of the same organization | No path dependency | Dependency check skips reconciliation; no path rows are touched |

**Reconciliation behavior per current path:**

- Existing path finding with the same dedup key is updated in place (stable finding id): title, description, severity, confidence, verification, affected entities, tags, details and supporting-finding/evidence fields are refreshed; a new derived evidence record is linked only when its content changes, and older evidence records remain linked as history. Risk recomputation then scores active findings with the unchanged model.
- New path: a new `attack_path` finding is inserted as `open` with the model file evidence (when available) and a derived evidence record.
- Stale active path finding (path no longer produced): status becomes `resolved`; details keep the last path snapshot and add `pathState: "stale"`, `autoResolved: true`, `autoResolvedFromStatus`, `staleReason`, `staleAt`.
- Reappearing path: if the persisted finding was auto-resolved (`autoResolved: true` on a `resolved` finding), it is reopened to `open` with the same id and current details; a path finding closed manually (`accepted_risk`, `false_positive`, or `resolved` without the auto marker) is never reopened automatically.
- Current findings carry `details.pathState: "current"`; auto-resolved historical findings carry `details.pathState: "stale"`. The finding drawer labels both. Historical finds remain in `GET /findings` and reports with status `resolved` and no current assessment; they are never returned as current live paths or as current report `attackPaths`.

**Atomicity and failure:** a triage change and its reconciliation (plus risk recomputation) run in one transaction with nested savepoint support, so a reconciliation error rolls back the triage change, audit and path writes. Asset edits use the same transaction pattern. The API returns `500` with a safe message and writes audit `attackmap.reconcile_failed` outside the rolled-back transaction. Scan/import callers write `attackmap.reconcile_failed` and fail the run (`scan.failed`), so a failed reconciliation is never reported as a successful update. Reconciliation is synchronous — there is no pending queue; a successful mutation is consistent when the response returns.

**Performance boundaries:** reconciliation is organization-scoped and bounded by the existing analyzer caps (depth 6, 8 paths per entry, 150 paths, 20,000 expansions, max 200 persisted path drafts). It runs only for organizations that have an ATTACKMAP model (`attackmap_assets`) and only for the specific triggers above; triage/asset calls first apply a cheap dependency check (existing path support reference, graph relationship endpoints or model-mapped asset) and skip the recompute when the change cannot affect a path. Other organizations are never loaded or updated.

## 5. API endpoints

All routes are under `/api/v1`. Read routes need `findings:read` and are organization-scoped. Request bodies are strict.

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| POST | `/scans` | `scans:run` | `{ engine: "attackmap", filename, content }`; 202 with scan run, 400 validation issues, 409 active run, 415 bad file type |
| GET | `/scans?engine=attackmap` | `findings:read` | Import history |
| GET | `/scans/:id` | `findings:read` | Scan detail with `summary.format`, `summary.fileHash`, `summary.coverage` (`complete`, `note`, `unresolvedReferences`, `skippedRelationships`, `pathsTruncated`), `summary.counts` (assets, services, relationships, paths), `summary.warnings`, `stats` |
| GET | `/attackmap/model` | `findings:read` | `simulation: false`; assets, services, relationships (provenance, `derivedFromServiceHost`, dedup key), counts and `relationshipsByType`, graph snapshot, latest import, rules, limits, simulation actions, disclaimer |
| GET | `/attackmap/paths` | `findings:read` | Live bounded analysis of the stored model: ranked paths (with `persistedFindingId`, `persistedFindingStatus`, `riskScore`), summary (`byType`, `byStatus`, `byVerification`, `highestScore`), limits, truncation, expansions, rules, disclaimer |
| POST | `/attackmap/what-if` | `findings:read` | Read-only simulation `{ action, targetId }`; returns before/after paths, `eliminated`, `remaining`, `scoreChanges`, `unresolvedFindings`, assumptions and note. Writes audit action `attackmap.what_if` |
| GET | `/reports/exposure` | `findings:read` | Adds `infrastructure`, `attackPaths` (top 15), optional `simulation` when `simulateAction` and `targetId` are both given; `containsSimulatedData` is true only when a simulation is included |

### What-if actions

| Action | `targetId` | Meaning |
| --- | --- | --- |
| `remove_relationship` | imported relationship id or dedup key | Ignore one ATTACKMAP-imported relationship |
| `restrict_assignment` | PRIVILEGE `member_of` relationship id or dedup key | Ignore one role assignment |
| `fix_vulnerability` | VULNTRACE finding id, package id or purl | Treat the finding as resolved (all findings on the package for a package target) |
| `remove_exposure` | asset id or service id | Treat the entry as not internet-exposed |
| `isolate_service` | ATTACKMAP service id | Ignore every relationship touching the service |

A wrong action/target combination or a target from another organization returns `400` and changes nothing. The same analyzer runs on a copy of the model with overrides; no model, finding, relationship or assessment row is written. Only the audit event is stored. Results are always labeled as a simulation in the API, UI and report.

## 6. Reports

`GET /reports/exposure?format=json|markdown` extends the P2 document:

- `infrastructure`: import coverage (imports, latest status/time, complete flag, note, file name/hash, unresolved references, skipped relationships, truncation), counts (assets, services, relationships, internet-exposed assets/services, relationships by type), asset and service inventories with source file/hash, path summary (total, by type/status/verification, highest score, truncated), path rules version and disclaimer.
- `attackPaths`: up to 15 highest-priority potential paths from the live analyzer (entry, destination, ordered transitions and provenance, supporting findings with advisory/CVE ids and package/fixed versions, assumptions, missing conditions, risk explanation and defensive options). `persistedFindingId` links each current path to its reconciled `attack_path` finding.
- `findings`: all stored findings, including historical auto-resolved path findings (status `resolved`, no current assessment). Historical path findings are never listed as current `attackPaths`.
- `simulation`: only when explicitly requested by query parameters (`simulateAction` + `targetId`). Includes action, before/after counts, eliminated and remaining paths, score changes, unresolved findings, assumptions and note. Markdown prints "**Simulation only.**".
- `limitations` note that paths are modeled, not incidents, and that missing relationships are not proof of absence.

The report always distinguishes modeled potential paths from confirmed security incidents.

## 7. UI

- **ATTACKMAP page** (`#/attackmap`): upload with validation issues, import coverage, counts and history; lazy-loaded infrastructure map (Cytoscape) with search, entity-type, relationship-type, internet-only and hide-isolated filters; node detail with model fields, provenance, evidence and linked findings; ranked potential paths; path detail with every transition (provenance, why it is modeled, relationship id/dedup key, evidence), supporting findings, missing conditions, assumptions, score explanation and remediation actions; what-if panel comparing eliminated/remaining paths, score changes and open findings; rules and limits card; stored path finding drawer.
- **Overview**: P3 copy, ATTACKMAP import counts, engine card and "Import details" link.
- **Exposure Center**: ATTACKMAP engine filter; path findings appear as findings, not as chains.
- **Intelligence Graph**: engine filter includes ATTACKMAP; filters for entity type, relationship type and evidence status; ATTACKMAP relationships and potential paths are described separately from exposure chains.
- **Reports**: infrastructure inventory/coverage, potential path list, optional simulation selector and labeled simulation section; JSON and Markdown exports keep the simulation selection.
- **Finding detail**: `attack_path` findings show the path disclaimer, transitions, provenance, supporting findings, missing conditions, assumptions and defensive options instead of VULNTRACE remediation/package controls.
- Loading, empty, partial and error states are present. The graph bundle is loaded lazily. Layouts were checked at desktop and 390×844.

## 8. Security and reliability

- Organization isolation on every query, asset mapping, reference resolution, simulation target and report.
- Viewer role can read the model, paths and reports and run read-only what-if; cannot upload (`POST /scans` requires `scans:run`). Unauthenticated read returns 401.
- Strict JSON/CSV validation (unknown keys/columns, types, enums, duplicates, collisions, self-loops, limits). Safe file name pattern; `.json`/`.csv` extension only; 2 MB limit. No URL input, no execution, no network access.
- Relationship integrity: imported edges reference existing same-organization entities, are deduplicated by the Core key and carry provenance, file hash and scan run. Stale imported edges are pruned only after a successful import.
- Path search is bounded (depth, per-entry, total, expansions) with cycle detection; deterministic output for the same stored model.
- Audit: `scan.started`, `scan.completed`, `scan.failed`, `attackmap.what_if` (action, target id, path counts and score changes), `attackmap.reconciled` (trigger, changed finding/asset, counts inserted/updated/reopened/resolved/unchanged, rules version) and `attackmap.reconcile_failed` (trigger, changed finding/asset, error summary).
- Rate limits: general API limiter covers `/attackmap/*`; upload limiter covers `POST /scans`.
- Findings from ATTACKMAP are always `inferred` or `hypothetical`; verification, confidence, severity and risk stay separate. No score is a probability of compromise.

## 9. Known limitations

- Paths use only stored model relationships and linked findings. Hidden network reachability, implicit trust, live configuration drift, credentials and runtime state are not collected or verified.
- VULNTRACE asset matching is exact by stable identifier; an asset created by a VULNTRACE scan must be referenced by id, mapped external id or `attackmap:<id>` identifier. Similar names are never matched.
- Path depth 6 and the path caps mean very large or dense models can be truncated; the UI, API and report show truncation.
- Imported relationships are declared facts of the authorized model, backed by file evidence, not live-observed facts. The UI calls them out as such.
- CSV imports have no `asset_name` and no per-record description exceptions beyond the documented columns.
- Path findings are reconciled synchronously on the triggers listed in §4.1 (supporting-finding eligibility changes, asset context/criticality edits on model assets, VULNTRACE/PRIVILEGE/ATTACKMAP imports). There is no background job or pending state. Finding deletion is not supported by the API; replacement is handled by re-import or triage. Manually closed path findings stay closed even if the modeled path remains current; the live view shows them with `persistedFindingStatus` while the persisted row stays historical.
- One model snapshot per organization; older imports remain in scan history but newer imports replace the active model. Asset and finding history is preserved.
- Remediation is simulation only; SURFACE does not apply changes to infrastructure models or providers.
- No AI-written path explanations.
