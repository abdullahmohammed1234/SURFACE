# SURFACE — Data Model

Source of truth for TypeScript types: `packages/shared/src/domain/*`. Source of truth for persistence: `apps/api/src/db/schema.ts` (P0 baseline) and `apps/api/src/db/migrations.ts` (numbered migrations).

## 1. Conventions

- **Identifiers**: opaque strings with a kind prefix and UUID or stable hash, for example `fnd_…`, `ast_…`, `org_…`, `scn_…`, `chn_…`, `evd_…`, `rel_…`, `risk_…`. Package ids are purls (`pkg:npm/<name>@<version>`); vulnerability entity ids are `vul_<stableHash(orgId|osvId)>`.
- **Timestamps**: ISO-8601 UTC strings.
- **Tenant scoping**: every tenant-owned row has `organization_id`, and every query filters on it.
- **JSON columns**: arrays or objects always read as a unit (`identifiers`, `tags`, `details`, `factors`, `nodes`, `edges`, `summary`, `stats`, `source_finding_ids`). Structured links that are queried are normalized tables (`finding_entities`, `chain_findings`, `scan_packages`).
- **Verification**: `verified | inferred | hypothetical | unverified`. Every finding, relationship, chain, evidence and assessment carries it.
- **Knowledge type** (derived from verification): `fact` (verified), `inference` (inferred), `hypothesis` (hypothetical, unverified).
- **Confidence**: number from 0 to 1, always separate from severity and risk score.

## 2. Migrations

Migrations are numbered, ordered and forward-only (`apps/api/src/db/migrations.ts`). Each runs in its own `BEGIN IMMEDIATE … COMMIT` transaction and is recorded in `schema_migrations (version, name, applied_at)`. `schema_meta` mirrors the latest version (`schema_version`, `migration_count`). Never edit an applied migration; add a new one.

| Version | Name | Contents |
| --- | --- | --- |
| 1 | `baseline_p0` | The P0 schema (`SCHEMA_SQL`), idempotent `CREATE TABLE IF NOT EXISTS` statements. On a fresh database it creates all baseline tables; on a P0 database that already has tables it is a no-op that records version 1 |
| 2 | `p1_vulntrace_risk` | Additive P1 upgrade: `scan_runs` columns (`source_file`, `source_hash`, `package_count`, `duration_ms`, `summary`); `scan_packages` table; `software_packages` unique purl index; `vulnerabilities` columns (`primary_id`, `affected_ranges`, `fixed_version`, `references_json`, `source_url`, `severity_source`) and unique `(organization_id, primary_id)` index; `risk_assessments` columns (`source_finding_ids`, `previous_score`) and latest-assessment index; `findings` risk score index; `chain_findings` table with indexes and backfill from existing P0 `exposure_chains.finding_ids` JSON (only ids that exist in the same organization); `relationships` type index |
| 3 | `p2_cross_engine_intelligence` | Additive P2 upgrade: `assets.context` JSON column (default `{"internetExposed":false,"privileged":false,"businessImpact":null,"notes":null}`); `identities.last_active_at`, `identities.department`; `roles.external_id`, `roles.last_used_at` and unique index `idx_roles_org_external(organization_id, external_id) WHERE external_id IS NOT NULL`; new tables `access_permissions`, `role_assignments`, `role_permissions` with indexes |
| 4 | `p3_attackmap_infrastructure` | Additive P3 upgrade: new tables `attackmap_assets` (organization-scoped external id → core asset mapping with source file/hash) and `services` (imported services with host asset, port, protocol, exposure, source file/hash), both with `(organization_id, id)` keys and indexes |
| 5 | `p4_ghostprint_exposure` | Additive P4 upgrade: new table `ghostprint_observations` (masked authorized exposure observations with fingerprint, record type, category, normalized domain, optional asset ids, provenance, observed/reference dates, metadata, confidence, collection method, finding link and scan run; `UNIQUE(organization_id, fingerprint)`) with organization, domain, category and record-type indexes |

On startup `openDatabase` runs pending migrations automatically. Tests in `apps/api/tests/migrations.test.ts` cover a fresh database, a P0 database upgraded to P1 with existing chains (backfill), P1 → P2 upgrade, P3 tables, P4 tables and migration idempotency.

### Tables added or changed in migration 2

```sql
scan_packages (
  scan_run_id  TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
  package_id   TEXT NOT NULL REFERENCES software_packages(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL,
  direct       INTEGER NOT NULL DEFAULT 0,
  depth        INTEGER NOT NULL DEFAULT 0,
  dependency_path TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (scan_run_id, package_id)
)
-- idx_scan_packages_org(organization_id, scan_run_id)
-- idx_scan_packages_package(organization_id, package_id)

chain_findings (
  chain_id     TEXT NOT NULL REFERENCES exposure_chains(id) ON DELETE CASCADE,
  finding_id   TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL,
  PRIMARY KEY (chain_id, finding_id)
)
-- idx_chain_findings_finding(organization_id, finding_id)
-- idx_chain_findings_chain(organization_id, chain_id)
```

Other P1 additions:

- `scan_runs`: `source_file`, `source_hash`, `package_count`, `duration_ms`, `summary` (JSON: format, root name/version, file name/hash, coverage, asset id/name, direct/transitive counts, queriedAt, warnings, errors, skippedChains, partial).
- `software_packages`: `UNIQUE(organization_id, purl) WHERE purl IS NOT NULL`.
- `vulnerabilities`: `primary_id` (OSV id), `affected_ranges`, `fixed_version`, `references_json`, `source_url`, `severity_source`; `UNIQUE(organization_id, primary_id) WHERE primary_id IS NOT NULL`.
- `risk_assessments`: `source_finding_ids`, `previous_score`; index `(organization_id, subject_type, subject_id, calculated_at)`.
- `findings`: index `(organization_id, risk_score)`.
- `relationships`: index `(organization_id, type)`.

### Tables added in migration 3

```sql
access_permissions (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  external_id TEXT NOT NULL, key TEXT NOT NULL, resource TEXT NOT NULL, action TEXT NOT NULL,
  description TEXT, risk_tags TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (organization_id, external_id), UNIQUE (organization_id, key)
)
-- idx_access_permissions_org(organization_id)

role_assignments (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  external_id TEXT NOT NULL,
  identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  scope TEXT, assigned_at TEXT, source TEXT NOT NULL DEFAULT 'import',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (organization_id, external_id)
)
-- idx_role_assignments_org_identity(organization_id, identity_id)
-- idx_role_assignments_org_role(organization_id, role_id)

role_permissions (
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id TEXT NOT NULL REFERENCES access_permissions(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (role_id, permission_id)
)
-- idx_role_permissions_org_role(organization_id, role_id)
```

Migration 3 leaves the P0 global `permissions` table untouched (its global unique `key` cannot hold organization-scoped definitions); PRIVILEGE uses `access_permissions`.

### Tables added in migration 4 (ATTACKMAP)

```sql
attackmap_assets (
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  external_id TEXT NOT NULL,
  source_file TEXT, source_hash TEXT, import_scan_run_id TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  PRIMARY KEY (organization_id, asset_id),
  UNIQUE (organization_id, external_id)
)
-- idx_attackmap_assets_org(organization_id)

services (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  external_id TEXT NOT NULL, name TEXT NOT NULL, service_type TEXT NOT NULL,
  host_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  port INTEGER, protocol TEXT, exposure TEXT, description TEXT,
  source_file TEXT, source_hash TEXT, import_scan_run_id TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (organization_id, external_id)
)
-- idx_services_org(organization_id), idx_services_host(organization_id, host_asset_id)
```

ATTACKMAP relationships use the existing core `relationships` table with `attributes.source = 'attackmap_import'`, `attributes.provenance`, `attributes.importHash` and `attributes.importScanRunId`; no separate edge table exists. A successful import removes stale `attackmap_import` relationships of the organization.

### Tables added in migration 5 (GHOSTPRINT)

```sql
ghostprint_observations (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  external_id TEXT, record_type TEXT NOT NULL, category TEXT NOT NULL,
  domain TEXT NOT NULL,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  related_asset_ids TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL, source_url TEXT,
  observed_at TEXT NOT NULL, reference_date TEXT NOT NULL,
  description TEXT NOT NULL, evidence TEXT NOT NULL,
  metadata TEXT NOT NULL DEFAULT '{}',
  confidence REAL, collection_method TEXT NOT NULL,
  finding_id TEXT,
  scan_run_id TEXT REFERENCES scan_runs(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (organization_id, fingerprint)
)
-- idx_ghostprint_observations_org(organization_id), idx_ghostprint_observations_domain(organization_id, domain), idx_ghostprint_observations_category(organization_id, category), idx_ghostprint_observations_finding(organization_id, finding_id)
```

GHOSTPRINT stores masked authorized observations per organization. Writes are coverage-aware: a full authoritative snapshot replaces the organization set; a partial or category/domain-scoped snapshot replaces only observations inside its assessed categories and domains; an incremental import replaces matching fingerprints only. No migration beyond 5 is needed because the coverage mode and assessed scope live in `scan_runs.summary.coverage` JSON (`mode`, `categories`, `domains`, `fullOrganization`, `scopeSource`, `preservedOutOfScope`). Findings, evidence, entity links and risk assessments use the shared core tables; domain assets add `ghostprint:domain:<domain>` to `assets.identifiers`.

## 3. Core entities

| Entity | Table | Key fields | Notes |
| --- | --- | --- | --- |
| `Organization` | `organizations` | `id`, `name`, `slug` (unique) | Tenant root |
| `User` | `users` | `id`, `email` (unique, case-insensitive), `password_hash` | Never stores plaintext passwords |
| `OrganizationMember` | `organization_members` | `(organization_id, user_id)`, `role` | Role: `owner`, `admin`, `analyst`, `viewer` |
| Session | `sessions` | `token_hash` (PK), `user_id`, `organization_id`, `expires_at` | Cookie holds raw token; DB holds SHA-256 |
| `Asset` | `assets` | `id`, `organization_id`, `name`, `type`, `criticality`, `environment`, `owner`, `identifiers[]`, `context` | `UNIQUE(organization_id, id)`; VULNTRACE creates/updates a `repository` asset per manifest root, PRIVILEGE an `other` asset per import, and ATTACKMAP upserts one asset per imported asset (mapped in `attackmap_assets`); `internet_exposed` on import sets `context.internetExposed` for that asset; `context` JSON (`internetExposed`, `privileged`, `businessImpact`, `notes`) is persisted and editable through `PATCH /assets/:id`. Defaults are false/false/null/null, so P1 scores are unchanged |
| `AttackmapAsset`, `Service` | `attackmap_assets`, `services` | see migration 4 | Imported infrastructure model mapping and services; one active model per organization. Re-imports update rows by external id and keep stable core asset ids |
| `GhostprintObservation` | `ghostprint_observations` | see migration 5 | Masked authorized exposure observations; current coverage-aware snapshot per organization (rows retain `scan_run_id` of the import that supplied them); `fingerprint` is stable across re-imports; `finding_id` links the inferred finding (null for gaps/context) |
| `Identity` | `identities` | `id`, `organization_id`, `principal`, `display_name`, `type`, `email`, `department`, `last_active_at`, `mfa_enabled`, `status` | Populated by PRIVILEGE snapshots (`idn_…`); `principal` is the normalized external user id. Not used by VULNTRACE |
| `SoftwarePackage` | `software_packages` | `id` (= purl), `organization_id`, `name`, `version`, `ecosystem`, `purl`, `asset_ids[]` | Purl is the cross-engine identifier; unique per organization |
| `Vulnerability` | `vulnerabilities` | `id`, `organization_id`, `primary_id` (OSV id), `external_ids`, `title`, `description`, `severity`, `cvss`, `severity_source`, `affected_ranges`, `fixed_version`, `references_json`, `source_url`, `published_at`, `modified_at` | Upserted per OSV record by `(organization_id, primary_id)` |
| `Role` | `roles` | `id`, `organization_id`, `external_id`, `name`, `description`, `last_used_at` | POPULATED by PRIVILEGE (`rol_…`); `UNIQUE(organization_id, external_id) WHERE external_id IS NOT NULL` |
| `AccessPermission` | `access_permissions` | `id`, `organization_id`, `external_id`, `key`, `resource`, `action`, `description`, `risk_tags` | PRIVILEGE permissions (`prm_…`), `UNIQUE(organization_id, external_id)` and `UNIQUE(organization_id, key)`. The global P0 `permissions` table still holds the static workspace permission map |
| `RoleAssignment`, `RolePermission` | `role_assignments`, `role_permissions` | see the migration 3 block | PRIVILEGE snapshot links; `asg_…` ids |
| `Evidence` | `evidence` | `id`, `organization_id`, `kind`, `title`, `summary`, `content_hash`, `provenance`, `verification`, `data`, `scan_run_id`, `collected_at` | Immutable; SHA-256 of canonical summary + data; VULNTRACE kinds: `file` (uploaded manifest metadata, coverage, hash) and `osv_record` (normalized advisory + OSV query provenance); PRIVILEGE kinds: `file` (uploaded snapshot metadata, hash, record counts, reference date, coverage) and `derived` (rule code/name/description, facts, recommendation, snapshot hash, rules version) |
| `Finding` | `findings` | see below | `UNIQUE(organization_id, dedup_key)` |
| `Relationship` | `relationships` | `id`, `type`, `from`, `to`, `verification`, `confidence`, `evidence_ids[]`, `hypothetical`, `attributes` | `UNIQUE(organization_id, dedup_key)`; VULNTRACE types: `depends_on` (asset → direct package, package → package) and `affects` (vulnerability → package); PRIVILEGE types: `member_of` (identity → role) and `grants` (role → permission), both `verified` facts of the uploaded snapshot; ATTACKMAP types: `connects_to`, `hosts`, `depends_on`, `can_access`, `administers`, `trusts`, `exposes` (imported, `attributes.source='attackmap_import'`, provenance, file hash, scan run; verified declared facts of the authorized model, not live-verified). Service host fields derive one `hosts` edge |
| `ExposureChain` | `exposure_chains` | `id`, `nodes[]`, `edges[]`, `finding_ids[]`, `evidence_ids[]`, `verification`, `confidence`, `status`, `summary` | `UNIQUE(organization_id, dedup_key)`; `status` is `open` or `resolved` (derived from member findings) |
| `RiskAssessment` | `risk_assessments` | `id`, `subject_type`, `subject_id`, `score`, `severity`, `confidence`, `factors[]`, `explanation`, `verification`, `input_hash`, `algorithm_version`, `source_finding_ids[]`, `previous_score`, `calculated_at` | History-friendly: a new row per calculation; latest per `(subject_type, subject_id)` is current. Asset assessments add an explanatory `asset_context` factor (`value: 0`); criticality and context affect finding scores through `EntityRiskContext` |
| `Remediation` | `remediations` | plan records for P2 | Not used for automated execution in P1 |
| `ScanRun` | `scan_runs` | `id`, `engine`, `status`, `scope`, `started_at`, `finished_at`, `findings_produced`, `error`, `stats`, `source_file`, `source_hash`, `package_count`, `duration_ms`, `summary` | `scope` is an `AuthorizedScope`; statuses `queued`, `running`, `completed`, `partial`, `failed` |
| Audit entry | `audit_logs` | `id`, `organization_id`, `actor_user_id`, `action`, `resource_type`, `resource_id`, `metadata`, `ip` | Append-only |

Join tables: `finding_entities`, `finding_evidence`, `relationship_evidence`, `remediation_findings`, `scan_packages`, `chain_findings`.

## 4. Finding requirements

Every `Finding` has:

| Requirement | Field |
| --- | --- |
| Unique identifier | `id` (`fnd_…`) |
| Organization identifier | `organizationId` |
| Category | `category`: `vulnerability`, `identity_exposure`, `access_risk`, `attack_path`, `misconfiguration`, `other` |
| Title and description | `title`, `description` |
| Severity | `severity`: `critical`, `high`, `medium`, `low`, `info` (advisory severity for VULNTRACE) |
| Risk priority score | `riskScore` (denormalized latest score; the full assessment lives in `risk_assessments`) |
| Confidence | `confidence` in [0, 1] (0.95 for verified OSV matches; 0.8 when severity had to be assumed) |
| Verification status | `verification` + derived `knowledge` |
| Source and provenance | `source`: `{ engine, source, engineVersion, sourceRecordId?, sourceUrl?, collectedAt }` |
| Affected entities | `affectedEntities[]`: `{ kind, id, label? }` (package, asset, vulnerability) |
| Evidence references | `evidenceIds[]` (links in `finding_evidence`) |
| Detection timestamp | `detectedAt` |
| Remediation status | `status`: `open`, `triaged`, `in_remediation`, `resolved`, `accepted_risk`, `false_positive` |
| Duplicate handling | `dedupKey` |
| Correlation | `correlationKey` (VULNTRACE: normalized first CVE, or the OSV id when no CVE alias exists, `@` normalized purl) |
| Scan linkage | `scanRunId` |
| Engine details | VULNTRACE `details` JSON: OSV id, CVE ids, CVSS, severity source/assumption, affected ranges, fixed version, package coordinates, remediation, references, link. PRIVILEGE `details` JSON: `rule` (`code`, `name`, `description`), `recommendation`, `facts`, `rulesVersion`, `snapshot` (`format`, `referenceDate`, `fileHash`). ATTACKMAP `attack_path` findings: `pathId`, `pathType`, `pathRulesVersion`, `status` (`potential`/`incomplete`), `entry`, `destination`, `nodes`, `edges` (ordered, type, labels, provenance, verification, confidence, relationship key), `supportingFindings`, `evidenceIds`, `assumptions`, `missingConditions`, `remediation` (path actions), `assessment`, `disclaimer`, `recommendation` |

## 5. Facts, inferences and hypotheses

| Concept | Representation | Rule |
| --- | --- | --- |
| Verified fact | `verification: "verified"`, `knowledge: "fact"` | Only when direct evidence proves the claim (VULNTRACE OSV match with retrieved record) |
| Inferred relationship | `verification: "inferred"`, `knowledge: "inference"` | Derived by correlation; UI shows it as inferred |
| Hypothetical attack path | edge `verification: "hypothetical"` + `hypothetical: true`; chain becomes `hypothetical` if **any** edge or member finding is weaker | Never presented as an observation; scores lower through the verification adjustment |

`combineVerification` returns the weakest status in a set (order: hypothetical < unverified < inferred < verified). `combineConfidence` multiplies independent confidences and rounds to 3 decimals, so chains never become more certain than their parts.

## 6. Keys and deduplication

- **`dedupKey`** (finding): `buildDedupKey({ category, externalId, primaryEntityId, title })` = `<category>:<hash(category|normalized external id or title|normalized primary entity id)>`. The Core keeps the existing finding, merges the new evidence, keeps the higher confidence and upgrades verification if the new claim is stronger.
- **`dedupKey`** (relationship): `rel:<hash(type|fromKind:fromId|toKind:toId)>`. Merged edges union evidence, take the higher confidence and the weaker verification; any hypothetical part makes the edge hypothetical.
- **`correlationKey`**: `buildCorrelationKey({ externalId, entityId })` = `<normalized external id>@<normalized entity id>` (or `*`). Returns `null` without an external id so SURFACE does not over-correlate. Prioritization, asset scoring and chain scoring collapse findings that share a correlation key (representative: highest score, then lowest id).
- **`contentHash`** (evidence): SHA-256 of canonical JSON of `{ summary, data }`.
- **`inputHash`** (risk assessment): `stableHash` of algorithm version, subject, inputs and context. Same inputs = same hash.

## 7. Exposure chains and lifecycle

`SurfaceIntelligenceCore.buildExposureChains` builds chains from normalized relationships:

- Components with one entity or no finding are skipped with a reason.
- Components larger than `maxDepth + 1` (default 5 nodes) are skipped with a reason.
- The entry node is the node with the fewest incoming relationships; ties break by key. Nodes are ordered by BFS from the entry.
- Chain verification is the weakest of all member edge and finding statuses; confidence is the product of member confidences.
- Chains are rebuilt per organization, capped at `maxChains` (default 25 in the Core; VULNTRACE requests 40; PRIVILEGE requests 60 with max depth 14) and linked to findings through `chain_findings` (not JSON strings). When PRIVILEGE skips chains, the count is stored in the scan summary as `skippedChains`.
- **Status lifecycle**: after every risk recalculation, a chain is `open` while at least one of its member findings is active (`open`, `triaged`, `in_remediation`) and `resolved` otherwise. Reopening a finding reopens its chain at the next recalculation. Inactive chains and findings keep their historical `risk_assessments` rows but are not returned as current open exposures.

## 8. Risk assessment persistence

- `subject_type` is `finding`, `exposure_chain` or `asset`; `subject_id` is the finding id, chain id or asset id.
- Recalculation runs on scan or import completion, triage changes and `PATCH /assets/:id` when criticality or context changes.
- Each recalculation inserts new rows inside the same transaction that updates `findings.risk_score`, chain status and `previous_score` (the score of the previous latest assessment for the same subject, when one exists).
- **Entity context** (`buildEntityContext`): `inExposureChain` comes from active chains; each asset adds `assetCriticality` and `internetExposed`/`privileged` from the persisted asset `context`. Defaults are false, so assets without recorded context score the same as in P1. Context changes take effect through the existing `surface-risk-0.2` multipliers.
- `factors` is the ordered factor list from `@surface/shared` (`code`, `label`, `input`, `value`, `kind`, `explanation`, `evidenceIds`); `source_finding_ids` lists the findings the assessment is based on (the finding itself, chain member findings, or the asset's open findings).
- `GET /findings`, `GET /findings/:id`, `GET /priorities`, `GET /overview` and the report read only the **latest** assessment per subject (`listLatestAssessments` ordered by `calculated_at` and rowid). Closed findings and resolved chains return `assessment: null`.
- Recomputing the same stored data produces identical scores, factors, explanations and input hashes; only ids and timestamps differ.
- P2: `buildRiskBreakdown(assessment)` in `@surface/shared` derives ordered calculation steps from the stored `factors` for display; it never recalculates or changes a score.
- A successful PRIVILEGE import replaces the organization's access-model rows in one transaction, resolves PRIVILEGE findings that are no longer produced (counted in scan `summary.staleFindingsResolved`), and removes their obsolete `member_of`/`grants` relationships. A failed or rejected import changes nothing.
- ATTACKMAP follows the same snapshot pattern: a successful model import upserts mapped assets and replaces services and `attackmap_import` relationships, prunes stale imported relationships (`stats.staleRelationshipsRemoved`), reconciles persisted `attack_path` findings with the live analyzer (updating in place, auto-resolving stale active findings counted in `summary.staleFindingsResolved`) and rebuilds chains and risk. The same `modules/attackmap-reconcile.ts` service reconciles after supporting-finding triage eligibility changes, VULNTRACE/PRIVILEGE imports and model-asset context edits. Current path findings carry `details.pathState = "current"`; auto-resolved stale findings carry `pathState = "stale"`, `autoResolved = true` and remain as historical rows with status `resolved`. `attack_path` findings are excluded from exposure chains and chain scoring. A failed or rejected import changes nothing.

## 9. Database notes and limitations

- SQLite runs in WAL mode with foreign keys on and a 5 s busy timeout. The API process is the single writer; scan processing runs in-process.
- `risk_assessments` and `exposure_chains` keep factor/node/edge lists as JSON for fast reads. Cross-entity links that need filtering are normalized (`finding_entities`, `chain_findings`, `scan_packages`, `finding_evidence`).
- `risk_assessments` history grows by one row per subject per recalculation. Retention/pruning is not implemented yet.
- `scan_packages.package_id`, `chain_findings.chain_id`/`finding_id`, `finding_entities.finding_id` and `evidence.scan_run_id` reference rows in the same organization by application logic; composite `(organization_id, id)` foreign keys are not used. Every repository query still filters by `organization_id`.
- `attackmap_assets` and `services` hold one active ATTACKMAP model per organization; previous imports remain as closed findings, scan runs, evidence and audit. `identities`, `roles`, `role_assignments`, `role_permissions` and `access_permissions` are populated only by PRIVILEGE snapshot imports (one current snapshot per organization). The global `permissions` table still holds the static workspace permission map. `remediations`/`remediation_findings` remain unused (planned remediation workflow).
- `assets.context` is a JSON column read as a unit; it is not queried with JSON operators.
- `exposure_chains.finding_ids` is still written for API/read-model compatibility; `chain_findings` is the authoritative structured link and is what risk loading, reports and finding detail use.
