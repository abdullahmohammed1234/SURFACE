# SURFACE — PRIVILEGE

PRIVILEGE is SURFACE's identity, access and permission intelligence engine. The P2 slice is deliberately scoped: it analyzes **authorized uploaded access snapshots** (JSON bundle or CSV) and never connects to a live identity provider, directory or cloud IAM API.

A fictional sample snapshot lives at [`docs/examples/privilege-demo.json`](examples/privilege-demo.json) (asset name `checkout-api`, wildcard admin role, disabled service account, separation-of-duties conflicts). It is used by the judge walkthrough in [`docs/JUDGE_GUIDE.md`](JUDGE_GUIDE.md).

| Item | Value |
| --- | --- |
| Engine id | `privilege` |
| Engine version | `0.1.0` |
| Rules version | `privilege-rules-0.1` |
| Finding category | `access_risk` |
| Finding verification | `inferred` (always) |
| Relationship types | `member_of`, `grants` (verified facts of the snapshot) |
| Status | Implemented (P2) — fully implemented for snapshot imports; live IdP collection is planned, not implemented |

Source: `apps/api/src/engines/privilege/` (`parser.ts`, `rules.ts`, `ids.ts`, `engine.ts`, `service.ts`), `apps/api/src/modules/privilege-repository.ts`, `apps/api/src/routes/privilege.ts`, `apps/web/src/pages/privilege.tsx`.

## 1. Import model

An import is submitted through the existing scan route: `POST /api/v1/scans` with `{ engine: 'privilege', filename, content }`. The file is handled as data only: never written to disk and never executed. Accepted extensions are `.json` and `.csv` (case-insensitive); the generic upload policy also allows `.csv`/`text/csv`.

**Each import is a full point-in-time snapshot for the organization.** When validation succeeds and the run completes:

1. `identities`, `access_permissions`, `roles`, `role_permissions` and `role_assignments` rows for the organization are replaced in one transaction.
2. Users, permissions, roles, assignments, role-permission links and `member_of`/`grants` relationships are persisted with stable ids (`idn_`, `prm_`, `rol_`, `asg_` + `stableHash(orgId|privilege|kind|externalId)`).
3. An asset is upserted from `asset_name` or the file stem (type `other`, source `privilege-import`).
4. The engine emits normalized findings, file evidence + per-finding derived evidence, and relationships; `SurfaceIntelligenceCore.ingest` stores them.
5. Exposure chains are rebuilt (cap 60 chains, max depth 14 nodes for this engine).
6. Risk is recalculated for the organization.
7. Findings and `member_of`/`grants` relationships from previous snapshots that are no longer produced by the current snapshot are resolved/removed; stale PRIVILEGE findings are marked resolved and counted in `summary.staleFindingsResolved`.

A failed import keeps the previous snapshot and stores nothing from the failed file. One scan or import can be active per organization (`409` otherwise).

### 1.1 JSON bundle

Top-level object with `users`, `roles`, `permissions`, `assignments`, plus optional `reference_date` and `asset_name`. Unknown keys are rejected.

| Record | Required | Optional |
| --- | --- | --- |
| user | `id` | `name`, `email`, `type` (`human`, `service`, `machine`, `api_key`, `other`), `department`, `status` (`active`, `disabled`, `unknown`), `last_active_at` |
| role | `id` | `name`, `description`, `permissions` (array of permission ids), `last_used_at` |
| permission | `id`, `key` (`resource:action`, lowercase, `*` allowed) | `resource`, `action` (optional; must match `key` when supplied), `description` |
| assignment | `id`, `user`, `role` | `scope`, `assigned_at` |

### 1.2 CSV bundle

One CSV file with a header row including `record_type` (`user`, `role`, `permission`, `assignment`) and the same field names as JSON. Allowed columns per record type:

- user: `record_type, id, name, email, type, department, status, last_active_at`
- role: `record_type, id, name, description, permissions, last_used_at` (`permissions` is a separated list of permission ids, e.g. `p1;p2`)
- permission: `record_type, id, key, resource, action, description`
- assignment: `record_type, id, user, role, scope, assigned_at`

Required: user `id`; role `id`; permission `id` + `key`; assignment `id`, `user`, `role`.

### 1.3 Validation and normalization

- Identifiers are trimmed; emails and permission keys are lowercased; `resource` and `action` are derived from `key`. Dates accept `YYYY-MM-DD` or ISO 8601 only. User ids, role ids, permission ids and assignment ids must be unique (ids case-insensitively); an email may belong to one user only; permission keys must be unique.
- Permissions referenced by roles must exist; assignments must reference existing users and roles. Dangling references, duplicate ids, duplicate permission keys, duplicate assignments for the same user/role/scope, invalid dates, unknown columns/keys, missing required fields and malformed CSV/JSON are rejected with a list of issues.
- A `reference_date` sets the date used by dormancy rules; when omitted, the import time is used. CSV imports always use the import time and add a warning that no `reference_date` exists in CSV.
- If `asset_name` is omitted, the asset is named from the file stem.
- Nothing is repaired silently.

### 1.4 Limits

| Limit | Value |
| --- | --- |
| Users | 2,000 |
| Roles | 500 |
| Permissions | 2,000 |
| Assignments | 5,000 |
| Role-permission links | 5,000 (and at most 200 permissions per role) |
| CSV rows | 12,000 |
| Reported issues per rejected import | 30 (with an overflow note) |
| Findings per import | 1,000 (a warning is added when capped) |

Upload size is capped at 2 MB by the shared upload policy. Exceeding a record limit rejects the import with an issue.

## 2. Rules — `privilege-rules-0.1`

Rule evaluation is deterministic. Each finding stores `details.rule` (`code`, `name`, `description`), `details.recommendation`, `details.facts`, `details.rulesVersion` and `details.snapshot` (`format`, `referenceDate`, `fileHash`).

| Rule code | Name | Trigger | Severity / confidence |
| --- | --- | --- | --- |
| `wildcard_grant` | Wildcard permission grant | A role grants a permission whose resource or action is `*` (confidence 0.95) | low when the role is unassigned; high for full `*:*` on an assigned role; medium otherwise |
| `sensitive_permission` | Sensitive or destructive permission | A non-wildcard permission has a destructive action (`delete`, `destroy`, `drop`, `purge`, `admin`, `manage`, `grant`, `revoke`, `impersonate`), or a sensitive resource (`iam`, `roles`, `permissions`, `users`, `secrets`, `keys`, `kms`, `billing`, `payments`, `audit`, `logs`) with a `write`/`update`/`create`/`delete`/`admin`/`manage`/`grant`/`revoke`/`export`/`approve`/`impersonate` action (confidence 0.85) | low when the role is unassigned; high when assigned |
| `broad_sensitive_grant` | Broad sensitive grant | A `sensitive_permission` match (non-wildcard) is granted through one role to at least 5 distinct identities (confidence 0.7) | medium |
| `sod_conflict` | Segregation-of-duties conflict | One identity effectively holds both sides of a conflicting pair (confidence 0.8): payment initiation + payment approval (high); access administration + audit-log deletion (high); access administration + secret reading (medium). Duties may come from one or several roles. | high / medium |
| `disabled_identity_access` | Disabled identity still holds access | A user whose imported `status` is `disabled` still has role assignments that grant at least one permission (confidence 0.9) | high if any wildcard grant, medium if any sensitive grant, else low |
| `unassigned_role` | Unassigned role | A role has no assignment in the snapshot (confidence 0.95). Unassigned roles with no permissions are also reported. | low |
| `dormant_role` | Dormant role | A role has `last_used_at` more than 90 days before the reference date (confidence 0.8); days since last use are included in the facts | medium when the role holds a sensitive or wildcard permission, else low |

Rule thresholds exposed by `GET /privilege/model`: `dormantRoleDays: 90`, `broadSensitiveGrantThreshold: 5`, `version: "privilege-rules-0.1"`.

**What the rules do not claim.** A rule never asserts that a permission is unnecessary. Recommendations ask the role or policy owner to confirm the business need before removing access. Dormancy is only evaluated when the snapshot provides `last_used_at`; unassigned roles are only reported from the snapshot, which is by definition the complete access data for the import.

## 3. Verification and provenance

- **Assignments and grants** in the snapshot are **verified facts** of the uploaded file. They are stored as `member_of` (identity → role) and `grants` (role → permission) relationships with `verification: "verified"`.
- **Findings** are **inferred risk** (`verification: "inferred"`, `knowledge: "inference"`, category `access_risk`). The risk model applies the inferred verification adjustment (−14 points) and confidence stays separate.
- Evidence per finding:
  - one `file` evidence record for the uploaded snapshot (filename, format, SHA-256 content hash, record counts, reference date, coverage note);
  - one `derived` evidence record per finding with rule code/name/description, facts, recommendation, snapshot file hash and rules version.
- Finding source: `{ engine: 'privilege', source: 'uploaded access snapshot', engineVersion: '0.1.0', sourceRecordId: '<ruleCode>:<subjectKey>', collectedAt }`.
- `affectedEntities`: primary identity/role, the extra involved permissions/roles, and the asset reference.
- The finding `dedupKey` includes the rule code, subject key and rules version, so multiple conflicts on one identity or multiple sensitive grants on one role never collapse into one finding. Re-importing the same snapshot produces stable ids and dedup keys.

## 4. Scan summary and coverage

`GET /scans/:id` for a PRIVILEGE run returns `summary`:

```json
{
  "format": "json",
  "fileName": "access.json",
  "fileHash": "…",
  "referenceDate": "2026-06-30T00:00:00.000Z",
  "counts": { "users": 4, "roles": 4, "permissions": 7, "assignments": 4 },
  "assetId": "ast_…",
  "assetName": "Corporate access model",
  "coverage": { "complete": true, "note": "…" },
  "warnings": [],
  "errors": [],
  "skippedChains": 0,
  "staleFindingsResolved": 0,
  "partial": false
}
```

- Rejected uploads return `400 BAD_REQUEST` with `details: { reason: "INVALID_ACCESS_IMPORT", issues: [{ path, message }] }` and create no run.
- Failed runs keep their error in `errors`/`error`; the previous snapshot remains.
- Chain construction is bounded (`maxChains` 60, `maxDepth` 14). When chains are skipped, `summary.skippedChains` reports the count; findings stay available.

## 5. API

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| POST | `/api/v1/scans` | `scans:run` | Body `{ engine: "privilege", filename, content }`; 202 + polling |
| GET | `/api/v1/scans?engine=privilege` | `findings:read` | Import history |
| GET | `/api/v1/scans/:id` | `findings:read` | Import detail and summary |
| GET | `/api/v1/privilege/model` | `findings:read` | Normalized access model: users (with roles), roles (with permissions and assigned user counts), permissions, assignments, counts (`users`, `roles`, `permissions`, `assignments`, `disabledUsers`, `serviceAccounts`, `unassignedRoles`, `wildcardPermissions`), `latestImport`, `rules` |
| GET | `/api/v1/findings?engine=privilege` | `findings:read` | PRIVILEGE findings with current assessments |
| GET | `/api/v1/findings/:id` | `findings:read` | Rule, facts, recommendation, evidence, asset and chains |
| PATCH | `/api/v1/findings/:id/triage` | `findings:triage` | Workflow status; recalculates risk |
| GET | `/api/v1/priorities?engine=privilege` | `findings:read` | Unified ranking filtered to PRIVILEGE |

Audit events: `scan.started`, `scan.completed`, `scan.failed` (with `engine: "privilege"` in metadata). Viewer role can read the model and findings but cannot import or triage.

## 6. UI

Route `#/privilege`:

- Upload card (drag-and-drop or picker, `.json`/`.csv`, max 2 MB, accepted formats in an expandable help block, import rejection panel listing issues).
- Import history with status badges, counts and findings produced per import.
- Selected import detail: coverage line, counts tiles (users, roles, permissions, assignments, findings, stale resolved), warnings, skipped-chain note.
- Current access model with counts and tabs: Users (roles, status, department, last active), Roles (assigned user count, unassigned/dormant badges, permission keys with wildcard highlighting), Permissions (resource/action, wildcard badges), Assignments (user, role, scope, assigned date).
- Least-privilege findings list with open/all toggle and the standard finding drawer, which shows the PRIVILEGE-specific "Why this finding exists" block (rule, rules version, snapshot format/reference date/file hash, rule facts, inferred-risk notice), recommendation and risk calculation breakdown.
- Rules, scope and limits card.

## 7. Limitations (implemented scope)

- Snapshots only. SURFACE does not connect to live identity providers, does not read MFA state from a provider, and does not know access granted outside the uploaded file.
- The access model is a single snapshot per organization, not a time series. History exists only as import runs, assessment history and audit entries.
- Snapshot replacement is destructive for the previous snapshot rows by design; previous findings remain stored as closed findings with their assessments as history.
- Rule sets are deterministic and limited to the seven rules above. Effective permissions are computed from roles granted in the snapshot; deny policies, conditions, resource hierarchies and inheritance are not modeled.
- No remediation execution: recommendations are text for a human owner.
