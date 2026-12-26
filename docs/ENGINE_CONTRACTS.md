# SURFACE — Intelligence contracts

Definitions live in `packages/shared/src/engines/contracts.ts`, `packages/shared/src/core/contracts.ts`, `packages/shared/src/prioritization/score.ts`, `packages/shared/src/prioritization/engine.ts` and `packages/shared/src/reporting/`. Implementations live in `apps/api/src/core/` and `apps/api/src/engines/`.

## 1. Engine contract (`SecurityEngine`)

Every engine (VULNTRACE, GHOSTPRINT, PRIVILEGE, ATTACKMAP) implements:

```ts
interface SecurityEngine<TOptions = unknown> {
  readonly id: EngineId;              // 'vulntrace' | 'ghostprint' | 'privilege' | 'attackmap'
  readonly name: string;              // display name
  readonly version: string;           // recorded on every finding's source
  readonly capabilities: EngineCapabilities;
  validateScope(scope: AuthorizedScope): ScopeValidation;
  run(input: EngineInput<TOptions>, ctx: EngineContext): Promise<EngineResult>;
}
```

**Inputs**

- `EngineInput`: `{ organizationId, scanRunId, scope, options }`. `scope` is an `AuthorizedScope`: `{ scopeId, authorizedByUserId, authorizedAt, authorizationRef, targets[] }`. Targets are typed (`repository`, `package_lock`, `cloud_account`, `identity_provider`, `access_snapshot`, `asset`, `manual_input`). PRIVILEGE accepts only `access_snapshot` targets whose value is a filename, never a remote URL.
- `EngineContext`: `{ organizationId, scanRunId, now(), logger, signal? }`. No HTTP objects, no UI objects, no database handle.

**Outputs — `EngineResult`**

- `findings: FindingDraft[]` — normalized drafts. The engine does not set ids, timestamps, `knowledge` or `evidenceIds`; it sets `evidenceRefs` (local keys) instead.
- `relationships: RelationshipDraft[]` — `{ type, from, to, verification, confidence, evidenceRefs? }`.
- `evidence: EvidenceDraft[]` — each has a `localKey` that findings and relationships refer to.
- `warnings: string[]` — non-fatal gaps. Each warning states what data could not be collected.
- `errors: string[]`, `stats: Record<string, number>`, `status: 'completed' | 'partial' | 'failed'`.

**Rules**

1. Never scan or query a target outside the authorized scope. `validateScope` must reject empty scopes and targets that do not fit the engine (VULNTRACE allows `repository`, `package_lock` and `manual_input`; PRIVILEGE allows only `access_snapshot`).
2. Never invent findings or evidence. Missing data becomes a warning; failed external queries are failures, not clean results.
3. Set `verification: 'verified'` only when direct evidence proves the claim. Use `inferred`, `hypothetical` or `unverified` honestly.
4. Keep `confidence` (0..1) separate from `severity`.
5. Be deterministic for the same input where the source allows it.
6. Never write to the database or the presentation layer.
7. Throw only for fatal errors; return partial results with warnings otherwise. VULNTRACE returns `status: 'partial'` when some packages could not be checked against OSV.

**Registry**: `apps/api/src/engines/registry.ts`. P1 registered `VulntraceEngine`; P2 registers `PrivilegeEngine` (`version 0.1.0`, rules version `privilege-rules-0.1`); P3 registers `AttackmapEngine` (`version 0.1.0`, path rules version `attackmap-paths-0.1`, category `attack_path`); P4 registers `GhostprintEngine` (`version 0.1.0`, rules version `ghostprint-rules-0.1`, findings always `inferred`, categories `identity_exposure`/`misconfiguration`). `ENGINE_DESCRIPTORS` lists the four contracts; the registry flips a descriptor to `implemented` only when an engine object is registered. `GET /api/v1/capabilities` returns these descriptors (VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT implemented).

## 2. Intelligence Core contract (`IntelligenceCore`)

```ts
interface IntelligenceCore {
  ingest(request: IngestRequest): Promise<IngestSummary>;
  findDuplicates(orgId, { dedupKey }): Promise<DuplicateDecision>;
  buildCorrelationGroups(orgId, findings): CorrelationGroup[];
  buildExposureChains(request: ChainConstructionRequest): Promise<ChainConstructionResult>;
  getGraph(orgId): Promise<GraphSnapshot>;
  combineVerification(statuses): VerificationStatus;
  combineConfidence(values): number;
}
```

| Responsibility | Behaviour (implemented) |
| --- | --- |
| Entity resolution | `EntityResolver.resolve(orgId, candidate)` returns `matched` (with method and score), `created`, `ambiguous` or `rejected`. SURFACE ships `MatchOnlyEntityResolver` (exact matches only; no automatic creation). VULNTRACE uses purls for packages, asset ids for applications and `vul_<hash(orgId|osvId)>` for vulnerability entities |
| Relationship normalization | Validate kind, build dedup key from type/from/to, merge duplicates: union evidence, max confidence, weakest verification; upsert into `relationships` and `relationship_evidence` |
| Duplicate finding handling | Same `(organization_id, dedup_key)` = duplicate. Keep the existing finding, add new evidence, keep max confidence, upgrade verification when the new claim is stronger. Duplicates are reported in `IngestSummary.duplicates` with engines merged |
| Evidence provenance | Evidence gets a SHA-256 `contentHash` (canonical summary + data), immutable id and provenance (source, source URL, record id, collected timestamp, scan run id); local engine keys resolve to stored ids; missing references are dropped with a warning. Identical evidence inside one result is stored once |
| Exposure chain construction | Connected components with findings; entry node = fewest incoming edges; chain verification = weakest part; chain confidence = product; skipped components get a reason. Chains are upserted into `exposure_chains` and linked through `chain_findings` (with `organization_id` indexes) |
| Confidence tracking | Product of independent parts, rounded to 3 decimals, never above 1 |

Ingest rejects drafts with no affected entity and lists them in `IngestSummary.rejected` with a reason. Nothing is dropped silently. VULNTRACE ingestion and risk recalculation run inside the scan service (`apps/api/src/engines/vulntrace/service.ts`), which also upserts package inventory and vulnerability records before calling `core.ingest`. PRIVILEGE ingestion runs in `apps/api/src/engines/privilege/service.ts`, which replaces the organization's snapshot rows and upserts the asset before calling `core.ingest`, then resolves stale PRIVILEGE findings and rebuilds chains with engine limits.

P3 additions to the Core and chain builder:

- ATTACKMAP relationships (`attributes.source = 'attackmap_import'`) and `attack_path` findings are excluded from connected-component exposure chains and chain scoring. Potential attack paths are produced by the separate bounded path analyzer in `apps/api/src/engines/attackmap/paths.ts` and ranked as findings with `surface-risk-0.2`. `collectGraphNodes` includes ATTACKMAP services.
- `GET /attackmap/model`, `GET /attackmap/paths` and `POST /attackmap/what-if` expose the model, live path analysis and read-only simulation (see `docs/ATTACKMAP.md`).
- Path findings are persisted from the same path-to-finding mapping at import (`buildAttackPathFindingArtifacts`) and kept aligned with the live analyzer by `modules/attackmap-reconcile.ts` (`reconcileAttackmapPaths`). The live analyzer is authoritative. Reconciliation runs for organizations with a model on supporting VULNTRACE/PRIVILEGE eligibility changes (triage, same transaction), VULNTRACE/PRIVILEGE scan completion, ATTACKMAP import and model-asset context/criticality edits. It updates in place, auto-resolves stale paths, reopens auto-resolved paths when they qualify again, preserves manual triage of path findings, and audits `attackmap.reconciled` / `attackmap.reconcile_failed`. Reports use live `attackPaths` and list auto-resolved path findings as historical status `resolved`.

P4 additions to the Core and chain builder:

- GHOSTPRINT findings are ordinary `findings` rows with `source.engine = 'ghostprint'`, category `identity_exposure` or `misconfiguration`, verification `inferred`, dedup key `GP-xxx:<observationFingerprint>`, and details carrying the rule, triggering facts, observation, `observationStatus` (`observed`, `inferred_exposure`, `missing_evidence`, `unverified_hypothesis`), limitations, recommendation and observation history timestamps. They participate in connected-component exposure chains and `surface-risk-0.2` only through stored exact entity links; no special scoring path exists.
- GHOSTPRINT creates or reuses one `domain` asset per normalized domain. Exact stable-identifier mapping only: a domain links to an existing asset when that asset carries `ghostprint:domain:<domain>`, `domain:<domain>`, `hostname:<domain>` or `attackmap:<domain>`; an explicit `asset_id` on an observation must exist in the organization and is added as a related affected entity. Display names and similar domains never link. Public identities/emails never become PRIVILEGE identities or permissions, and matching domains never produce attack paths.
- `collectGraphNodes` needs no GHOSTPRINT-specific path: engine overlaps come from shared `finding_entities` (an asset reported on by both a GHOSTPRINT finding and another engine's finding shows both engines).
- `GET /ghostprint/model`, `GET /ghostprint/rules` and `GET /ghostprint/observations` expose the exposure overview, ruleset and masked observations (see `docs/GHOSTPRINT.md`).

P2 additions to the Core:

- Graph nodes (`GraphNode.engines`) list every engine that reported a finding on that entity (from `finding_entities` and `findings.source`). The Intelligence Graph uses this to filter entities by engine and to list entities reported by more than one engine.
- Priority items for chains include `chain.engines`, the distinct engines of the chain's member findings. `GET /priorities?engine=` matches a chain when any member finding comes from that engine.

P1 implementation: `apps/api/src/core/intelligenceCore.ts` (`SurfaceIntelligenceCore`), `core/repository.ts`, `core/chains.ts`, `core/verification.ts`. Covered by `apps/api/tests/core.test.ts`, `scan.test.ts` and `scan-security.test.ts`.

## 3. Exposure Prioritization Engine contract

```ts
interface ExposurePrioritizationEngine {
  readonly algorithmVersion: string;             // 'surface-risk-0.2'
  prioritize(input: PrioritizationInput): PrioritizationResult;
  simulateRemediation(request: WhatIfRemediationRequest): WhatIfRemediationResult;
}
```

Input: `{ organizationId, findings, chains, relationships, entityContext, algorithmVersion? }`.
`entityContext[entityId]` carries `{ assetCriticality?, internetExposed?, privileged?, inExposureChain? }`. `buildEntityContext` builds it from stored assets (criticality and persisted `context.internetExposed`/`context.privileged`) and active chains (`inExposureChain`). Context defaults to false, so P1 scores are unchanged. With recorded context on an asset, linked finding scores get the existing exposure multipliers (internet exposed ×1.15, privileged ×1.1). The weights and the algorithm version `surface-risk-0.2` did not change in P2.

Output: ranked `items` (`subjectType`, `subjectId`, `assessment`, `rank`, `correlatedWith`), `correlationGroups`, `algorithmVersion`.

### 3.1 Formula — `surface-risk-0.2` (finding)

```
score = clamp(round((base + verificationAdj + chainBonus) × criticalityMult × exposureMult, 0), 0, 100)
```

| Term | Values |
| --- | --- |
| `base` (severity) | critical 70 · high 52 · medium 34 · low 18 · info 6 |
| `verificationAdj` | verified +6 · unverified −6 · inferred −14 · hypothetical −22 |
| `chainBonus` | +8 when the dominant entity context has `inExposureChain: true` |
| `criticalityMult` | critical ×1.25 · high ×1.1 · medium ×1.0 · low ×0.9 (default ×1.0) |
| `exposureMult` | internet exposed ×1.15, privileged ×1.1 (both apply) |

Risk band from score: critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 20, info < 20. The **finding severity** (advisory severity) stays a separate field from the **assessment severity** (risk band).

- **Confidence is not in the formula.** It is copied to the assessment and listed as a factor labelled "reported separately". Changing confidence alone never changes score or band (tested).
- Dominant entity context picks the highest asset criticality among affected entities and ORs the boolean flags.
- Every factor is returned with `code`, `label`, `input`, `value`, `kind` (`multiplicative | additive | cap | adjustment`), `explanation`, `evidenceIds`. A `score_cap` factor appears when the raw score leaves 0..100.
- `inputHash = stableHash({ algorithmVersion, findingId, severity, confidence, verification, entityIds, evidenceIds, context })`.
- New in 0.2: asset scoring, chain status handling and persistence (0.1 only ranked findings and chains in memory).

### 3.2 Formula — asset (new in 0.2)

```
score = clamp(round(topFindingScore + breadthBonus + chainBonus, 0), 0, 100)
```

- `topFindingScore`: highest finding score on the asset after collapsing correlated findings to their best score.
- `breadthBonus`: 3 points per extra distinct weakness group (correlation-key group), capped at 12.
- `chainBonus`: +5 when the asset is part of an active exposure chain.
- Asset criticality is **not** applied again here; it is already inside each finding score. It is listed as a context factor.
- Confidence equals the confidence of the top finding and is reported separately. A factor records how many correlated findings were collapsed.
- With no open findings the asset scores 0 (info).
- P2: when the asset has recorded context (internet exposure, privilege, business impact or notes), an `asset_context` factor (`value: 0`, kind `adjustment`) records it for analysts and the explanation names the context. It changes finding scores through `entityContext`; it does not change the asset formula.

### 3.3 Formula — exposure chain

```
score = clamp(round(maxMemberBase + min(steps, 3) × 4 + verificationAdj, 0), 0, 100)   // steps = nodes − 1
```

- Member findings are first collapsed by correlation key, so **correlated findings are counted once** at the peak severity.
- Chain `verificationAdj` uses the chain's own verification (already the weakest part).
- Confidence is again reported separately.

### 3.4 Ranking and correlation

1. Higher score first.
2. Representative findings before correlated duplicates.
3. Higher confidence first.
4. Stable key order (`subjectType:subjectId`).

Correlated duplicate items keep their score for reference but carry `correlatedWith: <representativeId>` and rank below the representative.

### 3.5 Persistence and lifecycle

`recomputeOrganizationRisk(db, organizationId)` (`apps/api/src/core/riskService.ts`) is the only writer of assessments:

- **Active findings**: status is not `resolved`, `accepted_risk` or `false_positive`.
- **Active chains**: stored chains that have at least one active member finding (via `chain_findings`). Chain status `open`/`resolved` is persisted in the same transaction.
- **Inputs**: active findings, active chains, relationships, entity context. Inactive subjects are not scored and receive no new assessment.
- **Writes** (one transaction): new `risk_assessments` rows for every active finding, active chain and every asset (`subject_type` = `finding` | `exposure_chain` | `asset`), with `source_finding_ids`, `previous_score` (previous latest score for the same subject), `input_hash`, `algorithm_version = surface-risk-0.2`, `calculated_at` and `organization_id`; `findings.risk_score` is reset and set for active findings. `findings.risk_score` is `NULL`/absent from open priority for closed findings.
- **Triggers**: scan or import completion, `PATCH /findings/:id/triage`, and `PATCH /assets/:id` when criticality or context changes. `GET /priorities` ranks the same stored inputs deterministically without writing. `GET /overview`, `GET /findings`, `GET /findings/:id`, `GET /assets/:id/risk`, `GET /privilege/model`, `GET /exposure-chains`, `GET /graph`, `POST /prioritization/what-if` and the report read stored data.
- **Breakdown**: `buildRiskBreakdown(assessment)` in `@surface/shared` derives ordered calculation steps (base, adjustments, multipliers, cap, final score and band) from the stored factors, so the UI never recomputes a score.
- **Current vs history**: the latest assessment per subject is current. Closed findings and chains with no open finding keep their historical rows but the API returns `assessment: null` for them.

P1 example scores from the E2E fixture (advisory severity → score → risk band): minimist critical verified in a chain = 70 + 6 + 8 = **84 → high**; lodash high verified in a chain = 52 + 6 + 8 = **66 → high**; debug medium (severity assumed, confidence 0.8) verified in a chain = 34 + 6 + 8 = **48 → medium**; ms medium verified in a chain = **48 → medium**. Asset `acme-storefront`: top finding 84 + breadth 3×3 = 9 + chain 5 = **98 → critical**. This is intended: severity, confidence and risk priority are different things.

### 3.6 What-if remediation (implemented)

`POST /api/v1/prioritization/what-if` with `{ findingIds?: string[], packageIds?: string[] }` (at least one; ≤ 500 findings, ≤ 200 packages). `simulateWhatIf(db, organizationId, request)`:

1. Loads the same risk inputs as the recompute (read-only).
2. Validates that every id belongs to the organization and that findings are currently active (`400` otherwise). `packageIds` are purls; the active findings on those packages are added to the targets.
3. Calls `engine.simulateRemediation({ organizationId, remediatedFindingIds, input })`:
   - Removes the selected findings; a chain resolves when all of its member findings are remediated.
   - Entities that were only in resolved chains lose `inExposureChain`, so other findings/asset scores can change.
4. Returns `algorithmVersion`, `simulatedOnly: true`, `targets`, `before`/`after` items (`score`, `severity`, `confidence`, `rank`, `factors`), `removedFindings`, `resolvedChains`, `remainingChains`, `changed` (before/after score and delta with each changed factor), `assetImpact` (before/after asset scores and delta), `remainingExposure` (`openFindings`, `remainingChains`), `maxScoreDelta`, `totalScoreDelta` and explanatory `notes`.
5. Writes nothing except an audit entry (`prioritization.what_if`). Tests assert that finding status, chain rows, risk assessment count and latest scores are unchanged after a simulation.

### 3.7 Limits and planned calibration

- Weights are a transparent baseline, not a statistically calibrated model. Calibration with historical data under a new algorithm version (`surface-risk-0.3`, …) is still planned.
- Scores are heuristic priorities, not probabilities of compromise. Confidence is reported separately and never changes a score.
- `internetExposed` and `privileged` come from manual asset context edits in P2 and (for `internetExposed` on imported assets) from the ATTACKMAP model import in P3. The `privileged` flag still comes from manual edits; PRIVILEGE/ATTACKMAP privileged context for path scoring is derived inside the path analyzer without changing `surface-risk-0.2`. No weights changed in P2 or P3.
- `scoreChain` ignores per-entity criticality inside the chain; entry-point and data-sensitivity multipliers are planned.
- Asset criticality for VULNTRACE-created assets is `medium` until a user changes it through the asset context dialog or `PATCH /assets/:id`. Criticality and context changes recalculate risk and append history.

## 4. AI explanation contract (not yet exposed)

`AiExplanationProvider` (shared) → `GeminiExplanationProvider` (API, `apps/api/src/ai/gemini.ts`).

- `isConfigured()` is false without `GEMINI_API_KEY`; `explain()` throws `AiNotConfiguredError` and never returns a canned answer.
- Request contains the finding, risk explanation and the evidence list (id, title, summary).
- The model must return strict JSON `{ text, citedEvidenceIds }`. Non-JSON output throws `AiGroundingError`.
- `checkGrounding` keeps only citations that exist in the supplied evidence and sets `grounded = false` when the model cites anything unknown or cites nothing.
- Response includes provider, model, timestamp and `AI_DISCLAIMER`.
- No HTTP route or UI control calls this provider yet; P2 adds `POST /api/v1/findings/:id/explanation` with rate limits, audit and stored results.

## 5. Reporting contract (implemented; upgraded in P2)

`ReportDocument` (`packages/shared/src/reporting/contracts.ts`) contains title, organization id, generation info, algorithm version, summary (`findingCount`, `chainCount`, `bySeverity`), `findings` entries (`{ finding, assessment, recommendation? }`), `chains` entries (`{ chain, assessment }`), `containsSimulatedData` and `limitations`. P2 adds optional sections (older documents stay valid):

| Section | Content |
| --- | --- |
| `executiveSummary` | `totalFindings`, `openFindings`, `closedFindings`, `verifiedFindings`, `inferredFindings`, `otherVerificationFindings`, `engineCounts`, `openBySeverity`, `riskDistribution`, `highestScore`, `assetsAffected`, `chainCount`, `openChainCount` |
| `coverage` | One entry per scan or import of any status: `scanId`, `engine`, `status`, `sourceFile`, `createdAt`, `finishedAt`, `findingsProduced`, `durationMs`, `assetName`, `coverage`, `stats`, `warnings`, `errors`. Failed and partial runs stay visible |
| `exposurePriorities` | Ranked open exposures: `rank`, `subjectType`, `subjectId`, `title`, `engine`, `score`, `riskBand`, `findingSeverity`, `verification`, `confidence`, `status` |
| `assets` | `assetId`, `name`, `type`, `criticality`, `context`, `score`, `riskBand`, `previousScore`, `openFindings`, `engines`, `findings` |
| `evidence` | Provenance list: `id`, `kind`, `title`, `source`, `engine`, `sourceRecordId`, `sourceUrl`, `contentHash`, `verification`, `collectedAt`, `scanRunId` |
| `remediation` | `subjectType`, `subjectId`, `title`, `recommendation`, optional `fixedVersion` |
| `methodology` | `algorithmVersion`, `summary`, `riskBands`, `weights`, `notes` |

P4 adds the optional `ghostprint` section (older documents stay valid): coverage from the latest successful import (imports, latest status/attempt status, completeness, note, file name/hash, reference date, gaps, mode, assessed categories/domains, fullOrganization, preservedOutOfScope), counts (observations, domains, categories, record types, open findings, findings by severity, confidence distribution, auto-resolved, unassessed findings outside the latest scope), rules version, domains, up to 200 stored observations (masked evidence, metadata, source/method/timestamps, finding link) and every GHOSTPRINT finding (rule, severity, confidence, verification, status, observation status, first/last observed, recommendation, limitations, evidence ids, autoResolved and staleReason), plus disclaimer. Markdown renders `## Digital exposure (GHOSTPRINT)` with evidence, gaps and uncertainty. `containsSimulatedData` is not affected.

P3 adds optional sections (older documents stay valid): `infrastructure` (ATTACKMAP import coverage with file name/hash, counts including relationships by type, asset and service inventories, path summary, path rules version, disclaimer), `attackPaths` (top 15 potential paths with entry, destination, ordered transitions and provenance, supporting findings with advisory ids/fixed versions, assumptions, missing conditions, risk explanation and remediation), and `simulation` (`simulated: true`, action, before/after counts, eliminated and remaining paths, score changes, unresolved findings, assumptions, note). `containsSimulatedData` is true only when a simulation section is included. Markdown renders `## Infrastructure model (ATTACKMAP)`, `### Potential attack paths` and `## Remediation simulation (what-if, simulated)` with "**Simulation only.**".

`getReportGenerator('json' | 'markdown')` returns a `ReportGenerator`; both formats render the same fields, including when sections are empty.

`GET /api/v1/reports/exposure?format=json|markdown` (permission `findings:read`):

- Lists **all stored findings and chains** of the caller's organization as history.
- Attaches the latest assessment only to active findings and to chains with at least one open member finding; closed findings and resolved chains carry `assessment: null`, matching the open priority semantics. The limitations section states this.
- Never hides incomplete coverage or failed data sources: `coverage` includes every run with its warnings and errors; the limitations list states known gaps.
- `containsSimulatedData` is `false` unless `simulateAction` and `targetId` are both supplied; then the read-only ATTACKMAP simulation is included and labeled. The export is audited as `report.exported`.
- Invalid `format`, or only one of `simulateAction`/`targetId`, returns `400`.
