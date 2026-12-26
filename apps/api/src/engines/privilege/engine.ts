import { buildCorrelationKey, buildDedupKey, stableHash } from '@surface/shared';
import type {
  AuthorizedScope,
  EngineCapabilities,
  EngineContext,
  EngineInput,
  EngineResult,
  EntityRef,
  EvidenceDraft,
  FindingDraft,
  RelationshipDraft,
  ScopeValidation,
  SecurityEngine,
} from '@surface/shared';
import type { PrivilegeDataset } from './parser.js';
import { PRIVILEGE_RULE_META, evaluatePrivilegeRules } from './rules.js';
import { privilegeIdentityEntityId, privilegePermissionEntityId, privilegeRoleEntityId } from './ids.js';

export const PRIVILEGE_VERSION = '0.1.0';
export const PRIVILEGE_RULES_VERSION = 'privilege-rules-0.1';
const MAX_FINDINGS = 1000;
const ALLOWED_SCOPE_TARGETS = new Set(['access_snapshot']);
const EVIDENCE_FILE = 'file';

export interface PrivilegeOptions {
  dataset: PrivilegeDataset;
  file: { filename: string; contentHash: string; size: number };
  asset: { id: string; name: string };
  maxFindings?: number;
}

const CAPABILITIES: EngineCapabilities = {
  categories: ['access_risk'],
  relationshipTypes: ['member_of', 'grants'],
  acceptsUserInput: true,
  usesExternalSources: false,
};

/**
 * PRIVILEGE — identity, role and permission risk intelligence.
 *
 * Input: a validated access snapshot (users, roles, permissions, assignments).
 * Process: evaluate the documented rules and emit findings, relationships and
 * evidence as drafts. Findings are always `inferred`: they come from explicit
 * rules applied to verified snapshot records, never from live IdP access.
 */
export class PrivilegeEngine implements SecurityEngine<PrivilegeOptions> {
  readonly id = 'privilege' as const;
  readonly name = 'PRIVILEGE';
  readonly version = PRIVILEGE_VERSION;
  readonly capabilities = CAPABILITIES;

  validateScope(scope: AuthorizedScope): ScopeValidation {
    const reasons: string[] = [];
    if (!scope || typeof scope !== 'object') return { valid: false, reasons: ['Scope is missing.'] };
    if (!scope.authorizedByUserId) reasons.push('Scope has no authorizing user.');
    if (!scope.authorizedAt || Number.isNaN(Date.parse(scope.authorizedAt))) reasons.push('Scope has no valid authorization timestamp.');
    if (!scope.authorizationRef) reasons.push('Scope has no authorization reference.');
    if (!Array.isArray(scope.targets) || scope.targets.length === 0) {
      reasons.push('Scope has no targets. Upload an access snapshot to create scope.');
    } else {
      for (const target of scope.targets) {
        if (!ALLOWED_SCOPE_TARGETS.has(target.kind)) {
          reasons.push(`Target kind "${target.kind}" is not supported by PRIVILEGE. Only uploaded access snapshots are allowed.`);
        }
        if (!target.value || target.value.length > 300) reasons.push('Target value is missing or too long.');
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target.value)) {
          reasons.push('Remote URLs are not accepted as scan targets. Upload an access snapshot file instead.');
        }
      }
    }
    return { valid: reasons.length === 0, reasons };
  }

  async run(input: EngineInput<PrivilegeOptions>, ctx: EngineContext): Promise<EngineResult> {
    const startedAt = ctx.now().toISOString();
    const scope = this.validateScope(input.scope);
    if (!scope.valid) {
      return {
        engine: this.id,
        engineVersion: this.version,
        scanRunId: input.scanRunId,
        status: 'failed',
        startedAt,
        finishedAt: ctx.now().toISOString(),
        findings: [],
        relationships: [],
        evidence: [],
        warnings: [],
        errors: [`Scope validation failed: ${scope.reasons.join(' ')}`],
        stats: {},
      };
    }

    const { dataset, file, asset } = input.options;
    const orgId = ctx.organizationId;
    const warnings = [...dataset.warnings];
    const evidence: EvidenceDraft[] = [];
    const findings: FindingDraft[] = [];
    const relationships: RelationshipDraft[] = [];
    const assetRef: EntityRef = { kind: 'asset', id: asset.id, label: asset.name };

    // Verified evidence: the uploaded snapshot file itself.
    evidence.push({
      localKey: EVIDENCE_FILE,
      kind: 'file',
      title: `Access snapshot ${file.filename}`,
      summary: `Access snapshot parsed as ${dataset.format}: ${dataset.users.length} user(s), ${dataset.roles.length} role(s), ${dataset.permissions.length} permission(s), ${dataset.assignments.length} assignment(s). Reference date ${dataset.referenceDate}.`,
      provenance: {
        engine: this.id,
        source: 'uploaded access snapshot',
        tool: 'privilege-import-normalizer',
        toolVersion: this.version,
        integration: 'file-upload',
      },
      verification: 'verified',
      data: {
        filename: file.filename,
        format: dataset.format,
        contentHash: file.contentHash,
        size: file.size,
        referenceDate: dataset.referenceDate,
        counts: {
          users: dataset.users.length,
          roles: dataset.roles.length,
          permissions: dataset.permissions.length,
          assignments: dataset.assignments.length,
        },
      },
      scanRunId: input.scanRunId,
      collectedAt: startedAt,
    });

    const identityRef = (userId: string): EntityRef => {
      const user = dataset.users.find((u) => u.externalId === userId);
      return {
        kind: 'identity',
        id: privilegeIdentityEntityId(orgId, userId),
        label: user?.displayName ?? userId,
      };
    };
    const roleRef = (roleId: string): EntityRef => {
      const role = dataset.roles.find((r) => r.externalId === roleId);
      return { kind: 'role', id: privilegeRoleEntityId(orgId, roleId), label: role?.name ?? roleId };
    };
    const permissionRef = (permissionId: string): EntityRef => {
      const permission = dataset.permissions.find((p) => p.externalId === permissionId);
      return { kind: 'permission', id: privilegePermissionEntityId(orgId, permissionId), label: permission?.key ?? permissionId };
    };

    // Relationships are verified facts of the snapshot: recorded membership and grants.
    const relKeys = new Set<string>();
    const addRelationship = (draft: Omit<RelationshipDraft, 'dedupKey'>) => {
      const dedupKey = `rel:${stableHash(`${draft.type}|${draft.from.kind}:${draft.from.id}|${draft.to.kind}:${draft.to.id}`)}`;
      if (relKeys.has(dedupKey)) return;
      relKeys.add(dedupKey);
      relationships.push({ ...draft, dedupKey });
    };
    for (const assignment of dataset.assignments) {
      addRelationship({
        type: 'member_of',
        from: identityRef(assignment.userId),
        to: roleRef(assignment.roleId),
        verification: 'verified',
        confidence: 0.99,
        evidenceRefs: [EVIDENCE_FILE],
        attributes: {
          assignmentId: assignment.externalId,
          source: 'access_snapshot',
          ...(assignment.scope ? { scope: assignment.scope } : {}),
          ...(assignment.assignedAt ? { assignedAt: assignment.assignedAt } : {}),
        },
      });
    }
    for (const role of dataset.roles) {
      for (const permissionId of role.permissionIds) {
        const permission = dataset.permissions.find((p) => p.externalId === permissionId);
        if (!permission) continue;
        addRelationship({
          type: 'grants',
          from: roleRef(role.externalId),
          to: permissionRef(permissionId),
          verification: 'verified',
          confidence: 0.99,
          evidenceRefs: [EVIDENCE_FILE],
          attributes: { permissionKey: permission.key, roleId: role.externalId, source: 'access_snapshot' },
        });
      }
    }

    const evaluation = evaluatePrivilegeRules(dataset, input.options.maxFindings ?? MAX_FINDINGS);
    if (evaluation.overflow > 0) {
      warnings.push(`Rule evaluation matched ${evaluation.stats.ruleMatches} findings; only the highest-severity ${evaluation.findings.length} are included in this import.`);
    }
    const ruleStats: Record<string, number> = { ...evaluation.stats };

    for (const match of evaluation.findings) {
      const meta = PRIVILEGE_RULE_META[match.ruleCode];
      const primaryRef = match.primary.kind === 'identity' ? identityRef(match.primary.externalId) : roleRef(match.primary.externalId);
      const extras: EntityRef[] = [];
      const seen = new Set<string>([`${primaryRef.kind}:${primaryRef.id}`]);
      for (const extra of match.extraEntities) {
        const ref = extra.kind === 'permission' ? permissionRef(extra.externalId) : extra.kind === 'role' ? roleRef(extra.externalId) : identityRef(extra.externalId);
        const key = `${ref.kind}:${ref.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        extras.push(ref);
      }
      const assetKey = `asset:${assetRef.id}`;
      if (!seen.has(assetKey)) extras.push(assetRef);

      const derivedKey = `derived:${match.ruleCode}:${stableHash(match.subjectKey)}`;
      evidence.push({
        localKey: derivedKey,
        kind: 'derived',
        title: `Rule ${match.ruleCode}: ${meta.name}`.slice(0, 200),
        summary: match.title.slice(0, 400),
        provenance: {
          engine: this.id,
          source: 'privilege rule evaluation',
          sourceRecordId: `${match.ruleCode}:${match.subjectKey}`.slice(0, 200),
          tool: 'privilege-rules',
          toolVersion: PRIVILEGE_RULES_VERSION,
          integration: `derived from uploaded snapshot ${file.filename}`,
        },
        verification: 'inferred',
        data: {
          rule: { code: match.ruleCode, name: meta.name, description: meta.description, rulesVersion: PRIVILEGE_RULES_VERSION },
          facts: match.facts,
          recommendation: match.recommendation,
          snapshotFile: { filename: file.filename, contentHash: file.contentHash, referenceDate: dataset.referenceDate },
        },
        scanRunId: input.scanRunId,
        collectedAt: startedAt,
      });

      const title = match.title.slice(0, 200);
      // dedupKey is stable per rule and subject: externalId and title both carry
      // the subject key so different conflicts on one identity never collapse.
      const dedupKey = buildDedupKey({
        category: 'access_risk',
        externalId: `${match.ruleCode}:${match.subjectKey}`,
        primaryEntityId: primaryRef.id,
        title: `${match.ruleCode}:${match.subjectKey}|${PRIVILEGE_RULES_VERSION}`,
      });
      findings.push({
        category: 'access_risk',
        title,
        description: `${match.description}\n\nRule: ${meta.name} (${match.ruleCode}).\nRecommendation: ${match.recommendation}`,
        severity: match.severity,
        confidence: match.confidence,
        verification: 'inferred',
        source: {
          engine: this.id,
          source: 'uploaded access snapshot',
          engineVersion: this.version,
          sourceRecordId: `${match.ruleCode}:${match.subjectKey}`.slice(0, 200),
          collectedAt: startedAt,
        },
        affectedEntities: [primaryRef, ...extras],
        evidenceRefs: [EVIDENCE_FILE, derivedKey],
        dedupKey,
        correlationKey: buildCorrelationKey({ externalId: `${match.ruleCode}:${match.subjectKey}`, entityId: primaryRef.id }),
        tags: ['privilege', match.ruleCode, ...(match.ruleCode === 'unassigned_role' || match.ruleCode === 'dormant_role' ? ['role_lifecycle'] : [])],
        details: {
          rule: { code: match.ruleCode, name: meta.name, description: meta.description },
          recommendation: match.recommendation,
          facts: match.facts,
          rulesVersion: PRIVILEGE_RULES_VERSION,
          snapshot: { format: dataset.format, referenceDate: dataset.referenceDate, fileHash: file.contentHash },
        },
      });
    }

    const total = dataset.users.length + dataset.roles.length + dataset.permissions.length + dataset.assignments.length;
    return {
      engine: this.id,
      engineVersion: this.version,
      scanRunId: input.scanRunId,
      status: 'completed',
      startedAt,
      finishedAt: ctx.now().toISOString(),
      findings,
      relationships,
      evidence,
      warnings,
      errors: [],
      stats: {
        ...ruleStats,
        recordsTotal: total,
        users: dataset.users.length,
        roles: dataset.roles.length,
        permissions: dataset.permissions.length,
        assignments: dataset.assignments.length,
        findings: findings.length,
        relationships: relationships.length,
        evidenceRecords: evidence.length,
      },
    };
  }
}

export type { PrivilegeDataset };
