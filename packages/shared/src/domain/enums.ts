import { z } from 'zod';

/** Severity describes potential impact. It is independent of confidence. */
export const severitySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);
export type Severity = z.infer<typeof severitySchema>;

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * Verification status separates proven facts from inference and hypotheses.
 * - verified: proven by direct evidence (for example an OSV record for an exact package version).
 * - inferred: derived by correlation or heuristics from evidence; not directly observed.
 * - hypothetical: a modeled possibility (for example a multi-step attack path) with no observed exploitation.
 * - unverified: reported by a source but not yet checked by SURFACE.
 */
export const verificationStatusSchema = z.enum(['verified', 'inferred', 'hypothetical', 'unverified']);
export type VerificationStatus = z.infer<typeof verificationStatusSchema>;

export const findingCategorySchema = z.enum([
  'vulnerability',
  'identity_exposure',
  'access_risk',
  'attack_path',
  'misconfiguration',
  'other',
]);
export type FindingCategory = z.infer<typeof findingCategorySchema>;

/** Remediation workflow status of a finding. */
export const remediationStatusSchema = z.enum([
  'open',
  'triaged',
  'in_remediation',
  'resolved',
  'accepted_risk',
  'false_positive',
]);
export type RemediationStatus = z.infer<typeof remediationStatusSchema>;

export const engineIdSchema = z.enum(['vulntrace', 'ghostprint', 'privilege', 'attackmap']);
export type EngineId = z.infer<typeof engineIdSchema>;

export const ENGINE_NAMES: Record<EngineId, string> = {
  vulntrace: 'VULNTRACE',
  ghostprint: 'GHOSTPRINT',
  privilege: 'PRIVILEGE',
  attackmap: 'ATTACKMAP',
};

export const entityKindSchema = z.enum([
  'asset',
  'identity',
  'software_package',
  'vulnerability',
  'finding',
  'role',
  'permission',
  'service',
]);
export type EntityKind = z.infer<typeof entityKindSchema>;

export const relationshipTypeSchema = z.enum([
  'depends_on',
  'hosts',
  'runs_on',
  'owns',
  'member_of',
  'has_identity',
  'can_access',
  'trusts',
  'authenticates_to',
  'exposes',
  'affects',
  'grants',
  'related_to',
  'connects_to',
  'administers',
]);
export type RelationshipType = z.infer<typeof relationshipTypeSchema>;

export const assetTypeSchema = z.enum([
  'domain',
  'subdomain',
  'ip_address',
  'web_application',
  'api',
  'repository',
  'cloud_resource',
  'server',
  'endpoint',
  'other',
]);
export type AssetType = z.infer<typeof assetTypeSchema>;

export const assetCriticalitySchema = z.enum(['critical', 'high', 'medium', 'low']);
export type AssetCriticality = z.infer<typeof assetCriticalitySchema>;

export const identityTypeSchema = z.enum(['human', 'service', 'machine', 'api_key', 'other']);
export type IdentityType = z.infer<typeof identityTypeSchema>;

export const membershipRoleSchema = z.enum(['owner', 'admin', 'analyst', 'viewer']);
export type MembershipRole = z.infer<typeof membershipRoleSchema>;

export const scanRunStatusSchema = z.enum(['queued', 'running', 'completed', 'partial', 'failed', 'cancelled']);
export type ScanRunStatus = z.infer<typeof scanRunStatusSchema>;

export const evidenceKindSchema = z.enum([
  'osv_record',
  'nvd_record',
  'config_snapshot',
  'api_response',
  'file',
  'manual_note',
  'derived',
]);
export type EvidenceKind = z.infer<typeof evidenceKindSchema>;

export const knowledgeStatusSchema = z.enum(['fact', 'inference', 'hypothesis']);
export type KnowledgeStatus = z.infer<typeof knowledgeStatusSchema>;

/** Map verification status to the kind of knowledge it represents. */
export function knowledgeStatusFromVerification(status: VerificationStatus): KnowledgeStatus {
  switch (status) {
    case 'verified':
      return 'fact';
    case 'inferred':
      return 'inference';
    case 'hypothetical':
    case 'unverified':
      return 'hypothesis';
  }
}
