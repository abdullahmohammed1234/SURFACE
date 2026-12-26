/**
 * SURFACE identifier conventions.
 *
 * All identifiers are opaque strings. Persisted identifiers use prefixed
 * UUIDs (for example `fnd_<uuid>`), so an identifier can be traced to its
 * entity kind without a database lookup. Branded aliases below document
 * intent in type signatures without adding runtime cost.
 */
export type OrganizationId = string;
export type UserId = string;
export type AssetId = string;
export type IdentityId = string;
export type SoftwarePackageId = string;
export type VulnerabilityId = string;
export type RoleId = string;
export type PermissionId = string;
export type FindingId = string;
export type RelationshipId = string;
export type ExposureChainId = string;
export type RiskAssessmentId = string;
export type RemediationId = string;
export type EvidenceId = string;
export type ScanRunId = string;

export const ID_PREFIX = {
  organization: 'org',
  user: 'usr',
  asset: 'ast',
  identity: 'idn',
  softwarePackage: 'pkg',
  vulnerability: 'vul',
  role: 'rol',
  permission: 'prm',
  finding: 'fnd',
  relationship: 'rel',
  exposureChain: 'chn',
  riskAssessment: 'rsk',
  remediation: 'rem',
  evidence: 'evd',
  scanRun: 'scn',
  auditLog: 'aud',
} as const;

export type IdKind = keyof typeof ID_PREFIX;

/** ISO-8601 UTC timestamp string, for example `2026-12-26T10:00:00.000Z`. */
export type IsoDateTime = string;
