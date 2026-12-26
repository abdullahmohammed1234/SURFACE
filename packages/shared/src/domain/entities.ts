import { z } from 'zod';
import { assetCriticalitySchema, assetTypeSchema, identityTypeSchema } from './enums.js';
import type {
  AssetCriticality,
  AssetType,
  IdentityType,
  MembershipRole,
  ScanRunStatus,
  Severity,
  EngineId,
} from './enums.js';
import type {
  AssetId,
  IdentityId,
  IsoDateTime,
  OrganizationId,
  PermissionId,
  RemediationId,
  RoleId,
  ScanRunId,
  SoftwarePackageId,
  UserId,
  VulnerabilityId,
} from './ids.js';

export interface Organization {
  id: OrganizationId;
  name: string;
  slug: string;
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

export interface User {
  id: UserId;
  email: string;
  displayName: string;
  createdAt: IsoDateTime;
}

/** Links a user to an organization with a workspace role. */
export interface OrganizationMember {
  organizationId: OrganizationId;
  userId: UserId;
  role: MembershipRole;
  joinedAt: IsoDateTime;
}

/**
 * Persisted organisational context for an asset. Context is set by a user (or a
 * future engine) and never guessed. It feeds the exposure-context multipliers
 * of the deterministic risk model.
 */
export interface AssetContext {
  internetExposed: boolean;
  privileged: boolean;
  businessImpact: string | null;
  notes: string | null;
}

export const DEFAULT_ASSET_CONTEXT: AssetContext = {
  internetExposed: false,
  privileged: false,
  businessImpact: null,
  notes: null,
};

export interface Asset {
  id: AssetId;
  organizationId: OrganizationId;
  name: string;
  type: AssetType;
  criticality: AssetCriticality;
  environment: string | null;
  owner: string | null;
  identifiers: string[];
  source: string | null;
  /** Persisted risk context (internet exposure, privilege, business impact, notes). */
  context: AssetContext;
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

export interface Identity {
  id: IdentityId;
  organizationId: OrganizationId;
  principal: string;
  displayName: string | null;
  type: IdentityType;
  provider: string | null;
  email: string | null;
  mfaEnabled: boolean | null;
  status: 'active' | 'disabled' | 'unknown';
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

export interface SoftwarePackage {
  id: SoftwarePackageId;
  organizationId: OrganizationId;
  name: string;
  version: string | null;
  ecosystem: string | null;
  purl: string | null;
  directDependency: boolean | null;
  repositoryUrl: string | null;
  assetIds: AssetId[];
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

export interface VulnerabilityExternalIds {
  cve: string[];
  osv: string[];
  nvd: string[];
  ghsa: string[];
}

export interface CvssScore {
  version: string;
  baseScore: number;
  vector: string | null;
}

export interface Vulnerability {
  id: VulnerabilityId;
  organizationId: OrganizationId;
  externalIds: VulnerabilityExternalIds;
  title: string;
  description: string;
  severity: Severity;
  cvss: CvssScore | null;
  affectedPackages: string[];
  source: 'osv' | 'nvd' | 'manual' | 'derived';
  publishedAt: IsoDateTime | null;
  modifiedAt: IsoDateTime | null;
  createdAt: IsoDateTime;
}

export interface Role {
  id: RoleId;
  organizationId: OrganizationId;
  name: string;
  description: string | null;
  scope: 'organization' | 'workspace';
  permissionIds: PermissionId[];
  createdAt: IsoDateTime;
}

export interface Permission {
  id: PermissionId;
  /** Stable key in `<resource>:<action>` form, for example `findings:read`. */
  key: string;
  resource: string;
  action: string;
  description: string;
}

/** A reference to an entity that a finding, relationship or chain is about. */
export interface EntityRef {
  kind: 'asset' | 'identity' | 'software_package' | 'vulnerability' | 'role' | 'permission' | 'service';
  id: string;
  label?: string;
}

export interface RemediationStep {
  order: number;
  title: string;
  detail: string;
}

export interface Remediation {
  id: RemediationId;
  organizationId: OrganizationId;
  title: string;
  description: string;
  status: 'planned' | 'in_progress' | 'done' | 'dismissed';
  priority: number | null;
  findingIds: string[];
  ownerUserId: UserId | null;
  dueAt: IsoDateTime | null;
  completedAt: IsoDateTime | null;
  steps: RemediationStep[];
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

/**
 * An authorized scan or ingestion run. SURFACE never scans arbitrary targets:
 * every run must carry an explicit scope that a user authorized.
 */
export interface AuthorizedScope {
  scopeId: string;
  authorizedByUserId: UserId;
  authorizedAt: IsoDateTime;
  /** Human-readable reference to the agreement or ticket that grants authorization. */
  authorizationRef: string;
  targets: ScopeTarget[];
}

export interface ScopeTarget {
  kind:
    | 'repository'
    | 'package_lock'
    | 'cloud_account'
    | 'identity_provider'
    | 'access_snapshot'
    | 'infrastructure_model'
    | 'exposure_observations'
    | 'asset'
    | 'manual_input';
  value: string;
  assetId?: AssetId;
}

export interface ScanRun {
  id: ScanRunId;
  organizationId: OrganizationId;
  engine: EngineId;
  status: ScanRunStatus;
  scope: AuthorizedScope;
  startedAt: IsoDateTime | null;
  finishedAt: IsoDateTime | null;
  findingsProduced: number;
  error: string | null;
  stats: Record<string, number>;
  createdAt: IsoDateTime;
}

// ---------------------------------------------------------------------------
// Zod schemas for API input validation (subset of entities that users write).
// ---------------------------------------------------------------------------

export const assetContextSchema = z
  .object({
    internetExposed: z.boolean().optional(),
    privileged: z.boolean().optional(),
    businessImpact: z.string().trim().max(200).nullable().optional(),
    notes: z.string().trim().max(1000).nullable().optional(),
  })
  .strict();
export type AssetContextInput = z.infer<typeof assetContextSchema>;

export const createAssetInputSchema = z.object({
  name: z.string().trim().min(1).max(200),
  type: assetTypeSchema,
  criticality: assetCriticalitySchema.default('medium'),
  environment: z.string().trim().max(100).optional(),
  owner: z.string().trim().max(200).optional(),
  identifiers: z.array(z.string().trim().min(1).max(500)).max(50).default([]),
  context: assetContextSchema.optional(),
});
export type CreateAssetInput = z.infer<typeof createAssetInputSchema>;

/** Partial update of an asset. Changing criticality or context recalculates risk. */
export const updateAssetInputSchema = z
  .object({
    criticality: assetCriticalitySchema.optional(),
    environment: z.string().trim().max(100).nullable().optional(),
    owner: z.string().trim().max(200).nullable().optional(),
    context: assetContextSchema.optional(),
  })
  .strict()
  .refine((value) => Object.keys(value).length > 0, { message: 'Provide at least one field to update.' });
export type UpdateAssetInput = z.infer<typeof updateAssetInputSchema>;

export const createIdentityInputSchema = z.object({
  principal: z.string().trim().min(1).max(300),
  displayName: z.string().trim().max(200).optional(),
  type: identityTypeSchema,
  provider: z.string().trim().max(100).optional(),
  email: z.email().max(320).optional(),
  mfaEnabled: z.boolean().optional(),
  status: z.enum(['active', 'disabled', 'unknown']).default('unknown'),
});
export type CreateIdentityInput = z.infer<typeof createIdentityInputSchema>;

export const createRelationshipInputSchema = z.object({
  type: z.string().trim().min(1).max(60),
  from: z.object({ kind: z.string(), id: z.string().min(1).max(120), label: z.string().max(200).optional() }),
  to: z.object({ kind: z.string(), id: z.string().min(1).max(120), label: z.string().max(200).optional() }),
  verification: z.enum(['verified', 'inferred', 'hypothetical', 'unverified']),
  confidence: z.number().min(0).max(1),
});
export type CreateRelationshipInput = z.infer<typeof createRelationshipInputSchema>;

export type {
  AssetCriticality,
  AssetType,
  IdentityType,
  MembershipRole,
  ScanRunStatus,
  Severity,
  EngineId,
};
