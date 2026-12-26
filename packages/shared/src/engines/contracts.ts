import type { FindingCategory } from '../domain/enums.js';
import type { IsoDateTime } from '../domain/ids.js';
import type { EngineId as EngineIdType } from '../domain/enums.js';
import type { AuthorizedScope, ScanRun } from '../domain/entities.js';
import type { EvidenceDraft } from '../domain/evidence.js';
import type { FindingDraft } from '../domain/finding.js';
import type { RelationshipDraft } from '../domain/graph.js';
import type { OrganizationId, ScanRunId } from '../domain/ids.js';

export interface EngineCapabilities {
  /** Finding categories this engine can emit. */
  categories: FindingCategory[];
  /** Relationship types this engine can propose. */
  relationshipTypes: string[];
  /** True when the engine processes data the user supplies (files, snapshots). */
  acceptsUserInput: boolean;
  /** True when the engine may contact an external data source (OSV, NVD, cloud API). */
  usesExternalSources: boolean;
}

export interface EngineLogger {
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
}

/** Runtime services given to an engine. Engines receive no HTTP or UI objects. */
export interface EngineContext {
  organizationId: OrganizationId;
  scanRunId: ScanRunId;
  now: () => Date;
  logger: EngineLogger;
  signal?: AbortSignal;
}

/** Everything an engine needs to run. Scope must be explicitly authorized. */
export interface EngineInput<TOptions = unknown> {
  organizationId: OrganizationId;
  scanRunId: ScanRunId;
  scope: AuthorizedScope;
  options: TOptions;
}

/**
 * Engine output. Engines never write to the database or the UI: they return
 * normalized drafts, and the Intelligence Core validates, resolves, deduplicates
 * and persists them.
 */
export interface EngineResult {
  engine: EngineIdType;
  engineVersion: string;
  scanRunId: ScanRunId;
  status: 'completed' | 'partial' | 'failed';
  startedAt: IsoDateTime;
  finishedAt: IsoDateTime;
  findings: FindingDraft[];
  relationships: RelationshipDraft[];
  evidence: EvidenceDraft[];
  /** Non-fatal problems. Each problem must state what data could not be collected. */
  warnings: string[];
  errors: string[];
  stats: Record<string, number>;
}

export interface ScopeValidation {
  valid: boolean;
  reasons: string[];
}

/**
 * Stable contract implemented by VULNTRACE, GHOSTPRINT, PRIVILEGE and ATTACKMAP.
 *
 * Rules for every implementation:
 * 1. Never scan or query a target that is not in the authorized scope.
 * 2. Never invent findings or evidence. If data is missing, return a warning.
 * 3. State verification honestly: `verified` only when evidence proves the claim.
 * 4. Keep confidence (0..1) separate from severity.
 * 5. Be deterministic for the same input where the data source allows it.
 */
export interface SecurityEngine<TOptions = unknown> {
  readonly id: EngineIdType;
  readonly name: string;
  readonly version: string;
  readonly capabilities: EngineCapabilities;
  /** Check that the scope is authorized and well-formed for this engine. */
  validateScope(scope: AuthorizedScope): ScopeValidation;
  /** Run the engine. Throw only for fatal errors; use warnings for partial data. */
  run(input: EngineInput<TOptions>, ctx: EngineContext): Promise<EngineResult>;
}

/** Registry metadata that the API exposes to the UI (no secrets, no logic). */
export interface EngineDescriptor {
  id: EngineIdType;
  name: string;
  version: string;
  description: string;
  capabilities: EngineCapabilities;
  /** `implemented` or `contract_only` (contract defined, engine not built yet). */
  implementationStatus: 'implemented' | 'contract_only';
}

export type EngineScanRecord = Pick<ScanRun, 'id' | 'organizationId' | 'engine' | 'status' | 'scope'>;

export function emptyEngineResult(
  engine: EngineIdType,
  engineVersion: string,
  scanRunId: ScanRunId,
  startedAt: IsoDateTime,
  finishedAt: IsoDateTime,
): EngineResult {
  return {
    engine,
    engineVersion,
    scanRunId,
    status: 'completed',
    startedAt,
    finishedAt,
    findings: [],
    relationships: [],
    evidence: [],
    warnings: [],
    errors: [],
    stats: {},
  };
}
