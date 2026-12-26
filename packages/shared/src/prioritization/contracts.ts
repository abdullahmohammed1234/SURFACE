// Convenience re-exports. Prioritization contracts are declared in core/contracts.ts
// so that the Core and the Prioritization Engine share one type source.
export type {
  PrioritizedItem,
  PrioritizationInput,
  PrioritizationResult,
  EntityRiskContext,
  WhatIfRemediationRequest,
  WhatIfRemediationResult,
  ExposurePrioritizationEngine,
} from '../core/contracts.js';
