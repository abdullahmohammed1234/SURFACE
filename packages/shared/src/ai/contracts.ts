import type { IsoDateTime } from '../domain/ids.js';

/**
 * The AI layer only explains evidence that SURFACE already collected.
 * It must never create findings, change scores, change verification status or
 * present assumptions as verified facts.
 */
export interface ExplanationRequest {
  findingId: string;
  title: string;
  severity: string;
  verification: string;
  riskExplanation: string;
  evidence: Array<{ id: string; title: string; summary: string }>;
  question?: string;
}

export interface ExplanationResponse {
  findingId: string;
  text: string;
  /** Evidence ids the model cited. Empty when grounding could not be confirmed. */
  citedEvidenceIds: string[];
  /** True only when every cited id exists in the request evidence list. */
  grounded: boolean;
  model: string;
  provider: string;
  generatedAt: IsoDateTime;
  /** Shown with every AI explanation. */
  disclaimer: string;
}

export interface AiExplanationProvider {
  readonly provider: string;
  readonly model: string;
  /** Returns true when the provider has the configuration it needs to run. */
  isConfigured(): boolean;
  explain(request: ExplanationRequest): Promise<ExplanationResponse>;
}

export class AiNotConfiguredError extends Error {
  constructor(provider: string) {
    super(`AI provider "${provider}" is not configured. Set GEMINI_API_KEY on the server.`);
    this.name = 'AiNotConfiguredError';
  }
}

export class AiGroundingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AiGroundingError';
  }
}

export const AI_DISCLAIMER =
  'AI-generated explanation of evidence collected by SURFACE. It can contain errors. Verify against the cited evidence before acting.';

/** Keep only citations that exist in the evidence list, and flag ungrounded answers. */
export function checkGrounding(
  citedIds: string[],
  evidence: Array<{ id: string }>,
): { citedEvidenceIds: string[]; grounded: boolean } {
  const known = new Set(evidence.map((e) => e.id));
  const valid = [...new Set(citedIds)].filter((id) => known.has(id));
  return { citedEvidenceIds: valid, grounded: valid.length > 0 && valid.length === new Set(citedIds).size };
}
