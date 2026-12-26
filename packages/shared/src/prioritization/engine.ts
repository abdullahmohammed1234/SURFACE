import type { Finding } from '../domain/finding.js';
import type { ExposureChain } from '../domain/graph.js';
import { stableHash } from '../util/hash.js';
import type {
  CorrelationGroup,
  ExposurePrioritizationEngine,
  PrioritizationInput,
  PrioritizationResult,
  PrioritizedItem,
  WhatIfRemediationRequest,
  WhatIfRemediationResult,
} from '../core/contracts.js';
import { RISK_ALGORITHM_VERSION, assessmentFromScore, scoreChain, scoreFinding } from './score.js';
import type { FindingScoreInput } from './score.js';

const PRIORITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;

/**
 * Collapse correlated findings so the same weakness is not counted twice.
 * The representative is the finding with the highest severity, then the
 * highest confidence, then the lowest id (stable tie-break).
 */
export function selectRepresentatives(findings: Finding[]): CorrelationGroup[] {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const key = finding.correlationKey ?? `solo:${finding.id}`;
    const list = groups.get(key) ?? [];
    list.push(finding);
    groups.set(key, list);
  }
  const result: CorrelationGroup[] = [];
  for (const [key, members] of groups) {
    if (key.startsWith('solo:')) continue;
    const sorted = [...members].sort((a, b) => {
      const sev = PRIORITY_ORDER[b.severity] - PRIORITY_ORDER[a.severity];
      if (sev !== 0) return sev;
      const conf = b.confidence - a.confidence;
      if (conf !== 0) return conf;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    const representative = sorted[0];
    if (!representative) continue;
    result.push({
      correlationKey: key,
      findingIds: sorted.map((f) => f.id),
      representativeFindingId: representative.id,
      rationale: `The same underlying weakness was reported by ${sorted.length} findings with correlation key "${key}". The highest severity then highest confidence finding represents the group.`,
    });
  }
  return result;
}

/** Reference implementation of the SURFACE Exposure Prioritization Engine. */
export class BaselinePrioritizationEngine implements ExposurePrioritizationEngine {
  readonly algorithmVersion: string;

  constructor(algorithmVersion: string = RISK_ALGORITHM_VERSION) {
    this.algorithmVersion = algorithmVersion;
  }

  prioritize(input: PrioritizationInput): PrioritizationResult {
    const version = input.algorithmVersion ?? this.algorithmVersion;
    const correlationGroups = selectRepresentatives(input.findings);
    const representativeByFinding = new Map<string, string>();
    for (const group of correlationGroups) {
      for (const id of group.findingIds) {
        if (id !== group.representativeFindingId) representativeByFinding.set(id, group.representativeFindingId);
      }
    }

    const now = '1970-01-01T00:00:00.000Z';
    const items: PrioritizedItem[] = [];

    const scoredFindings = new Map<string, { score: number; item: PrioritizedItem }>();
    for (const finding of input.findings) {
      const scoreInput: FindingScoreInput = {
        finding,
        entityContext: input.entityContext,
      };
      const result = scoreFinding(scoreInput, version);
      const correlatedWith = representativeByFinding.get(finding.id) ?? null;
      const assessment = assessmentFromScore(
        result,
        { type: 'finding', id: finding.id },
        finding.verification,
        input.organizationId,
        `pending:${finding.id}`,
        now,
      );
      const item: PrioritizedItem = {
        subjectType: 'finding',
        subjectId: finding.id,
        assessment,
        rank: 0,
        correlatedWith,
      };
      items.push(item);
      scoredFindings.set(finding.id, { score: assessment.score, item });
    }

    for (const chain of input.chains) {
      const members = chain.findingIds
        .map((id) => input.findings.find((f) => f.id === id))
        .filter((f): f is Finding => Boolean(f))
        .filter((f) => !representativeByFinding.has(f.id));
      const result = scoreChain({ chain, findings: members, entityContext: input.entityContext }, version);
      const assessment = assessmentFromScore(
        result,
        { type: 'exposure_chain', id: chain.id },
        chain.verification,
        input.organizationId,
        `pending:${chain.id}`,
        now,
      );
      items.push({
        subjectType: 'exposure_chain',
        subjectId: chain.id,
        assessment,
        rank: 0,
        correlatedWith: null,
      });
    }

    return { items: rankItems(items), correlationGroups, algorithmVersion: version };
  }

  simulateRemediation(request: WhatIfRemediationRequest): WhatIfRemediationResult {
    const remediated = new Set(request.remediatedFindingIds);
    const remediatedChains = new Set(request.remediatedChainIds ?? []);
    const { findings, chains } = request.input;

    const before = this.prioritize({ ...request.input, organizationId: request.organizationId });

    // A chain breaks when enough of its steps are covered by remediated findings,
    // or when the user explicitly simulates breaking the chain.
    const remainingFindings = findings.filter((f) => !remediated.has(f.id));
    const removedFindingIds = new Set(findings.filter((f) => remediated.has(f.id)).map((f) => f.id));

    const remainingChains: ExposureChain[] = [];
    const resolvedChainIds: string[] = [];
    for (const chain of chains) {
      const brokenByFindings = chain.findingIds.length > 0 && chain.findingIds.every((id) => removedFindingIds.has(id));
      if (remediatedChains.has(chain.id) || brokenByFindings) {
        resolvedChainIds.push(chain.id);
      } else {
        remainingChains.push(chain);
      }
    }

    // Findings that are only kept alive through resolved chains lose chain context.
    const liveChainEntityIds = new Set(remainingChains.flatMap((c) => c.nodes.map((n) => n.id)));
    const originalChainEntityIds = new Set(chains.flatMap((c) => c.nodes.map((n) => n.id)));
    const entityContext: PrioritizationInput['entityContext'] = {};
    for (const [id, ctx] of Object.entries(request.input.entityContext)) {
      const inChain = ctx.inExposureChain && originalChainEntityIds.has(id) ? liveChainEntityIds.has(id) : ctx.inExposureChain;
      entityContext[id] = { ...ctx, inExposureChain: inChain };
    }

    const after = this.prioritize({
      ...request.input,
      organizationId: request.organizationId,
      findings: remainingFindings,
      chains: remainingChains,
      entityContext,
    });

    const maxBefore = Math.max(0, ...before.items.map((i) => i.assessment.score));
    const maxAfter = Math.max(0, ...after.items.map((i) => i.assessment.score));
    const afterIds = new Set(after.items.map((i) => `${i.subjectType}:${i.subjectId}`));
    const removedItems = before.items
      .filter((i) => !afterIds.has(`${i.subjectType}:${i.subjectId}`))
      .map((i) => ({ subjectType: i.subjectType, subjectId: i.subjectId, score: i.assessment.score }));

    return { before, after, resolvedChains: resolvedChainIds, remainingChains: remainingChains.map((c) => c.id), maxScoreDelta: maxAfter - maxBefore, removedItems };
  }
}

/**
 * Deterministic rank: higher score first, then representative findings before
 * correlated ones, then lower confidence last, then stable id order.
 */
function rankItems(items: PrioritizedItem[]): PrioritizedItem[] {
  const sorted = [...items].sort((a, b) => {
    if (b.assessment.score !== a.assessment.score) return b.assessment.score - a.assessment.score;
    const repA = a.correlatedWith ? 1 : 0;
    const repB = b.correlatedWith ? 1 : 0;
    if (repA !== repB) return repA - repB;
    if (b.assessment.confidence !== a.assessment.confidence) return b.assessment.confidence - a.assessment.confidence;
    return `${a.subjectType}:${a.subjectId}` < `${b.subjectType}:${b.subjectId}` ? -1 : 1;
  });
  return sorted.map((item, index) => ({ ...item, rank: index + 1 }));
}

export function stableRiskId(prefix: string, input: unknown): string {
  return `${prefix}_${stableHash(input)}`;
}
