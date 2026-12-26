import { describe, expect, it } from 'vitest';
import { buildRiskBreakdown } from './breakdown.js';
import { scoreAsset, scoreChain, scoreFinding, RISK_ALGORITHM_VERSION } from './score.js';
import type { RiskAssessment } from '../domain/risk.js';
import type { Finding } from '../domain/finding.js';
import { makeFixtureFinding as makeFinding } from './test-fixture.js';

describe('risk breakdown', () => {
  it('reproduces a finding score step by step and keeps confidence out of the total', () => {
    const finding: Pick<Finding, 'id' | 'severity' | 'confidence' | 'verification' | 'affectedEntities' | 'evidenceIds' | 'correlationKey'> = {
      id: 'fnd_1',
      severity: 'critical',
      confidence: 0.9,
      verification: 'verified',
      affectedEntities: [{ kind: 'software_package', id: 'pkg:a@1' }],
      evidenceIds: ['evd_1'],
      correlationKey: null,
    };
    const result = scoreFinding({ finding, entityContext: { 'pkg:a@1': { inExposureChain: true } } });
    expect(result.score).toBe(84); // 70 base + 6 verified + 8 chain
    const assessment: Pick<RiskAssessment, 'subject' | 'score' | 'severity' | 'confidence' | 'factors' | 'algorithmVersion'> = {
      subject: { type: 'finding', id: 'fnd_1' },
      score: result.score,
      severity: result.severity,
      confidence: result.confidence,
      factors: result.factors,
      algorithmVersion: result.algorithmVersion,
    };
    const breakdown = buildRiskBreakdown(assessment);
    expect(breakdown.isHeuristic).toBe(true);
    expect(breakdown.subtotal).toBe(84);
    expect(breakdown.multiplier).toBe(1);
    expect(breakdown.score).toBe(result.score);
    expect(breakdown.note).toContain('not a measured probability of compromise');
    expect(breakdown.note).toContain(RISK_ALGORITHM_VERSION);
    const adds = breakdown.steps.filter((s) => s.operation === 'add');
    expect(adds.map((s) => s.value)).toEqual([70, 6, 8]);
    const confidenceStep = breakdown.steps.find((s) => s.code === 'confidence');
    expect(confidenceStep?.operation).toBe('info');
    expect(confidenceStep?.runningTotal).toBeNull();
  });

  it('applies asset criticality and exposure context multipliers after additive terms', () => {
    const finding: Pick<Finding, 'id' | 'severity' | 'confidence' | 'verification' | 'affectedEntities' | 'evidenceIds' | 'correlationKey'> = {
      id: 'fnd_2',
      severity: 'high',
      confidence: 0.95,
      verification: 'verified',
      affectedEntities: [{ kind: 'software_package', id: 'pkg:a@1' }],
      evidenceIds: [],
      correlationKey: null,
    };
    const result = scoreFinding({
      finding,
      entityContext: { 'pkg:a@1': { assetCriticality: 'high', internetExposed: true } },
    });
    // (52 + 6) * 1.1 * 1.15 = 73.37 -> 73
    expect(result.score).toBe(73);
    const breakdown = buildRiskBreakdown({
      subject: { type: 'finding', id: 'fnd_2' },
      score: result.score,
      severity: result.severity,
      confidence: result.confidence,
      factors: result.factors,
      algorithmVersion: result.algorithmVersion,
    });
    expect(breakdown.subtotal).toBe(58);
    expect(breakdown.multiplier).toBeCloseTo(1.1 * 1.15, 4);
    expect(breakdown.score).toBe(73);
    const multiply = breakdown.steps.filter((s) => s.operation === 'multiply');
    expect(multiply.map((s) => s.code)).toEqual(['asset_criticality', 'exposure_context']);
  });

  it('breaks down asset scores as additive terms only', () => {
    const score = scoreAsset({
      assetId: 'ast_1',
      assetCriticality: 'critical',
      inExposureChain: false,
      findings: [
        { findingId: 'f1', score: 81, confidence: 0.9, correlationKey: 'g1' },
        { findingId: 'f2', score: 40, confidence: 0.8, correlationKey: 'g2' },
        { findingId: 'f3', score: 30, confidence: 0.7, correlationKey: 'g3' },
        { findingId: 'f4', score: 30, confidence: 0.7, correlationKey: 'g4' },
        { findingId: 'f5', score: 31, confidence: 0.7, correlationKey: 'g5' },
      ],
    });
    expect(score.score).toBe(93); // 81 + min(4*3,12)
    const breakdown = buildRiskBreakdown({
      subject: { type: 'asset', id: 'ast_1' },
      score: score.score,
      severity: score.severity,
      confidence: score.confidence,
      factors: score.factors,
      algorithmVersion: score.algorithmVersion,
    });
    expect(breakdown.subtotal).toBe(93);
    expect(breakdown.multiplier).toBeNull();
    const adds = breakdown.steps.filter((s) => s.operation === 'add').map((s) => s.code);
    expect(adds).toEqual(['top_finding', 'asset_breadth']);
    expect(breakdown.steps.some((s) => s.operation === 'multiply')).toBe(false);
  });

  it('breaks down chain scores and matches the stored score', () => {
    const chainResult = scoreChain({
      chain: {
        id: 'chn_1',
        nodes: [
          { kind: 'asset', id: 'ast_1' },
          { kind: 'software_package', id: 'pkg:a@1' },
          { kind: 'software_package', id: 'pkg:b@1' },
        ],
        findingIds: ['f1'],
        verification: 'verified',
        confidence: 0.9,
        evidenceIds: [],
      },
      findings: [{ id: 'f1', severity: 'high', verification: 'verified' }],
      entityContext: {},
    });
    // 52 base + 2 steps * 4 + 6 verified = 66
    expect(chainResult.score).toBe(66);
    const breakdown = buildRiskBreakdown({
      subject: { type: 'exposure_chain', id: 'chn_1' },
      score: chainResult.score,
      severity: chainResult.severity,
      confidence: chainResult.confidence,
      factors: chainResult.factors,
      algorithmVersion: chainResult.algorithmVersion,
    });
    expect(breakdown.subtotal).toBe(66);
    expect(breakdown.score).toBe(66);
    expect(breakdown.steps.filter((s) => s.operation === 'add').map((s) => s.code)).toEqual(['chain_peak_severity', 'chain_path_length', 'verification_adjustment']);
  });

  it('explains a finding with no optional factors', () => {
    const base = makeFinding({ id: 'f3', severity: 'low', verification: 'inferred', confidence: 0.5, affectedEntities: [{ kind: 'identity', id: 'idn_1' }] });
    const result = scoreFinding({ finding: base, entityContext: {} });
    const breakdown = buildRiskBreakdown({
      subject: { type: 'finding', id: 'f3' },
      score: result.score,
      severity: result.severity,
      confidence: result.confidence,
      factors: result.factors,
      algorithmVersion: result.algorithmVersion,
    });
    expect(breakdown.steps.some((s) => s.operation === 'add')).toBe(true);
    expect(breakdown.score).toBe(result.score);
  });
});
