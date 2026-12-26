import type { ReportAttackPathEntry, ReportDocument, ReportFormat, ReportGenerator, ReportGhostprintSection, ReportSimulationSection } from './contracts.js';

const CLOSED_STATUSES = new Set(['resolved', 'false_positive', 'accepted_risk']);
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;
const RISK_BAND_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;

/** Machine-readable report. Contains every entry the document holds. */
export class JsonReportGenerator implements ReportGenerator {
  readonly format: ReportFormat = 'json';

  generate(document: ReportDocument): string {
    return `${JSON.stringify(document, null, 2)}\n`;
  }
}

/**
 * Markdown report for humans. Every finding shows its verification status,
 * score, confidence, source and evidence ids so claims can be checked.
 * Untrusted text from external records is escaped for Markdown tables.
 */
export class MarkdownReportGenerator implements ReportGenerator {
  readonly format: ReportFormat = 'markdown';

  generate(document: ReportDocument): string {
    const lines: string[] = [];
    const exec = document.executiveSummary;
    lines.push(`# ${escapeInline(document.title)}`);
    lines.push('');
    lines.push(`- Organization: \`${document.organizationId}\``);
    lines.push(`- Generated: ${document.generatedAt}`);
    lines.push(`- Prioritization model: ${document.algorithmVersion ?? 'not recorded'}`);
    if (document.containsSimulatedData) {
      lines.push('- **This report includes simulated demo data.**');
    }
    lines.push('');

    // 1. Executive summary
    lines.push('## Executive summary');
    lines.push('');
    if (exec) {
      lines.push(`- Findings stored: ${exec.totalFindings} (${exec.openFindings} open, ${exec.closedFindings} closed or excluded)`);
      lines.push(`- Verification: ${exec.verifiedFindings} verified fact(s), ${exec.inferredFindings} inferred, ${exec.otherVerificationFindings} other`);
      lines.push(`- Risk distribution (current assessments): ${formatCounts(exec.riskDistribution, RISK_BAND_ORDER)}`);
      lines.push(`- Highest current risk score: ${exec.highestScore === null ? 'none' : `${exec.highestScore} / 100`}`);
      lines.push(`- Assets affected: ${exec.assetsAffected}`);
      lines.push(`- Exposure chains: ${exec.chainCount} stored, ${exec.openChainCount} open`);
      if (Object.keys(exec.engineCounts).length > 0) {
        lines.push(`- Findings by engine: ${Object.entries(exec.engineCounts).sort().map(([engine, count]) => `${engine} ${count}`).join(', ')}`);
      }
    } else {
      lines.push(`- Findings stored: ${document.summary.findingCount}`);
      lines.push(`- Exposure chains stored: ${document.summary.chainCount}`);
    }
    lines.push('');
    lines.push('Risk scores in this report are deterministic priority heuristics on a 0–100 scale. They are **not measured probabilities of compromise**. Severity, confidence, verification and risk priority are separate concepts.');
    lines.push('');

    // 2. Coverage
    lines.push('## Scan and import coverage');
    lines.push('');
    if (!document.coverage || document.coverage.length === 0) {
      lines.push('_No scan or import runs are stored for this organization._');
    } else {
      for (const run of document.coverage) {
        const coverage = run.coverage;
        const coverageText = coverage
          ? coverage.complete === true
            ? 'complete'
            : coverage.complete === false
              ? `incomplete${typeof coverage.note === 'string' ? `: ${escapeInline(coverage.note)}` : ''}`
              : 'reported'
          : 'not reported';
        lines.push(
          `- **${escapeInline(run.engine)}** · ${codeSpan(run.scanId)} · ${run.status} · ${run.sourceFile ? codeSpan(run.sourceFile) : 'no source file'} · ${run.createdAt} · coverage: ${coverageText} · findings: ${run.findingsProduced}`,
        );
        if (run.errors.length > 0) {
          lines.push(`  - Errors (${run.errors.length}): ${run.errors.slice(0, 3).map(escapeInline).join('; ')}`);
        }
        if (run.warnings.length > 0) {
          lines.push(`  - Warnings (${run.warnings.length}): ${run.warnings.slice(0, 3).map(escapeInline).join('; ')}`);
        }
      }
      if (document.coverage.some((run) => run.status !== 'completed')) {
        lines.push('');
        lines.push('> Some runs are not complete. Failed or partial runs are shown here and were **not** treated as clean results.');
      }
    }
    lines.push('');

    // 3. Severity and risk distribution
    lines.push('## Severity and risk distribution');
    lines.push('');
    lines.push(`- Open findings by advisory severity: ${formatCounts(exec?.openBySeverity ?? document.summary.bySeverity, SEVERITY_ORDER)}`);
    lines.push(`- Current findings by risk band: ${formatCounts(exec?.riskDistribution ?? countRiskBands(document), RISK_BAND_ORDER)}`);
    lines.push('');

    // 4. Highest-priority exposures
    lines.push('## Highest-priority exposures');
    lines.push('');
    if (!document.exposurePriorities || document.exposurePriorities.length === 0) {
      lines.push('_No open exposures are ranked in this report._');
    } else {
      lines.push('| Rank | Type | Risk | Advisory severity | Verification | Confidence | Engine | Title |');
      lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
      for (const item of document.exposurePriorities) {
        lines.push(
          `| ${item.rank} | ${item.subjectType} | ${item.score} (${item.riskBand}) | ${item.findingSeverity ?? '—'} | ${item.verification} | ${item.confidence} | ${item.engine ?? '—'} | ${escapeCell(item.title)} |`,
        );
      }
    }
    lines.push('');

    // 5. Affected assets
    lines.push('## Affected assets');
    lines.push('');
    if (!document.assets || document.assets.length === 0) {
      lines.push('_No assets are stored for this organization._');
    } else {
      for (const asset of document.assets) {
        const riskText = asset.score === null ? 'no current assessment' : `score ${asset.score} (${asset.riskBand})`;
        const previous = asset.previousScore !== null && asset.previousScore !== undefined ? `, previous ${asset.previousScore}` : '';
        const context = asset.context
          ? ` · internet exposed: ${asset.context.internetExposed ? 'yes' : 'no'} · privileged: ${asset.context.privileged ? 'yes' : 'no'}${asset.context.businessImpact ? ` · business impact: ${escapeInline(asset.context.businessImpact)}` : ''}`
          : '';
        lines.push(`- **${escapeInline(asset.name)}** (${asset.type}, criticality ${asset.criticality}) — ${riskText}${previous} · open findings: ${asset.openFindings} · engines: ${asset.engines.length > 0 ? asset.engines.join(', ') : 'none'}${context}`);
        for (const finding of asset.findings) {
          lines.push(`  - [${finding.severity}/${finding.verification}] ${escapeInline(finding.title)} (${finding.engine}, ${finding.status})`);
        }
      }
    }
    lines.push('');

    // 6. Findings table (existing)
    lines.push('## Findings');
    lines.push('');
    if (document.findings.length === 0) {
      lines.push('_No findings are stored for this organization._');
      lines.push('');
    } else {
      lines.push('| Score | Risk | Severity | Verification | Confidence | Status | Title | Source | Evidence |');
      lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
      const sorted = [...document.findings].sort((a, b) => (b.assessment?.score ?? -1) - (a.assessment?.score ?? -1));
      for (const entry of sorted) {
        const f = entry.finding;
        lines.push(
          `| ${entry.assessment?.score ?? '—'} | ${entry.assessment?.severity ?? '—'} | ${f.severity} | ${f.verification} | ${f.confidence} | ${f.status} | ${escapeCell(f.title)} | ${escapeCell(`${f.source.engine} / ${f.source.source}`)} | ${f.evidenceIds.length} |`,
        );
      }
      lines.push('');
      lines.push('## Risk explanations');
      lines.push('');
      for (const entry of [...document.findings].sort((a, b) => (b.assessment?.score ?? -1) - (a.assessment?.score ?? -1))) {
        if (!entry.assessment) continue;
        lines.push(`### ${escapeInline(entry.finding.title)}`);
        lines.push('');
        lines.push(`- Finding: ${codeSpan(entry.finding.id)}`);
        lines.push(`- Score: ${entry.assessment.score} / 100 (${entry.assessment.severity}) · model ${entry.assessment.algorithmVersion}`);
        lines.push(`- Confidence: ${entry.assessment.confidence} (separate from score)`);
        lines.push(`- Verification: ${entry.finding.verification}`);
        lines.push(`- Explanation: ${escapeInline(entry.assessment.explanation)}`);
        if (entry.assessment.factors.length > 0) {
          lines.push('- Factors:');
          for (const factor of entry.assessment.factors) {
            lines.push(`  - ${escapeInline(factor.label)} (${factor.kind}, value ${factor.value}): ${escapeInline(factor.explanation)}`);
          }
        }
        lines.push('');
      }
    }

    // 7. Remediation recommendations
    lines.push('## Remediation recommendations');
    lines.push('');
    if (!document.remediation || document.remediation.length === 0) {
      lines.push('_No remediation recommendations are stored for open exposures._');
    } else {
      for (const item of document.remediation) {
        const fixed = item.fixedVersion ? ` Fixed in version ${escapeInline(item.fixedVersion)}.` : '';
        lines.push(`- **${escapeInline(item.title)}** (${item.subjectType} ${codeSpan(item.subjectId)}): ${escapeInline(item.recommendation)}${fixed}`);
      }
    }
    lines.push('');

    // 8. Exposure chains
    lines.push('## Exposure chains');
    lines.push('');
    if (document.chains.length === 0) {
      lines.push('_No exposure chains are stored for this organization._');
    } else {
      for (const entry of document.chains) {
        const chain = entry.chain;
        lines.push(`- **${escapeInline(chain.title)}** — ${chain.verification}, status ${chain.status}, confidence ${chain.confidence}, ${chain.nodes.length} entities, ${chain.findingIds.length} findings${entry.assessment ? `, score ${entry.assessment.score} (${entry.assessment.severity})` : ', no current assessment'}`);
        lines.push(`  - ${escapeInline(chain.description)}`);
      }
    }
    lines.push('');

    // 8b. ATTACKMAP infrastructure model and potential attack paths
    if (document.infrastructure || document.attackPaths) {
      lines.push('## Infrastructure model (ATTACKMAP)');
      lines.push('');
      const infra = document.infrastructure;
      if (!infra) {
        lines.push('_Infrastructure coverage is not available in this report._');
      } else {
        const c = infra.coverage;
        lines.push(`- Imports: ${c.imports}${c.latestImportAt ? ` · latest ${c.latestImportAt} (${c.latestStatus ?? 'unknown'})` : ''}`);
        lines.push(`- Latest import coverage: ${c.complete === null ? 'not reported' : c.complete ? 'complete for the uploaded model' : 'partial or incomplete'}${c.note ? ` — ${escapeInline(c.note)}` : ''}`);
        if (c.fileName) lines.push(`- Latest model file: ${codeSpan(c.fileName)}${c.fileHash ? ` (SHA-256 ${codeSpan(c.fileHash)})` : ''}`);
        if (c.unresolvedReferences.length > 0) lines.push(`- Unresolved references (not invented): ${c.unresolvedReferences.length > 0 ? c.unresolvedReferences.slice(0, 5).map(escapeInline).join('; ') : 'none'}`);
        lines.push(`- Model inventory: ${infra.counts.assets} asset(s), ${infra.counts.services} service(s), ${infra.counts.relationships} imported relationship(s); explicitly internet-exposed: ${infra.counts.internetExposedAssets} asset(s), ${infra.counts.internetExposedServices} service(s)`);
        if (Object.keys(infra.counts.relationshipsByType).length > 0) {
          lines.push(`- Relationships by type: ${Object.entries(infra.counts.relationshipsByType).sort().map(([type, count]) => `${type} ${count}`).join(', ')}`);
        }
        lines.push(`- Path search bounds: depth ${infra.pathSummary.truncated ? 'limit reached (results may be incomplete)' : 'within limits'} · path rules ${codeSpan(infra.pathRulesVersion)}`);
        lines.push('');
        lines.push('### Asset inventory');
        lines.push('');
        if (infra.assets.length === 0) {
          lines.push('_No infrastructure assets are imported for this organization._');
        } else {
          lines.push('| External id | Asset id | Name | Type | Environment | Criticality | Internet exposed | Owner | Model hash |');
          lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
          for (const asset of infra.assets) {
            const exposed = asset.internetExposed === null ? (asset.effectiveInternetExposed ? 'context only' : 'not stated') : asset.internetExposed ? 'stated yes' : 'stated no';
            lines.push(
              `| ${escapeCell(asset.externalId)} | ${codeSpan(asset.assetId)} | ${escapeCell(asset.name)} | ${asset.type} | ${escapeCell(asset.environment ?? '—')} | ${asset.criticality} | ${exposed} | ${escapeCell(asset.owner ?? '—')} | ${asset.sourceHash ? codeSpan(asset.sourceHash.slice(0, 12)) : '—'} |`,
            );
          }
        }
        lines.push('');
        lines.push('### Service inventory');
        lines.push('');
        if (infra.services.length === 0) {
          lines.push('_No infrastructure services are imported for this organization._');
        } else {
          lines.push('| Service id | Name | Type | Host | Port | Protocol | Exposure | Model hash |');
          lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
          for (const service of infra.services) {
            lines.push(
              `| ${codeSpan(service.id)} | ${escapeCell(service.name)} | ${service.serviceType} | ${escapeCell(service.hostAssetName ?? service.hostAssetId)} | ${service.port ?? '—'} | ${service.protocol ?? '—'} | ${service.exposure ?? 'not stated'} | ${service.sourceHash ? codeSpan(service.sourceHash.slice(0, 12)) : '—'} |`,
            );
          }
        }
        lines.push('');
        lines.push(`> ${escapeInline(infra.disclaimer)}`);
      }
      lines.push('');
      if (document.attackPaths) {
        lines.push('### Potential attack paths');
        lines.push('');
        lines.push('Modeled potential paths are **not confirmed security incidents** and do not prove compromise or reachability.');
        lines.push('');
        if (document.attackPaths.length === 0) {
          lines.push('_No potential attack paths are modeled from the stored infrastructure model and linked findings._');
        } else {
          lines.push('| Rank | Risk | Severity | Verification | Path | Type | Entry | Destination | Steps | Findings | Missing conditions |');
          lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
          document.attackPaths.forEach((path, index) => {
            lines.push(
              `| ${index + 1} | ${path.riskScore} (${path.riskBand}) | ${path.severity} | ${path.verification} | ${escapeCell(path.title)} | ${path.pathType} | ${escapeCell(`${path.entry.kind}:${path.entry.label}`)} | ${escapeCell(`${path.destination.kind}:${path.destination.label}`)} | ${path.pathLength} | ${path.supportingFindings.length} | ${path.missingConditions.length} |`,
            );
          });
          lines.push('');
          for (const path of document.attackPaths) {
            lines.push(...renderAttackPath(path));
          }
        }
        lines.push('');
      }
    }

    if (document.simulation) {
      lines.push(...renderSimulation(document.simulation));
      lines.push('');
    }

    // 8c. GHOSTPRINT digital exposure observations and findings
    if (document.ghostprint) {
      lines.push(...renderGhostprint(document.ghostprint));
      lines.push('');
    }

    // 9. Evidence provenance
    lines.push('## Evidence provenance');
    lines.push('');
    if (!document.evidence || document.evidence.length === 0) {
      lines.push('_No evidence records are stored for this organization._');
    } else {
      lines.push('| Evidence | Kind | Source | Record | Verification | Collected | SHA-256 | Title |');
      lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
      for (const ev of document.evidence) {
        const url = ev.sourceUrl ? `[${escapeCell(ev.sourceUrl)}](${ev.sourceUrl})` : '—';
        lines.push(
          `| ${codeSpan(ev.id)} | ${ev.kind} | ${escapeCell(ev.source)} (${ev.engine ?? 'n/a'}) | ${ev.sourceRecordId ? escapeCell(ev.sourceRecordId) : '—'} ${url} | ${ev.verification} | ${ev.collectedAt} | ${codeSpan(`${ev.contentHash.slice(0, 16)}…`)} | ${escapeCell(ev.title)} |`,
        );
      }
    }
    lines.push('');

    // 10. Methodology
    lines.push('## Risk scoring methodology');
    lines.push('');
    lines.push(`- Algorithm version: ${document.methodology?.algorithmVersion ?? document.algorithmVersion ?? 'not recorded'}`);
    lines.push(`- ${escapeInline(document.methodology?.summary ?? 'Deterministic, explainable baseline model. Scores are organisational priorities, not probabilities of compromise.')}`);
    if (document.methodology?.riskBands?.length) {
      lines.push(`- Risk bands: ${document.methodology.riskBands.map((b) => `${b.band} ≥ ${b.min}`).join(', ')}`);
    }
    if (document.methodology?.weights?.length) {
      lines.push('- Weights and multipliers:');
      for (const weight of document.methodology.weights) {
        lines.push(`  - ${escapeInline(weight.label)}: ${escapeInline(weight.value)}`);
      }
    }
    for (const note of document.methodology?.notes ?? []) {
      lines.push(`- ${escapeInline(note)}`);
    }
    lines.push('');

    // 11. Limitations
    lines.push('## Limitations');
    lines.push('');
    for (const limitation of document.limitations) lines.push(`- ${escapeInline(limitation)}`);
    lines.push('');
    return lines.join('\n');
  }
}

function renderAttackPath(path: ReportAttackPathEntry): string[] {
  const lines: string[] = [];
  lines.push(`#### ${escapeInline(path.title)}`);
  lines.push('');
  lines.push(`- Path: ${codeSpan(path.pathId)} · type ${path.pathType} · status ${path.status} · verification ${path.verification} · confidence ${path.confidence}`);
  lines.push(`- Risk priority: ${path.riskScore} / 100 (${path.riskBand}); highest finding severity ${path.severity}. Scores rank remedial priority and are not probabilities of compromise.`);
  lines.push(`- Risk explanation: ${escapeInline(path.riskExplanation)}`);
  lines.push(`- Entry: ${path.entry.kind} ${escapeInline(path.entry.label)} → destination: ${path.destination.kind} ${escapeInline(path.destination.label)} (${path.pathLength} step(s))`);
  if (path.persistedFindingId) lines.push(`- Stored finding: ${codeSpan(path.persistedFindingId)}`);
  lines.push('- Modeled transitions:');
  for (const edge of path.edges) {
    lines.push(
      `  - ${escapeInline(edge.fromLabel)} —[${edge.type}, verification ${edge.verification}, confidence ${edge.confidence}]→ ${escapeInline(edge.toLabel)} · provenance: ${escapeInline(edge.provenance)} · relationship ${codeSpan(edge.relationshipId ?? edge.relationshipKey)}`,
    );
  }
  if (path.supportingFindings.length === 0) {
    lines.push('- Supporting findings: none linked. The path is modeled from relationships only and is labeled incomplete/hypothetical where conditions are missing.');
  } else {
    lines.push('- Supporting findings:');
    for (const f of path.supportingFindings) {
      const advisories = [...f.advisoryIds, ...f.cveIds].join(', ');
      const pkg = f.packageName ? `${f.packageName}@${f.packageVersion ?? 'unknown'}${f.fixedVersion ? ` (fixed ${f.fixedVersion})` : ''}` : null;
      lines.push(
        `  - [${f.engine}/${f.category}] ${escapeInline(f.title)} — severity ${f.severity}, verification ${f.verification}, confidence ${f.confidence}${f.riskScore !== null ? `, existing risk ${f.riskScore} (${f.riskBand})` : ''}${advisories ? ` · advisories: ${escapeInline(advisories)}` : ''}${pkg ? ` · package: ${escapeInline(pkg)}` : ''} · finding ${codeSpan(f.findingId)}`,
      );
    }
  }
  if (path.assumptions.length > 0) {
    lines.push('- Assumptions:');
    for (const assumption of path.assumptions) lines.push(`  - ${escapeInline(assumption)}`);
  }
  lines.push(path.missingConditions.length === 0 ? '- Missing conditions: none identified in the stored data.' : '- Missing conditions:');
  for (const condition of path.missingConditions) lines.push(`  - ${escapeInline(condition)}`);
  if (path.remediation.length > 0) {
    lines.push('- Defensive remediation options (simulation-only until applied by an owner):');
    for (const action of path.remediation) lines.push(`  - ${escapeInline(action.label)} (${action.action}, target ${codeSpan(action.targetId)})`);
  }
  lines.push(`- Evidence records: ${path.evidenceIds.length}`);
  lines.push('');
  return lines;
}

function renderSimulation(sim: ReportSimulationSection): string[] {
  const lines: string[] = [];
  lines.push('## Remediation simulation (what-if, simulated)');
  lines.push('');
  lines.push('> **Simulation only.** The stored infrastructure model, findings, relationships and assessments were not changed.');
  lines.push('');
  lines.push(`- Action: ${sim.action.action} · ${escapeInline(sim.action.label)} · target ${codeSpan(sim.action.targetId)}`);
  lines.push(`- ${escapeInline(sim.action.description)}`);
  lines.push(`- Paths: ${sim.beforeCount} before → ${sim.afterCount} after · ${sim.eliminated.length} eliminated · ${sim.addedCount} added`);
  lines.push(`- ${escapeInline(sim.note)}`);
  if (sim.eliminated.length > 0) {
    lines.push('- Eliminated paths (in the simulation):');
    for (const path of sim.eliminated) lines.push(`  - ${escapeInline(path.title)} (${path.pathType}, score ${path.riskScore}, verification ${path.verification})`);
  }
  if (sim.scoreChanges.length > 0) {
    lines.push('- Score changes (in the simulation):');
    for (const change of sim.scoreChanges) lines.push(`  - ${escapeInline(change.title)}: ${change.beforeScore} → ${change.afterScore} (${change.delta >= 0 ? '+' : ''}${change.delta})`);
  }
  if (sim.remaining.length > 0) {
    lines.push('- Paths remaining after the simulated change:');
    for (const path of sim.remaining) lines.push(`  - ${escapeInline(path.title)} (${path.pathType}, score ${path.riskScore}, verification ${path.verification}, status ${path.status})`);
  }
  if (sim.unresolvedFindings.length > 0) {
    lines.push('- Findings still open after the simulation:');
    for (const f of sim.unresolvedFindings) lines.push(`  - [${f.engine}] ${escapeInline(f.title)} (${f.severity}) — ${escapeInline(f.reason)}`);
  }
  lines.push('- Simulation assumptions:');
  for (const assumption of sim.assumptions) lines.push(`  - ${escapeInline(assumption)}`);
  lines.push('');
  return lines;
}

function renderGhostprint(section: ReportGhostprintSection): string[] {
  const lines: string[] = [];
  lines.push('## Digital exposure (GHOSTPRINT)');
  lines.push('');
  const c = section.coverage;
  lines.push(`- Imports: ${c.imports}${c.latestImportAt ? ` · latest ${c.latestImportAt} (${c.latestStatus ?? 'unknown'})` : ''}`);
  lines.push(`- Latest import coverage: ${c.complete === null ? 'not reported' : c.complete ? 'complete for the uploaded observations' : 'partial or incomplete'}${c.note ? ` — ${escapeInline(c.note)}` : ''}`);
  if (c.mode) {
    const modeLabel = c.mode === 'snapshot' ? 'authoritative snapshot' : c.mode === 'partial' ? 'partial snapshot' : 'incremental observations';
    const scope = c.fullOrganization
      ? 'whole organization'
      : `assessed categories [${(c.categories ?? []).join(', ') || 'none'}] and domains [${(c.domains ?? []).join(', ') || 'none'}]`;
    lines.push(`- Coverage mode: ${modeLabel} (${scope})${typeof c.preservedOutOfScope === 'number' ? `; ${c.preservedOutOfScope} out-of-scope finding(s) kept as unassessed` : ''}`);
  }
  if (c.latestAttemptStatus && c.latestAttemptStatus !== c.latestStatus) {
    lines.push(`- Latest import attempt failed (${c.latestAttemptStatus}); the coverage above reflects the last successful snapshot.`);
  }
  if (typeof section.counts.unassessedFindings === 'number' && section.counts.unassessedFindings > 0) {
    lines.push(`- Unassessed findings kept from earlier imports (category or domain not covered by the latest import): ${section.counts.unassessedFindings}`);
  }
  if (c.fileName) lines.push(`- Latest observation file: ${codeSpan(c.fileName)}${c.fileHash ? ` (SHA-256 ${codeSpan(c.fileHash)})` : ''}${c.referenceDate ? ` · reference date ${c.referenceDate}` : ''}`);
  lines.push(`- Stored observations: ${section.counts.observations} across ${section.counts.domains} domain(s); categories: ${formatCounts(section.counts.byCategory, [])}`);
  lines.push(`- Observation types: ${formatCounts(section.counts.byRecordType, [])}`);
  lines.push(`- Open GHOSTPRINT findings: ${section.counts.findingsOpen}; severity: ${formatCounts(section.counts.findingsBySeverity, SEVERITY_ORDER)}`);
  lines.push(`- Observation confidence (as supplied, before rule defaults): ${formatCounts(section.counts.confidenceDistribution, ['high', 'medium', 'low', 'unspecified'])}`);
  lines.push(`- Auto-resolved historical findings (resolved because a later import assessed their category and domain and no longer contained the observation): ${section.counts.autoResolvedFindings}`);
  lines.push(`- Rules version: ${codeSpan(section.rulesVersion)} · only authorized imported observations were analyzed. No external collection was performed.`);
  if (c.gaps.length > 0) {
    lines.push('- Coverage gaps and unevaluated observations (a gap is not proof of absence):');
    for (const gap of c.gaps.slice(0, 10)) lines.push(`  - ${escapeInline(gap)}`);
  }
  lines.push('');
  lines.push('### Domains');
  lines.push('');
  if (section.domains.length === 0) {
    lines.push('_No domains are stored for this organization._');
  } else {
    lines.push('| Domain | Observations | Open findings | Categories |');
    lines.push('| --- | --- | --- | --- |');
    for (const domain of section.domains) {
      lines.push(`| ${escapeCell(domain.domain)} | ${domain.observations} | ${domain.openFindings} | ${domain.categories.map(escapeCell).join(', ')} |`);
    }
  }
  lines.push('');
  lines.push('### GHOSTPRINT findings');
  lines.push('');
  if (section.findings.length === 0) {
    lines.push('_No GHOSTPRINT findings are stored for this organization._');
  } else {
    lines.push('| Rule | Finding | Severity | Confidence | Verification | Status | Domain | Evidence |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const finding of section.findings) {
      lines.push(
        `| ${finding.ruleCode} | ${escapeCell(finding.title)} | ${finding.severity} | ${finding.confidence} | ${finding.verification} | ${finding.status} | ${escapeCell(finding.domain)} | ${finding.evidenceIds.length} |`,
      );
    }
    lines.push('');
    for (const finding of section.findings) {
      lines.push(`#### ${escapeInline(finding.title)}`);
      lines.push('');
      lines.push(`- Finding: ${codeSpan(finding.findingId)} · rule ${finding.ruleCode} (${escapeInline(finding.ruleName)}) · status ${finding.status}${finding.autoResolved ? ' (auto-resolved historical record)' : ''}`);
      if (finding.autoResolved && finding.staleReason) lines.push(`- Auto-resolution reason: ${escapeInline(finding.staleReason)}`);
      lines.push(`- Severity ${finding.severity} · confidence ${finding.confidence} (separate from severity) · verification ${finding.verification} · observation state ${finding.observationStatus}`);
      lines.push(`- Domain ${escapeInline(finding.domain)} · first observed ${finding.firstObservedAt ?? 'not recorded'} · last observed ${finding.lastObservedAt ?? 'not recorded'}`);
      if (finding.recommendation) lines.push(`- Recommended action: ${escapeInline(finding.recommendation)}`);
      if (finding.limitations.length > 0) {
        lines.push('- Limitations:');
        for (const limitation of finding.limitations) lines.push(`  - ${escapeInline(limitation)}`);
      }
      lines.push(`- Evidence records: ${finding.evidenceIds.length}`);
      lines.push('');
    }
  }
  lines.push('### Stored observations');
  lines.push('');
  if (section.observations.length === 0) {
    lines.push('_No observations are stored for this organization._');
  } else {
    lines.push('| Type | Domain | Observed | Source | Method | Confidence | Description |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const obs of section.observations) {
      lines.push(
        `| ${obs.recordType} | ${escapeCell(obs.domain)} | ${obs.observedAt} | ${escapeCell(obs.source)} | ${obs.collectionMethod} | ${obs.confidence === null ? 'default' : obs.confidence} | ${escapeCell(obs.description)} |`,
      );
    }
    lines.push('');
    for (const obs of section.observations.slice(0, 25)) {
      lines.push(`- ${obs.recordType} on ${escapeInline(obs.domain)} (${obs.observedAt}): ${escapeInline(obs.evidence)} · source ${escapeInline(obs.source)} · finding ${obs.findingId ? codeSpan(obs.findingId) : 'none (not flagged or evidence gap)'}`);
    }
  }
  lines.push('');
  lines.push(`> ${escapeInline(section.disclaimer)}`);
  return lines;
}

function formatCounts(counts: Record<string, number>, order: readonly string[]): string {
  const keys = [...order.filter((k) => (counts[k] ?? 0) > 0 || order.includes(k)), ...Object.keys(counts).filter((k) => !order.includes(k)).sort()];
  const parts = keys.map((k) => `${k} ${counts[k] ?? 0}`);
  return parts.join(' · ');
}

function countRiskBands(document: ReportDocument): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const entry of document.findings) {
    if (!entry.assessment) continue;
    counts[entry.assessment.severity] = (counts[entry.assessment.severity] ?? 0) + 1;
  }
  return counts;
}

function escapeInline(text: string): string {
  return text.replace(/[\r\n]+/g, ' ').replace(/([\\`*_{}[\]()#+\-!|>])/g, '\\$1');
}

function escapeCell(text: string): string {
  return escapeInline(text).replace(/\|/g, '\\|');
}

/** Inline code span: keeps ids and file names readable without Markdown escapes. */
function codeSpan(text: string): string {
  return `\`${text.replace(/[\r\n]+/g, ' ').replace(/`/g, "'")}\``;
}

export function getReportGenerator(format: ReportFormat): ReportGenerator {
  return format === 'markdown' ? new MarkdownReportGenerator() : new JsonReportGenerator();
}

/** Closed or excluded finding statuses that do not contribute to open risk priority. */
export function isClosedFindingStatus(status: string): boolean {
  return CLOSED_STATUSES.has(status);
}
