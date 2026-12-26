import { Router } from 'express';
import { RISK_ALGORITHM_VERSION } from '@surface/shared';
import type { Db } from '../db/database.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { listLatestAssessments } from '../core/riskRepository.js';
import { getPriorities } from '../core/riskService.js';
import { listFindings } from '../core/repository.js';
import { listScanRuns } from '../modules/vulntrace-repository.js';

const INACTIVE = "('resolved','false_positive','accepted_risk')";

function scalar(db: Db, sql: string, ...params: Array<string | number>): number {
  const row = db.prepare(sql).get(...params) as { c: number | null } | undefined;
  return Number(row?.c ?? 0);
}

/**
 * Real, persisted metrics for the Overview page. Every number comes from the
 * database for the authenticated organization. Nothing is estimated.
 */
export function overviewRouter(db: Db): Router {
  const router = Router();

  router.get('/overview', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const orgId = auth.organizationId;
    const latestScan = listScanRuns(db, orgId, { limit: 1 })[0] ?? null;
    const latestRisk = getPriorities(db, orgId).items.slice(0, 5);

    const severityRows = db.prepare(`SELECT severity, COUNT(*) AS c FROM findings WHERE organization_id = ? AND status NOT IN ${INACTIVE} GROUP BY severity`).all(orgId) as Array<{
      severity: string;
      c: number;
    }>;
    const severityDistribution: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const row of severityRows) severityDistribution[row.severity] = Number(row.c);

    const riskRows = db
      .prepare(
        `SELECT ra.severity, COUNT(*) AS c FROM risk_assessments ra
         JOIN (SELECT subject_type, subject_id, MAX(rowid) AS max_rowid FROM risk_assessments WHERE organization_id = ? GROUP BY subject_type, subject_id) latest
           ON ra.rowid = latest.max_rowid
         WHERE ra.organization_id = ? AND ra.subject_type = 'finding'
         GROUP BY ra.severity`,
      )
      .all(orgId, orgId) as Array<{ severity: string; c: number }>;
    const riskDistribution: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const row of riskRows) riskDistribution[row.severity] = Number(row.c);

    const assessments = listLatestAssessments(db, orgId);
    const latestAssessmentAt = assessments.reduce<string | null>((max, a) => (max === null || a.calculatedAt > max ? a.calculatedAt : max), null);
    const openFindings = listFindings(db, orgId).filter((f) => !['resolved', 'false_positive', 'accepted_risk'].includes(f.status));
    const openByEngine: Record<string, number> = {};
    const openByVerification: Record<string, number> = {};
    const openByCategory: Record<string, number> = {};
    for (const finding of openFindings) {
      openByEngine[finding.source.engine] = (openByEngine[finding.source.engine] ?? 0) + 1;
      openByVerification[finding.verification] = (openByVerification[finding.verification] ?? 0) + 1;
      openByCategory[finding.category] = (openByCategory[finding.category] ?? 0) + 1;
    }

    res.json({
      organizationId: orgId,
      algorithmVersion: RISK_ALGORITHM_VERSION,
      latestScan,
      metrics: {
        assets: scalar(db, 'SELECT COUNT(*) AS c FROM assets WHERE organization_id = ?', orgId),
        scans: scalar(db, 'SELECT COUNT(*) AS c FROM scan_runs WHERE organization_id = ?', orgId),
        packagesAnalyzed: scalar(db, 'SELECT COUNT(DISTINCT package_id) AS c FROM scan_packages WHERE organization_id = ?', orgId),
        packagesInLatestScan: latestScan ? scalar(db, 'SELECT COUNT(*) AS c FROM scan_packages WHERE organization_id = ? AND scan_run_id = ?', orgId, latestScan.id) : 0,
        vulnerablePackages: scalar(
          db,
          `SELECT COUNT(DISTINCT fe.entity_id) AS c FROM finding_entities fe JOIN findings f ON f.id = fe.finding_id AND f.organization_id = fe.organization_id
           WHERE fe.organization_id = ? AND fe.entity_kind = 'software_package' AND f.status NOT IN ${INACTIVE}`,
          orgId,
        ),
        findingsOpen: scalar(db, `SELECT COUNT(*) AS c FROM findings WHERE organization_id = ? AND status NOT IN ${INACTIVE}`, orgId),
        findingsVerified: scalar(db, `SELECT COUNT(*) AS c FROM findings WHERE organization_id = ? AND status NOT IN ${INACTIVE} AND verification = 'verified'`, orgId),
        findingsInferred: scalar(db, `SELECT COUNT(*) AS c FROM findings WHERE organization_id = ? AND status NOT IN ${INACTIVE} AND verification = 'inferred'`, orgId),
        usersInAccessModel: scalar(db, 'SELECT COUNT(*) AS c FROM identities WHERE organization_id = ?', orgId),
        rolesInAccessModel: scalar(db, 'SELECT COUNT(*) AS c FROM roles WHERE organization_id = ?', orgId),
        ghostprintObservations: scalar(db, 'SELECT COUNT(*) AS c FROM ghostprint_observations WHERE organization_id = ?', orgId),
        ghostprintDomains: scalar(db, 'SELECT COUNT(DISTINCT domain) AS c FROM ghostprint_observations WHERE organization_id = ?', orgId),
        ghostprintFindingsOpen: scalar(
          db,
          `SELECT COUNT(*) AS c FROM findings WHERE organization_id = ? AND source LIKE '%"engine":"ghostprint"%' AND status NOT IN ${INACTIVE}`,
          orgId,
        ),
        findingsResolved: scalar(db, "SELECT COUNT(*) AS c FROM findings WHERE organization_id = ? AND status = 'resolved'", orgId),
        findingsTotal: scalar(db, 'SELECT COUNT(*) AS c FROM findings WHERE organization_id = ?', orgId),
        chains: scalar(db, "SELECT COUNT(*) AS c FROM exposure_chains WHERE organization_id = ? AND status != 'resolved'", orgId),
        assessments: assessments.length,
      },
      severityDistribution,
      riskDistribution,
      openByEngine,
      openByVerification,
      openByCategory,
      latestAssessmentAt,
      topPriorities: latestRisk,
    });
  });

  return router;
}
