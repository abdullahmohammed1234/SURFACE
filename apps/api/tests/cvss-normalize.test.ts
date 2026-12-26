import { describe, expect, it } from 'vitest';
import { parseCvssV3Vector, severityFromCvss, severityFromLabel } from '../src/engines/vulntrace/cvss.js';
import { compareSemver, normalizeOsvMatch } from '../src/engines/vulntrace/normalize.js';
import type { OsvVulnRecord } from '../src/engines/vulntrace/osv.js';
import { DEBUG_GHSA, LODASH_GHSA, MINIMIST_GHSA } from './fixtures.js';

describe('CVSS v3 calculator', () => {
  it('computes known base scores from vectors', () => {
    expect(parseCvssV3Vector('CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H')?.baseScore).toBe(7.2);
    expect(parseCvssV3Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')?.baseScore).toBe(9.8);
    expect(parseCvssV3Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L')?.baseScore).toBe(5.3);
    expect(parseCvssV3Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')?.baseScore).toBe(6.1);
    expect(parseCvssV3Vector('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')?.baseScore).toBe(0);
    expect(parseCvssV3Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')?.version).toBe('3.1');
  });

  it('rejects malformed vectors instead of guessing', () => {
    expect(parseCvssV3Vector('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeNull();
    expect(parseCvssV3Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull();
    expect(parseCvssV3Vector('nonsense')).toBeNull();
    expect(parseCvssV3Vector('')).toBeNull();
  });

  it('maps scores and labels to SURFACE severities', () => {
    expect(severityFromCvss(9.8)).toBe('critical');
    expect(severityFromCvss(9.0)).toBe('critical');
    expect(severityFromCvss(8.9)).toBe('high');
    expect(severityFromCvss(7.0)).toBe('high');
    expect(severityFromCvss(6.9)).toBe('medium');
    expect(severityFromCvss(4.0)).toBe('medium');
    expect(severityFromCvss(3.9)).toBe('low');
    expect(severityFromCvss(0.1)).toBe('low');
    expect(severityFromCvss(0)).toBe('info');
    expect(severityFromLabel('HIGH')).toBe('high');
    expect(severityFromLabel('moderate')).toBe('medium');
    expect(severityFromLabel('unknown-label')).toBeNull();
    expect(severityFromLabel(5)).toBeNull();
  });
});

describe('OSV record normalization', () => {
  it('normalizes CVSS severity, CVE alias, affected ranges, fixed version and safe references', () => {
    const { vulnerability, remediation } = normalizeOsvMatch(LODASH_GHSA as unknown as OsvVulnRecord, { name: 'lodash', version: '4.17.20' });
    expect(vulnerability.osvId).toBe('GHSA-35jh-r3h4-6jhm');
    expect(vulnerability.cveIds).toEqual(['CVE-2021-23337']);
    expect(vulnerability.severity).toBe('high');
    expect(vulnerability.severitySource).toBe('cvss_v3');
    expect(vulnerability.severityAssumed).toBe(false);
    expect(vulnerability.cvss?.baseScore).toBe(7.2);
    expect(vulnerability.fixedVersion).toBe('4.17.21');
    expect(remediation.summary).toBe('Upgrade lodash to 4.17.21 or later.');
    expect(vulnerability.references.map((r) => r.url)).toEqual([
      'https://github.com/advisories/GHSA-35jh-r3h4-6jhm',
      'https://example.com/writeup',
    ]);
    expect(vulnerability.references.some((r) => r.url.startsWith('javascript:'))).toBe(false);
    expect(vulnerability.sourceUrl).toBe('https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm');
    expect(vulnerability.affectedRanges[0]?.ranges).toEqual(['SEMVER: <4.17.21']);
    expect(vulnerability.publishedAt).toBe('2021-05-06T16:05:51.000Z');
  });

  it('marks missing severity as assumed instead of inventing a rating', () => {
    const { vulnerability } = normalizeOsvMatch(DEBUG_GHSA as unknown as OsvVulnRecord, { name: 'debug', version: '2.6.8' });
    expect(vulnerability.severitySource).toBe('assumed_unknown');
    expect(vulnerability.severityAssumed).toBe(true);
    expect(vulnerability.severity).toBe('medium');
    expect(vulnerability.cvss).toBeNull();
    expect(vulnerability.fixedVersion).toBe('2.6.9');
  });

  it('uses a critical CVSS score and handles a record with no references', () => {
    const { vulnerability } = normalizeOsvMatch(MINIMIST_GHSA as unknown as OsvVulnRecord, { name: 'minimist', version: '0.2.1' });
    expect(vulnerability.severity).toBe('critical');
    expect(vulnerability.cvss?.baseScore).toBe(9.8);
    expect(normalizeOsvMatch({ id: 'OSV-TEST' } as OsvVulnRecord, { name: 'x', version: '1.0.0' }).vulnerability.references).toEqual([]);
  });

  it('returns no fixed version when the installed version is already at or above the fix', () => {
    const { vulnerability, remediation } = normalizeOsvMatch(LODASH_GHSA as unknown as OsvVulnRecord, { name: 'lodash', version: '4.17.21' });
    expect(vulnerability.fixedVersion).toBeNull();
    expect(remediation.fixedVersion).toBeNull();
    expect(remediation.summary).toContain('No fixed version is listed');
  });

  it('handles oversized or malformed fields safely', () => {
    const huge = {
      id: 'OSV-HUGE',
      details: 'x'.repeat(10000),
      aliases: 'not-an-array',
      severity: [{ type: 'CVSS_V3', score: 'bad-vector' }],
      database_specific: { severity: 'LOW' },
      references: [{ url: 'http://insecure.example' }, { url: 'not a url' }, null],
      affected: 'nope',
    } as unknown as OsvVulnRecord;
    const { vulnerability } = normalizeOsvMatch(huge, { name: 'x', version: '1.0.0' });
    expect(vulnerability.details.length).toBeLessThanOrEqual(4001);
    expect(vulnerability.cveIds).toEqual([]);
    expect(vulnerability.severitySource).toBe('database_specific');
    expect(vulnerability.severity).toBe('low');
    expect(vulnerability.references).toEqual([]);
    expect(vulnerability.affectedRanges).toEqual([]);
  });

  it('compares semver values', () => {
    expect(compareSemver('4.17.21', '4.17.20')).toBe(1);
    expect(compareSemver('4.17.20', '4.17.20')).toBe(0);
    expect(compareSemver('4.17.2', '4.17.10')).toBe(-1);
    expect(compareSemver('1.0.0', '1.0.0-beta.1')).toBe(1);
    expect(compareSemver('1.0.0-alpha', '1.0.0-beta')).toBe(-1);
  });
});
