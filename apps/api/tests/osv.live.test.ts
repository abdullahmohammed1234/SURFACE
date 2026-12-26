import { describe, expect, it } from 'vitest';
import { OsvClient } from '../src/engines/vulntrace/osv.js';
import { normalizeOsvMatch } from '../src/engines/vulntrace/normalize.js';

/**
 * Optional live integration test against the real OSV.dev service.
 * Skipped unless RUN_LIVE_OSV=1 is set, so the normal test suite never depends
 * on network access or on the live OSV database contents.
 *
 * Run: RUN_LIVE_OSV=1 npx vitest run tests/osv.live.test.ts
 */
const live = process.env.RUN_LIVE_OSV === '1';

describe.skipIf(!live)('OSV.dev live integration', () => {
  it('finds real advisories for a well-known vulnerable package version', async () => {
    const client = new OsvClient({ timeoutMs: 15000, retries: 1 });
    const result = await client.query([
      { name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', ecosystem: 'npm' },
      { name: 'left-pad', version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0', ecosystem: 'npm' },
    ]);
    expect(result.stats.failedBatches).toBe(0);
    const lodash = result.outcomes.get('pkg:npm/lodash@4.17.20');
    expect(lodash?.status).toBe('vulnerable');
    expect(lodash?.vulnIds.length).toBeGreaterThan(0);
    expect(result.outcomes.get('pkg:npm/left-pad@1.3.0')?.status).toBe('clean');

    // Normalize one real advisory record.
    const firstId = lodash?.vulnIds[0] as string;
    const record = result.records.get(firstId);
    expect(record).toBeTruthy();
    const { vulnerability, remediation } = normalizeOsvMatch(record as NonNullable<typeof record>, { name: 'lodash', version: '4.17.20' });
    expect(vulnerability.osvId).toBe(firstId);
    expect(['critical', 'high', 'medium', 'low', 'info']).toContain(vulnerability.severity);
    expect(vulnerability.references.every((r) => r.url.startsWith('https://'))).toBe(true);
    expect(remediation.summary.length).toBeGreaterThan(10);
  }, 30000);
});
