/**
 * Test fixtures: realistic OSV record shapes and npm lockfiles.
 * The OSV records below mirror the public OSV schema. They are test data for a
 * mocked OSV server, not live query results.
 */
import type { OsvFetch } from '../src/engines/vulntrace/osv.js';

export const LODASH_GHSA = {
  id: 'GHSA-35jh-r3h4-6jhm',
  summary: 'Command Injection in lodash',
  details: '`lodash` versions prior to 4.17.21 are vulnerable to Command Injection via the template function.',
  aliases: ['CVE-2021-23337'],
  modified: '2026-10-17T02:55:38.085813876Z',
  published: '2021-05-06T16:05:51Z',
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-77', 'CWE-94'] },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [
    {
      package: { name: 'lodash', ecosystem: 'npm', purl: 'pkg:npm/lodash' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    },
  ],
  references: [
    { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' },
    { type: 'WEB', url: 'https://example.com/writeup' },
    { type: 'WEB', url: 'javascript:alert(1)' },
  ],
};

export const MINIMIST_GHSA = {
  id: 'GHSA-xvch-5gv4-984h',
  summary: 'Prototype Pollution in minimist',
  details: 'minimist before 1.2.6 is vulnerable to prototype pollution via crafted command line arguments.',
  aliases: ['CVE-2021-44906'],
  modified: '2026-01-10T00:00:00Z',
  published: '2021-03-26T00:00:00Z',
  database_specific: { severity: 'CRITICAL' },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [
    {
      package: { name: 'minimist', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.6' }] }],
    },
  ],
  references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-xvch-5gv4-984h' }],
};

export const DEBUG_GHSA = {
  id: 'GHSA-9vvw-cc9w-f27h',
  summary: 'Regular Expression Denial of Service in debug',
  details: 'debug before 2.6.9 is vulnerable to ReDoS.',
  aliases: [],
  modified: '2025-01-01T00:00:00Z',
  published: '2017-09-25T00:00:00Z',
  database_specific: {},
  // No severity array and no database_specific.severity -> must be marked as assumed.
  affected: [
    {
      package: { name: 'debug', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.6.9' }] }],
    },
  ],
  references: [{ type: 'WEB', url: 'https://example.com/debug' }],
};

export const MS_GHSA = {
  id: 'GHSA-wm7h-9275-6w88',
  summary: 'Regular Expression Denial of Service in ms',
  details: 'ms before 2.0.0 is vulnerable to ReDoS.',
  aliases: ['CVE-2015-8315'],
  modified: '2024-01-01T00:00:00Z',
  published: '2015-11-06T00:00:00Z',
  database_specific: { severity: 'MODERATE' },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
  affected: [
    {
      package: { name: 'ms', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }],
    },
  ],
  references: [],
};

export const OSV_RECORDS: Record<string, Record<string, unknown>> = {
  [LODASH_GHSA.id]: LODASH_GHSA,
  [MINIMIST_GHSA.id]: MINIMIST_GHSA,
  [DEBUG_GHSA.id]: DEBUG_GHSA,
  [MS_GHSA.id]: MS_GHSA,
};

/** package name@version -> advisory ids. */
export const OSV_MATCHES: Record<string, string[]> = {
  'lodash@4.17.20': ['GHSA-35jh-r3h4-6jhm'],
  'minimist@0.2.1': ['GHSA-xvch-5gv4-984h'],
  'debug@2.6.9': ['GHSA-9vvw-cc9w-f27h'],
  'ms@2.0.0': ['GHSA-wm7h-9275-6w88'],
};

export interface MockOsvOptions {
  matches?: Record<string, string[]>;
  records?: Record<string, Record<string, unknown>>;
  /** Override individual handlers for error tests. */
  onQueryBatch?: (queries: Array<{ package: { name: string; ecosystem: string }; version: string }>, call: number) => Response | null;
  onRecord?: (id: string) => Response | null;
}

export interface MockOsv {
  fetchImpl: OsvFetch;
  calls: { queryBatch: number; records: string[]; bodies: string[] };
}

/** A deterministic mock of the OSV API for tests. */
export function createMockOsv(options: MockOsvOptions = {}): MockOsv {
  const matches = options.matches ?? OSV_MATCHES;
  const records = options.records ?? OSV_RECORDS;
  const calls: MockOsv['calls'] = { queryBatch: 0, records: [], bodies: [] };

  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith('/v1/querybatch') && (init?.method ?? 'GET') === 'POST') {
      calls.queryBatch += 1;
      const bodyText = typeof init?.body === 'string' ? init.body : '';
      calls.bodies.push(bodyText);
      const parsed = JSON.parse(bodyText) as { queries: Array<{ package: { name: string; ecosystem: string }; version: string }> };
      const override = options.onQueryBatch?.(parsed.queries, calls.queryBatch);
      if (override) return override;
      const results = parsed.queries.map((q) => {
        const ids = matches[`${q.package.name}@${q.version}`] ?? [];
        return ids.length > 0 ? { vulns: ids.map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })) } : {};
      });
      return new Response(JSON.stringify({ results }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    const recordMatch = /\/v1\/vulns\/(.+)$/.exec(url);
    if (recordMatch) {
      const id = decodeURIComponent(recordMatch[1] as string);
      calls.records.push(id);
      const override = options.onRecord?.(id);
      if (override) return override;
      const record = records[id];
      if (!record) return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
      return new Response(JSON.stringify(record), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return new Response(JSON.stringify({ error: 'unexpected url' }), { status: 404 });
  }) as OsvFetch;

  return { fetchImpl, calls };
}

// --------------------------- Manifest fixtures -----------------------------

/** lockfileVersion 3 with direct, hoisted transitive and nested transitive packages. */
export const LOCKFILE_V3 = {
  name: 'acme-storefront',
  version: '1.0.0',
  lockfileVersion: 3,
  requires: true,
  packages: {
    '': {
      name: 'acme-storefront',
      version: '1.0.0',
      dependencies: { lodash: '^4.17.20', express: '^4.18.2' },
    },
    'node_modules/lodash': { version: '4.17.21', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz' },
    'node_modules/express': {
      version: '4.18.2',
      dependencies: { minimist: '0.2.1', debug: '2.6.9' },
    },
    'node_modules/minimist': { version: '0.2.1' },
    'node_modules/express/node_modules/debug': { version: '2.6.9', dependencies: { ms: '2.0.0' } },
    'node_modules/ms': { version: '2.0.0' },
    'node_modules/@types/node': { version: '20.11.0', dev: true },
  },
};

export const LOCKFILE_V3_VULNERABLE = {
  name: 'acme-storefront',
  version: '1.0.0',
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'acme-storefront',
      version: '1.0.0',
      dependencies: { lodash: '^4.17.20', express: '^4.18.2' },
    },
    'node_modules/lodash': { version: '4.17.20' },
    'node_modules/express': { version: '4.18.2', dependencies: { minimist: '0.2.1', debug: '2.6.9' } },
    'node_modules/minimist': { version: '0.2.1' },
    'node_modules/express/node_modules/debug': { version: '2.6.9', dependencies: { ms: '2.0.0' } },
    'node_modules/ms': { version: '2.0.0' },
  },
};

export const LOCKFILE_V2 = {
  name: 'legacy-app',
  version: '2.0.0',
  lockfileVersion: 2,
  packages: {
    '': { name: 'legacy-app', version: '2.0.0', dependencies: { lodash: '4.17.20' } },
    'node_modules/lodash': { version: '4.17.20', dev: false },
  },
  dependencies: {
    lodash: { version: '4.17.20' },
  },
};

export const LOCKFILE_V1 = {
  name: 'ancient-app',
  version: '0.1.0',
  lockfileVersion: 1,
  dependencies: {
    lodash: { version: '4.17.20' },
    express: {
      version: '4.18.2',
      requires: { minimist: '0.2.1', debug: '2.6.9' },
      dependencies: {
        debug: { version: '2.6.9', requires: { ms: '2.0.0' } },
      },
    },
    minimist: { version: '0.2.1' },
    ms: { version: '2.0.0' },
  },
};

export const PACKAGE_JSON_PINNED = {
  name: 'pinned-app',
  version: '1.0.0',
  dependencies: { lodash: '4.17.20', express: '4.18.2' },
  devDependencies: { typescript: '5.4.5' },
};

export const PACKAGE_JSON_MIXED = {
  name: 'mixed-app',
  version: '1.0.0',
  dependencies: { lodash: '^4.17.20', express: '~4.18.2', minimist: '0.2.1' },
};

/** Example lockfile with a package name that is also pinned twice at different versions. */
export const LOCKFILE_V3_DUPLICATE_VERSIONS = {
  name: 'dupe-app',
  lockfileVersion: 3,
  packages: {
    '': { name: 'dupe-app', version: '1.0.0', dependencies: { ms: '2.0.0', debug: '2.6.9' } },
    'node_modules/ms': { version: '2.0.0' },
    'node_modules/debug': { version: '2.6.9', dependencies: { ms: '2.0.0' } },
    'node_modules/debug/node_modules/ms': { version: '2.1.3' },
  },
};
