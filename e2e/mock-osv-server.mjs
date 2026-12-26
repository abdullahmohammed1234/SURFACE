/**
 * Mock OSV.dev server for Playwright E2E tests.
 * Mirrors the public OSV API contract for a small set of npm packages.
 * Advisory records are fixed test data; they are not live OSV results.
 */
import http from 'node:http';

const PORT = Number(process.env.MOCK_OSV_PORT ?? 4200);

const RECORDS = {
  'GHSA-35jh-r3h4-6jhm': {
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
    ],
  },
  'GHSA-xvch-5gv4-984h': {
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
  },
  'GHSA-9vvw-cc9w-f27h': {
    id: 'GHSA-9vvw-cc9w-f27h',
    summary: 'Regular Expression Denial of Service in debug',
    details: 'debug before 2.6.9 is vulnerable to ReDoS.',
    aliases: [],
    modified: '2025-01-01T00:00:00Z',
    published: '2017-09-25T00:00:00Z',
    database_specific: {},
    affected: [
      {
        package: { name: 'debug', ecosystem: 'npm' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.6.9' }] }],
      },
    ],
    references: [{ type: 'WEB', url: 'https://example.com/debug' }],
  },
  'GHSA-wm7h-9275-6w88': {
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
  },
};

const MATCHES = {
  'lodash@4.17.20': ['GHSA-35jh-r3h4-6jhm'],
  'minimist@0.2.1': ['GHSA-xvch-5gv4-984h'],
  'debug@2.6.9': ['GHSA-9vvw-cc9w-f27h'],
  'ms@2.0.0': ['GHSA-wm7h-9275-6w88'],
};

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let text = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => {
      text += chunk;
      if (text.length > 1_000_000) reject(new Error('body too large'));
    });
    req.on('end', () => resolve(text));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://127.0.0.1:${PORT}`);
  if (req.method === 'GET' && url.pathname === '/health') {
    send(res, 200, { status: 'ok', service: 'mock-osv' });
    return;
  }
  if (req.method === 'POST' && url.pathname === '/v1/querybatch') {
    try {
      const parsed = JSON.parse(await readBody(req));
      const results = (parsed.queries ?? []).map((q) => {
        const ids = MATCHES[`${q.package?.name}@${q.version}`] ?? [];
        return ids.length > 0 ? { vulns: ids.map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })) } : {};
      });
      send(res, 200, { results });
    } catch {
      send(res, 400, { error: 'invalid request' });
    }
    return;
  }
  const match = /^\/v1\/vulns\/(.+)$/.exec(url.pathname);
  if (req.method === 'GET' && match) {
    const id = decodeURIComponent(match[1]);
    const record = RECORDS[id];
    if (!record) {
      send(res, 404, { error: 'not found' });
      return;
    }
    send(res, 200, record);
    return;
  }
  send(res, 404, { error: 'unexpected request' });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Mock OSV server listening on http://127.0.0.1:${PORT}`);
});
