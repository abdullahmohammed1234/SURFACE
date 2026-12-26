import { describe, expect, it } from 'vitest';
import {
  buildPurl,
  ManifestError,
  MAX_PACKAGES,
  normalizeVersion,
  parseManifestText,
  SUPPORTED_LOCKFILE_VERSIONS,
} from '../src/engines/vulntrace/lockfile.js';
import {
  LOCKFILE_V1,
  LOCKFILE_V2,
  LOCKFILE_V3,
  LOCKFILE_V3_DUPLICATE_VERSIONS,
  LOCKFILE_V3_VULNERABLE,
  PACKAGE_JSON_MIXED,
  PACKAGE_JSON_PINNED,
} from './fixtures.js';

function parse(filename: string, data: unknown) {
  return parseManifestText(filename, JSON.stringify(data));
}

describe('manifest detection and validation', () => {
  it('rejects invalid JSON and non-object manifests with clear errors', () => {
    expect(() => parseManifestText('package-lock.json', '{not json')).toThrowError(ManifestError);
    try {
      parseManifestText('package-lock.json', '{not json');
    } catch (error) {
      expect((error as ManifestError).code).toBe('INVALID_JSON');
    }
    for (const bad of ['[]', '"text"', 'null', '42']) {
      try {
        parseManifestText('package-lock.json', bad);
        throw new Error('should have thrown');
      } catch (error) {
        expect((error as ManifestError).code).toBe('INVALID_STRUCTURE');
      }
    }
    expect(() => parseManifestText('package-lock.json', '   ')).toThrowError(/empty/i);
  });

  it('rejects unsupported formats and lockfile versions', () => {
    try {
      parse('requirements.txt.json', { hello: 'world' });
      throw new Error('should have thrown');
    } catch (error) {
      expect((error as ManifestError).code).toBe('UNSUPPORTED_MANIFEST');
    }
    try {
      parse('package-lock.json', { lockfileVersion: 4, packages: {} });
      throw new Error('should have thrown');
    } catch (error) {
      expect((error as ManifestError).code).toBe('UNSUPPORTED_LOCKFILE_VERSION');
      expect((error as ManifestError).message).toContain('1, 2, 3');
    }
    expect(SUPPORTED_LOCKFILE_VERSIONS).toEqual([1, 2, 3]);
  });

  it('rejects malformed package structures', () => {
    for (const bad of [null, [], 'x']) {
      try {
        parse('package-lock.json', { lockfileVersion: 3, packages: bad });
        throw new Error('should have thrown');
      } catch (error) {
        expect((error as ManifestError).code).toBe('INVALID_STRUCTURE');
      }
    }
    try {
      parse('package-lock.json', { lockfileVersion: 1, dependencies: ['lodash'] });
      throw new Error('should have thrown');
    } catch (error) {
      expect((error as ManifestError).code).toBe('INVALID_STRUCTURE');
    }
    try {
      parse('package.json', { name: 'x', dependencies: ['lodash'] });
      throw new Error('should have thrown');
    } catch (error) {
      expect((error as ManifestError).code).toBe('INVALID_STRUCTURE');
    }
    expect(() => parse('package-lock.json', { lockfileVersion: 3, packages: {}, dependencies: {} })).not.toThrow();
  });

  it('normalizes exact versions and builds purls', () => {
    expect(normalizeVersion('v4.17.21')).toBe('4.17.21');
    expect(normalizeVersion('=1.2.3')).toBe('1.2.3');
    expect(normalizeVersion('1.2.3-beta.1')).toBe('1.2.3-beta.1');
    expect(normalizeVersion('^1.2.3')).toBeNull();
    expect(normalizeVersion('~1.2.3')).toBeNull();
    expect(normalizeVersion('1.2')).toBeNull();
    expect(normalizeVersion('latest')).toBeNull();
    expect(normalizeVersion(123)).toBeNull();
    expect(buildPurl('lodash', '4.17.20')).toBe('pkg:npm/lodash@4.17.20');
    expect(buildPurl('@types/node', '20.11.0')).toBe('pkg:npm/%40types/node@20.11.0');
  });
});

describe('package-lock v3 parsing', () => {
  it('extracts direct and transitive packages with depth, paths and edges', () => {
    const manifest = parse('package-lock.json', LOCKFILE_V3);
    expect(manifest.format).toBe('package-lock-v3');
    expect(manifest.rootName).toBe('acme-storefront');
    expect(manifest.coverage.complete).toBe(true);
    expect(manifest.coverage.transitiveUnknown).toBe(false);
    expect(manifest.packages.map((p) => `${p.name}@${p.version}`)).toEqual([
      '@types/node@20.11.0',
      'debug@2.6.9',
      'express@4.18.2',
      'lodash@4.17.21',
      'minimist@0.2.1',
      'ms@2.0.0',
    ]);
    const byPurl = new Map(manifest.packages.map((p) => [p.purl, p]));
    expect(byPurl.get('pkg:npm/lodash@4.17.21')?.direct).toBe(true);
    expect(byPurl.get('pkg:npm/lodash@4.17.21')?.depth).toBe(0);
    expect(byPurl.get('pkg:npm/express@4.18.2')?.direct).toBe(true);
    // Hoisted package that is not declared by the root is transitive.
    const minimist = byPurl.get('pkg:npm/minimist@0.2.1');
    expect(minimist?.direct).toBe(false);
    expect(minimist?.path).toEqual(['express', 'minimist']);
    expect(minimist?.depth).toBe(1);
    // Nested package under express.
    const debug = byPurl.get('pkg:npm/debug@2.6.9');
    expect(debug?.direct).toBe(false);
    expect(debug?.path).toEqual(['express', 'debug']);
    expect(debug?.depth).toBe(1);
    const ms = byPurl.get('pkg:npm/ms@2.0.0');
    expect(ms?.path).toEqual(['express', 'debug', 'ms']);
    expect(ms?.depth).toBe(2);

    const edges = manifest.edges.map((e) => `${e.from} -> ${e.to}`).sort();
    expect(edges).toEqual([
      'pkg:npm/debug@2.6.9 -> pkg:npm/ms@2.0.0',
      'pkg:npm/express@4.18.2 -> pkg:npm/debug@2.6.9',
      'pkg:npm/express@4.18.2 -> pkg:npm/minimist@0.2.1',
    ]);
    // @types/node is not reachable from root dependencies and produces a warning.
    expect(manifest.warnings.some((w) => w.includes('@types/node'))).toBe(true);
  });

  it('handles lockfile v3 with vulnerable versions and lockfile v2', () => {
    const v3 = parse('package-lock.json', LOCKFILE_V3_VULNERABLE);
    expect(v3.packages.find((p) => p.name === 'lodash')?.version).toBe('4.17.20');
    const v2 = parse('package-lock.json', LOCKFILE_V2);
    expect(v2.format).toBe('package-lock-v2');
    expect(v2.packages).toHaveLength(1);
    expect(v2.packages[0]?.direct).toBe(true);
  });

  it('keeps duplicate names at different versions as separate packages', () => {
    const manifest = parse('package-lock.json', LOCKFILE_V3_DUPLICATE_VERSIONS);
    const ms = manifest.packages.filter((p) => p.name === 'ms');
    expect(ms.map((p) => p.version).sort()).toEqual(['2.0.0', '2.1.3']);
    expect(ms.find((p) => p.version === '2.0.0')?.direct).toBe(true);
    expect(ms.find((p) => p.version === '2.1.3')?.direct).toBe(false);
    expect(ms.find((p) => p.version === '2.1.3')?.path).toEqual(['debug', 'ms']);
  });

  it('skips entries without exact versions and link entries, with warnings', () => {
    const manifest = parse('package-lock.json', {
      lockfileVersion: 3,
      packages: {
        '': { name: 'app', dependencies: { good: '1.0.0', missing: '1.0.0', linked: '1.0.0' } },
        'node_modules/good': { version: '1.0.0' },
        'node_modules/missing': { resolved: 'https://example.com/missing.tgz' },
        'node_modules/linked': { link: true, resolved: 'packages/linked' },
      },
    });
    expect(manifest.packages.map((p) => p.name)).toEqual(['good']);
    expect(manifest.warnings.some((w) => w.includes('missing'))).toBe(true);
    expect(manifest.warnings.some((w) => w.includes('workspace/link'))).toBe(true);
    expect(manifest.warnings.some((w) => w.includes('"linked"'))).toBe(true);
  });

  it('falls back to top-level packages when the root dependency list is missing', () => {
    const manifest = parse('package-lock.json', {
      lockfileVersion: 3,
      packages: {
        '': { name: 'app' },
        'node_modules/a': { version: '1.0.0' },
        'node_modules/a/node_modules/b': { version: '2.0.0' },
      },
    });
    expect(manifest.packages.find((p) => p.name === 'a')?.direct).toBe(true);
    expect(manifest.packages.find((p) => p.name === 'b')?.direct).toBe(false);
    expect(manifest.warnings.some((w) => w.includes('root has no dependency list'))).toBe(true);
  });

  it('rejects manifests larger than the package limit', () => {
    const packages: Record<string, { version: string }> = {};
    for (let i = 0; i < MAX_PACKAGES + 5; i++) packages[`node_modules/pkg-${i}`] = { version: '1.0.0' };
    try {
      parse('package-lock.json', { lockfileVersion: 3, packages });
      throw new Error('should have thrown');
    } catch (error) {
      expect((error as ManifestError).code).toBe('TOO_MANY_PACKAGES');
    }
  });

  it('parses a large manifest efficiently', () => {
    const packages: Record<string, unknown> = { '': { name: 'big-app', dependencies: {} as Record<string, string> } };
    const rootDeps: Record<string, string> = {};
    for (let i = 0; i < 1500; i++) {
      rootDeps[`pkg-${i}`] = '1.0.0';
      packages[`node_modules/pkg-${i}`] = { version: '1.0.0', dependencies: i > 0 ? { [`pkg-${i - 1}`]: '1.0.0' } : {} };
    }
    (packages[''] as { dependencies: Record<string, string> }).dependencies = rootDeps;
    const started = performance.now();
    const manifest = parse('package-lock.json', { lockfileVersion: 3, packages });
    const elapsed = performance.now() - started;
    expect(manifest.packages).toHaveLength(1500);
    expect(manifest.packages.every((p) => p.direct)).toBe(true);
    expect(manifest.edges.length).toBe(1499);
    expect(elapsed).toBeLessThan(3000);
  });
});

describe('package-lock v1 parsing', () => {
  it('parses the nested dependency tree and resolves requires to the nearest scope', () => {
    const manifest = parse('package-lock.json', LOCKFILE_V1);
    expect(manifest.format).toBe('package-lock-v1');
    const byName = new Map(manifest.packages.map((p) => [`${p.name}@${p.version}`, p]));
    expect(byName.get('lodash@4.17.20')?.direct).toBe(true);
    expect(byName.get('express@4.18.2')?.direct).toBe(true);
    expect(byName.get('minimist@0.2.1')?.direct).toBe(true);
    expect(byName.get('ms@2.0.0')?.direct).toBe(true);
    const debug = byName.get('debug@2.6.9');
    expect(debug?.direct).toBe(false);
    expect(debug?.path).toEqual(['express', 'debug']);
    expect(debug?.depth).toBe(1);
    const edges = manifest.edges.map((e) => `${e.from} -> ${e.to}`).sort();
    expect(edges).toEqual([
      'pkg:npm/debug@2.6.9 -> pkg:npm/ms@2.0.0',
      'pkg:npm/express@4.18.2 -> pkg:npm/debug@2.6.9',
      'pkg:npm/express@4.18.2 -> pkg:npm/minimist@0.2.1',
    ]);
  });

  it('handles an empty v1 lockfile and malformed entries', () => {
    const empty = parse('package-lock.json', { lockfileVersion: 1 });
    expect(empty.packages).toEqual([]);
    expect(empty.warnings.length).toBeGreaterThan(0);
    const messy = parse('package-lock.json', {
      lockfileVersion: 1,
      dependencies: { good: { version: '1.0.0' }, bad: '1.0.0', noversion: {} },
    });
    expect(messy.packages.map((p) => p.name)).toEqual(['good']);
    expect(messy.warnings.some((w) => w.includes('noversion'))).toBe(true);
  });
});

describe('package.json parsing', () => {
  it('extracts pinned direct dependencies and marks coverage complete=false', () => {
    const manifest = parse('package.json', PACKAGE_JSON_PINNED);
    expect(manifest.format).toBe('package-json');
    expect(manifest.packages.map((p) => p.name).sort()).toEqual(['express', 'lodash', 'typescript']);
    expect(manifest.packages.every((p) => p.direct)).toBe(true);
    expect(manifest.coverage.complete).toBe(false);
    expect(manifest.coverage.transitiveUnknown).toBe(true);
    expect(manifest.coverage.exact).toBe(3);
    expect(manifest.coverage.declared).toBe(3);
    expect(manifest.warnings.some((w) => w.includes('transitive'))).toBe(true);
  });

  it('reports skipped ranges honestly and analyzes only exact pins', () => {
    const manifest = parse('package.json', PACKAGE_JSON_MIXED);
    expect(manifest.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['minimist@0.2.1']);
    expect(manifest.coverage.declared).toBe(3);
    expect(manifest.coverage.exact).toBe(1);
    expect(manifest.coverage.skippedRanges).toBe(2);
    expect(manifest.coverage.complete).toBe(false);
    expect(manifest.warnings.some((w) => w.includes('version ranges'))).toBe(true);
    expect(manifest.warnings.some((w) => w.includes('lodash@^4.17.20'))).toBe(true);
  });

  it('says clearly when no dependency has an exact version', () => {
    const manifest = parse('package.json', { name: 'app', dependencies: { lodash: '^4.17.20' } });
    expect(manifest.packages).toEqual([]);
    expect(manifest.coverage.note).toContain('none has an exact version');
    expect(manifest.warnings.some((w) => w.includes('Upload package-lock.json'))).toBe(true);
  });
});
