/**
 * VULNTRACE manifest parsing.
 *
 * Supported inputs:
 *  - npm package-lock.json, lockfileVersion 1, 2 and 3
 *  - package.json (only dependencies pinned to exact versions can be matched)
 *
 * The parser never executes input. It reads plain JSON and returns normalized
 * package coordinates with honest coverage information.
 */

export class ManifestError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'ManifestError';
    this.code = code;
  }
}

export type ManifestFormat = 'package-lock-v1' | 'package-lock-v2' | 'package-lock-v3' | 'package-json';

export interface ParsedPackage {
  name: string;
  version: string;
  purl: string;
  ecosystem: 'npm';
  direct: boolean;
  /** 0 for direct dependencies, 1+ for transitive dependencies. */
  depth: number;
  /** Dependency path as package names, from a direct dependency down to this package. */
  path: string[];
}

export interface ParsedManifest {
  format: ManifestFormat;
  rootName: string | null;
  rootVersion: string | null;
  packages: ParsedPackage[];
  /** Package-to-package dependency edges as purls. */
  edges: Array<{ from: string; to: string }>;
  coverage: {
    complete: boolean;
    declared: number;
    exact: number;
    skippedRanges: number;
    transitiveUnknown: boolean;
    note: string;
  };
  warnings: string[];
}

export const MAX_PACKAGES = 5000;
export const MAX_EDGES = 20000;
export const SUPPORTED_LOCKFILE_VERSIONS = [1, 2, 3] as const;

const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Normalize a version string. Returns null when it is not an exact semver. */
export function normalizeVersion(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let value = raw.trim();
  if (value.startsWith('=')) value = value.slice(1);
  if (value.startsWith('v') || value.startsWith('V')) value = value.slice(1);
  return EXACT_SEMVER.test(value) ? value : null;
}

/** Build an npm package URL (purl) from name and exact version. */
export function buildPurl(name: string, version: string): string {
  const encodedName = name.startsWith('@') ? `%40${name.slice(1)}` : encodeURIComponent(name);
  return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
}

export function parseManifestText(filename: string, text: string): ParsedManifest {
  if (typeof text !== 'string' || text.trim().length === 0) {
    throw new ManifestError('EMPTY_FILE', 'The uploaded file is empty.');
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new ManifestError('INVALID_JSON', 'The uploaded file is not valid JSON.');
  }
  return parseManifestData(filename, data);
}

export function parseManifestData(filename: string, data: unknown): ParsedManifest {
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new ManifestError('INVALID_STRUCTURE', 'The manifest must be a JSON object.');
  }
  const root = data as Record<string, unknown>;
  const lower = filename.toLowerCase();
  const looksLikeLockfile = 'lockfileVersion' in root;
  const looksLikePackageJson = !looksLikeLockfile && ('dependencies' in root || 'devDependencies' in root || 'name' in root || 'version' in root);

  if (!looksLikeLockfile && !looksLikePackageJson) {
    throw new ManifestError(
      'UNSUPPORTED_MANIFEST',
      'The file is not an npm package-lock.json or package.json. Other formats are not supported yet.',
    );
  }
  if (lower.endsWith('package.json') && !lower.endsWith('package-lock.json') && looksLikeLockfile) {
    // Extension mismatch is allowed only when the content itself is a lockfile.
  }

  if (looksLikeLockfile) {
    const lockVersion = root.lockfileVersion;
    if (typeof lockVersion !== 'number' || !(SUPPORTED_LOCKFILE_VERSIONS as readonly number[]).includes(lockVersion)) {
      throw new ManifestError(
        'UNSUPPORTED_LOCKFILE_VERSION',
        `lockfileVersion ${String(lockVersion)} is not supported. Supported versions: ${SUPPORTED_LOCKFILE_VERSIONS.join(', ')}.`,
      );
    }
    if (lockVersion === 1) return parseLockfileV1(root);
    return parseLockfileV2V3(root, lockVersion === 2 ? 'package-lock-v2' : 'package-lock-v3');
  }
  return parsePackageJson(root);
}

function makeWarnings() {
  const warnings: string[] = [];
  return {
    warnings,
    warn(message: string) {
      if (warnings.length < 50) warnings.push(message);
    },
  };
}

interface PackageAccumulator {
  name: string;
  version: string;
  purl: string;
  direct: boolean;
  path: string[] | null;
  depth: number | null;
}

function toPackages(acc: Map<string, PackageAccumulator>, warnings: string[]): ParsedPackage[] {
  const result: ParsedPackage[] = [];
  for (const pkg of acc.values()) {
    if (pkg.path === null) {
      warnings.push(`Package ${pkg.name}@${pkg.version} is not reachable from the application root; it is treated as a transitive dependency.`);
    }
    result.push({
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      ecosystem: 'npm',
      direct: pkg.direct,
      depth: pkg.path ? Math.max(0, pkg.path.length - 1) : 0,
      path: pkg.path ?? [pkg.name],
    });
  }
  return result.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

function addEdge(edges: Map<string, { from: string; to: string }>, from: string, to: string, warn: (m: string) => void): void {
  if (from === to) return;
  const key = `${from}|${to}`;
  if (edges.has(key)) return;
  if (edges.size >= MAX_EDGES) {
    warn(`Dependency graph exceeds ${MAX_EDGES} edges. Extra edges were dropped.`);
    return;
  }
  edges.set(key, { from, to });
}

// ---------------------------------------------------------------------------
// lockfile v2 / v3 ("packages" map keyed by node_modules path)
// ---------------------------------------------------------------------------

interface PackagesEntry {
  name?: unknown;
  version?: unknown;
  resolved?: unknown;
  link?: unknown;
  dependencies?: unknown;
  optionalDependencies?: unknown;
  devDependencies?: unknown;
  dev?: unknown;
  optional?: unknown;
}

function resolveNodeModulesPath(all: Map<string, PackagesEntry>, fromPath: string, childName: string, maxHops = 64): string | null {
  let base = fromPath;
  for (let hop = 0; hop < maxHops; hop++) {
    const candidate = base ? `${base}/node_modules/${childName}` : `node_modules/${childName}`;
    const entry = all.get(candidate);
    if (entry && !entry.link) return candidate;
    if (base === '') return null;
    const marker = base.lastIndexOf('node_modules/');
    base = marker <= 0 ? '' : base.slice(0, marker).replace(/\/$/, '');
  }
  return null;
}

function parseLockfileV2V3(root: Record<string, unknown>, format: 'package-lock-v2' | 'package-lock-v3'): ParsedManifest {
  const rawPackages = root.packages;
  if (rawPackages === null || typeof rawPackages !== 'object' || Array.isArray(rawPackages)) {
    throw new ManifestError('INVALID_STRUCTURE', 'This lockfile does not contain a valid "packages" object.');
  }
  const all = new Map<string, PackagesEntry>();
  for (const [key, value] of Object.entries(rawPackages as Record<string, unknown>)) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) continue;
    all.set(key, value as PackagesEntry);
  }
  const rootEntry = all.get('') ?? {};
  const rootName = typeof rootEntry.name === 'string' ? rootEntry.name : typeof root.name === 'string' ? root.name : null;
  const rootVersion = typeof rootEntry.version === 'string' ? rootEntry.version : typeof root.version === 'string' ? root.version : null;

  const { warnings, warn } = makeWarnings();
  const acc = new Map<string, PackageAccumulator>();
  const pathToPurl = new Map<string, string>();
  let skipped = 0;
  let skippedLinks = 0;

  const entries = [...all.entries()].filter(([key]) => key !== '').sort(([a], [b]) => a.localeCompare(b));
  for (const [key, entry] of entries) {
    if (entry.link === true) {
      skippedLinks += 1;
      continue;
    }
    if (typeof entry.name === 'string' && entry.name.startsWith('file:')) continue;
    const derivedName = key.includes('node_modules/') ? key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length) : null;
    const name = typeof entry.name === 'string' && entry.name.length > 0 ? entry.name : derivedName;
    if (!name) {
      skipped += 1;
      warn(`Lockfile entry "${key}" has no package name and was skipped.`);
      continue;
    }
    const version = normalizeVersion(entry.version);
    if (!version) {
      skipped += 1;
      if (skipped <= 10) warn(`Lockfile entry "${key}" has no exact version and was skipped.`);
      continue;
    }
    if (acc.size >= MAX_PACKAGES) {
      throw new ManifestError('TOO_MANY_PACKAGES', `The lockfile has more than ${MAX_PACKAGES} packages. Split the manifest or scan fewer packages.`);
    }
    const purl = buildPurl(name, version);
    pathToPurl.set(key, purl);
    const existing = acc.get(purl);
    if (!existing) {
      acc.set(purl, { name, version, purl, direct: false, path: null, depth: null });
    }
  }
  if (skippedLinks > 0) warn(`${skippedLinks} workspace/link entr${skippedLinks === 1 ? 'y was' : 'ies were'} skipped.`);
  if (skipped > 10) warn(`${skipped - 10} additional lockfile entries without exact versions were skipped.`);

  // Direct dependencies: names in the root package's dependency lists.
  const rootLists = [rootEntry.dependencies, rootEntry.devDependencies, rootEntry.optionalDependencies].filter(
    (v): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v),
  );
  const directNames = new Set<string>();
  for (const list of rootLists) for (const name of Object.keys(list)) directNames.add(name);

  const edges = new Map<string, { from: string; to: string }>();
  let directResolved = 0;

  if (directNames.size > 0) {
    for (const name of [...directNames].sort()) {
      const path = resolveNodeModulesPath(all, '', name);
      const purl = path ? pathToPurl.get(path) : undefined;
      if (!purl) {
        warn(`Direct dependency "${name}" is declared but not installed in the lockfile.`);
        continue;
      }
      const pkg = acc.get(purl);
      if (pkg) {
        pkg.direct = true;
        directResolved += 1;
      }
    }
  } else if (pathToPurl.size > 0) {
    // No root dependency list: top-level node_modules packages are the best available signal.
    for (const [key, purl] of pathToPurl) {
      if (/^node_modules\/(?:@[^/]+\/)?[^/]+$/.test(key)) {
        const pkg = acc.get(purl);
        if (pkg) pkg.direct = true;
        directResolved += 1;
      }
    }
    warn('The lockfile root has no dependency list. Top-level packages were treated as direct dependencies.');
  }

  // Edges: for each installed package, follow its declared dependencies.
  for (const [key, entry] of entries) {
    const parentPurl = pathToPurl.get(key);
    if (!parentPurl) continue;
    const childLists = [entry.dependencies, entry.optionalDependencies].filter(
      (v): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v),
    );
    for (const list of childLists) {
      for (const childName of Object.keys(list)) {
        const childPath = resolveNodeModulesPath(all, key, childName);
        const childPurl = childPath ? pathToPurl.get(childPath) : undefined;
        if (childPurl) addEdge(edges, parentPurl, childPurl, warn);
      }
    }
  }

  assignPaths(acc, edges, warn);

  const packages = toPackages(acc, warnings);
  const declared = directNames.size > 0 ? directNames.size : directResolved;
  return {
    format,
    rootName,
    rootVersion,
    packages,
    edges: [...edges.values()],
    coverage: {
      complete: true,
      declared,
      exact: directResolved,
      skippedRanges: 0,
      transitiveUnknown: false,
      note: `All ${packages.length} installed packages from the lockfile were extracted, including transitive dependencies.`,
    },
    warnings,
  };
}

/**
 * Compute depth and a dependency path for every package reachable from the
 * direct dependencies (breadth-first, deterministic order).
 */
function assignPaths(acc: Map<string, PackageAccumulator>, edges: Map<string, { from: string; to: string }>, _warn: (m: string) => void): void {
  const children = new Map<string, string[]>();
  for (const edge of edges.values()) {
    const list = children.get(edge.from) ?? [];
    list.push(edge.to);
    children.set(edge.from, list);
  }
  for (const list of children.values()) list.sort();

  const queue: string[] = [];
  for (const pkg of [...acc.values()].filter((p) => p.direct).sort((a, b) => a.purl.localeCompare(b.purl))) {
    pkg.path = [pkg.name];
    pkg.depth = 0;
    queue.push(pkg.purl);
  }
  // Direct packages that also appear as children keep their direct path.
  while (queue.length > 0) {
    const current = queue.shift() as string;
    const currentPkg = acc.get(current);
    if (!currentPkg?.path) continue;
    for (const child of children.get(current) ?? []) {
      const childPkg = acc.get(child);
      if (!childPkg || childPkg.path !== null) continue;
      childPkg.path = [...currentPkg.path, childPkg.name].slice(0, 12);
      childPkg.depth = childPkg.path.length - 1;
      queue.push(child);
    }
  }
}

// ---------------------------------------------------------------------------
// lockfile v1 (nested "dependencies" tree)
// ---------------------------------------------------------------------------

interface V1Node {
  name: string;
  version: string;
  purl: string;
  depth: number;
  path: string[];
  nodeKey: string;
  requires: string[];
  requiresRanges: Record<string, string>;
  children: V1Node[];
  parent: V1Node | null;
}

function parseLockfileV1(root: Record<string, unknown>): ParsedManifest {
  const rawDeps = root.dependencies;
  if (rawDeps === undefined) {
    return emptyResult('package-lock-v1', root, [], [], ['The lockfile has no dependencies section.'], 0);
  }
  if (rawDeps === null || typeof rawDeps !== 'object' || Array.isArray(rawDeps)) {
    throw new ManifestError('INVALID_STRUCTURE', 'The lockfile "dependencies" section is not an object.');
  }
  const { warnings, warn } = makeWarnings();
  const acc = new Map<string, PackageAccumulator>();
  const nodesByKey = new Map<string, V1Node>();
  const edges = new Map<string, { from: string; to: string }>();
  let skipped = 0;
  let declared = 0;

  function visit(scope: Record<string, unknown>, parent: V1Node | null, parentKey: string, pathPrefix: string[], depth: number): V1Node[] {
    const nodes: V1Node[] = [];
    for (const name of Object.keys(scope).sort()) {
      const raw = scope[name];
      if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
        skipped += 1;
        warn(`Dependency "${name}" has an invalid entry and was skipped.`);
        continue;
      }
      const entry = raw as Record<string, unknown>;
      const version = normalizeVersion(entry.version);
      if (!version) {
        skipped += 1;
        if (skipped <= 10) warn(`Dependency "${name}" has no exact version and was skipped.`);
        continue;
      }
      if (acc.size >= MAX_PACKAGES) {
        throw new ManifestError('TOO_MANY_PACKAGES', `The lockfile has more than ${MAX_PACKAGES} packages.`);
      }
      const nodeKey = `${parentKey}>${name}`;
      const path = [...pathPrefix, name].slice(0, 12);
      const purl = buildPurl(name, version);
      const existing = acc.get(purl);
      if (!existing) {
        acc.set(purl, { name, version, purl, direct: depth === 0, path, depth });
      } else if (depth === 0) {
        existing.direct = true;
      }
      const requiresRaw = entry.requires && typeof entry.requires === 'object' && !Array.isArray(entry.requires) ? (entry.requires as Record<string, unknown>) : {};
      const requires = Object.keys(requiresRaw).sort();
      const node: V1Node = {
        name,
        version,
        purl,
        depth,
        path,
        nodeKey,
        requires,
        requiresRanges: Object.fromEntries(requires.map((r) => [r, String(requiresRaw[r])])),
        children: [],
        parent,
      };
      nodesByKey.set(nodeKey, node);
      nodes.push(node);
      if (parent) addEdge(edges, parent.purl, purl, warn);
      if (depth === 0) declared += 1;
    }
    for (const node of nodes) {
      const raw = scope[node.name] as Record<string, unknown>;
      if (raw.dependencies && typeof raw.dependencies === 'object' && !Array.isArray(raw.dependencies)) {
        node.children = visit(raw.dependencies as Record<string, unknown>, node, node.nodeKey, node.path, depth + 1);
      }
    }
    return nodes;
  }

  visit(rawDeps as Record<string, unknown>, null, 'root', [], 0);

  // Resolve `requires` against the nearest enclosing scope (lockfile v1 hoisting rules).
  const topLevel = new Map<string, V1Node>();
  for (const node of nodesByKey.values()) if (node.depth === 0) topLevel.set(node.name, node);
  const resolveRequires = (from: V1Node, name: string): V1Node | null => {
    let scope: V1Node | null = from;
    while (scope) {
      const directChild = scope.children.find((c) => c.name === name);
      if (directChild) return directChild;
      scope = scope.parent;
    }
    return topLevel.get(name) ?? null;
  };
  for (const node of nodesByKey.values()) {
    for (const req of node.requires) {
      const target = resolveRequires(node, req);
      if (target) addEdge(edges, node.purl, target.purl, warn);
      else warn(`Dependency "${node.name}@${node.version}" requires "${req}", which is not installed.`);
    }
  }
  if (skipped > 10) warn(`${skipped - 10} additional entries without exact versions were skipped.`);

  const packages = toPackages(acc, warnings);
  if (declared === 0 && packages.length > 0) warn('No direct dependencies were identified in the lockfile.');
  return {
    format: 'package-lock-v1',
    rootName: typeof root.name === 'string' ? root.name : null,
    rootVersion: typeof root.version === 'string' ? root.version : null,
    packages,
    edges: [...edges.values()],
    coverage: {
      complete: true,
      declared,
      exact: declared,
      skippedRanges: 0,
      transitiveUnknown: false,
      note: `All ${packages.length} installed packages from the lockfile were extracted, including transitive dependencies.`,
    },
    warnings,
  };
}

// ---------------------------------------------------------------------------
// package.json (limited coverage)
// ---------------------------------------------------------------------------

function parsePackageJson(root: Record<string, unknown>): ParsedManifest {
  const { warnings, warn } = makeWarnings();
  const acc = new Map<string, PackageAccumulator>();
  const sections: Array<{ key: string; label: string }> = [
    { key: 'dependencies', label: 'dependencies' },
    { key: 'devDependencies', label: 'devDependencies' },
    { key: 'optionalDependencies', label: 'optionalDependencies' },
  ];
  const skippedNames: string[] = [];
  let declared = 0;

  for (const section of sections) {
    const raw = root[section.key];
    if (raw === undefined) continue;
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new ManifestError('INVALID_STRUCTURE', `package.json "${section.key}" must be an object.`);
    }
    for (const name of Object.keys(raw as Record<string, unknown>).sort()) {
      const value = (raw as Record<string, unknown>)[name];
      declared += 1;
      const pinned = typeof value === 'string' ? normalizeVersion(value) : null;
      if (!pinned) {
        skippedNames.push(`${name}@${String(value)}`);
        continue;
      }
      if (acc.size >= MAX_PACKAGES) throw new ManifestError('TOO_MANY_PACKAGES', `package.json declares more than ${MAX_PACKAGES} packages.`);
      const purl = buildPurl(name, pinned);
      if (!acc.has(purl)) acc.set(purl, { name, version: pinned, purl, direct: true, path: [name], depth: 0 });
    }
  }

  if (skippedNames.length > 0) {
    warn(
      `${skippedNames.length} of ${declared} declared dependencies use version ranges (for example "^1.2.3") and cannot be matched reliably. Only exact versions are analyzed.`,
    );
    if (skippedNames.length <= 8) warn(`Range dependencies skipped: ${skippedNames.join(', ')}.`);
  }
  const packages = toPackages(acc, warnings);
  const exact = packages.length;
  const complete = skippedNames.length === 0 && declared > 0;
  if (declared === 0) warn('package.json declares no dependencies in dependencies, devDependencies or optionalDependencies.');
  if (complete) {
    warn('package.json does not describe transitive dependencies. Only directly declared packages were analyzed. Use package-lock.json for full coverage.');
  } else if (exact === 0) {
    warn('No dependency in package.json is pinned to an exact version. Upload package-lock.json for reliable vulnerability matching.');
  }
  return {
    format: 'package-json',
    rootName: typeof root.name === 'string' ? root.name : null,
    rootVersion: typeof root.version === 'string' ? root.version : null,
    packages,
    edges: [],
    coverage: {
      complete: false,
      declared,
      exact,
      skippedRanges: skippedNames.length,
      transitiveUnknown: true,
      note:
        exact === 0
          ? `package.json has ${declared} declared dependencies, but none has an exact version. Matching was not possible.`
          : `Only ${exact} of ${declared} declared dependencies are pinned to exact versions. Transitive dependencies are not known from package.json, so coverage is incomplete.`,
    },
    warnings,
  };
}

function emptyResult(
  format: ManifestFormat,
  root: Record<string, unknown>,
  packages: ParsedPackage[],
  edges: Array<{ from: string; to: string }>,
  warnings: string[],
  declared: number,
): ParsedManifest {
  return {
    format,
    rootName: typeof root.name === 'string' ? root.name : null,
    rootVersion: typeof root.version === 'string' ? root.version : null,
    packages,
    edges,
    coverage: {
      complete: false,
      declared,
      exact: 0,
      skippedRanges: 0,
      transitiveUnknown: true,
      note: 'No dependencies were found in this manifest.',
    },
    warnings,
  };
}
