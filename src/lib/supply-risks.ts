// Supply chain risks (Phase 22): typosquatting, dependency
// confusion, lockfile drift, missing integrity hashes, unpinned git
// dependencies, and submodule hygiene.
//
// Static checks only. Nothing here fetches a registry at scan time:
// the popular package list is embedded below, and the dependency
// confusion check is a name collision approximation, not proof of a
// real confusion attack (see the comment on that check).

import type { Dependency, PostureIssue } from "./types";
import { parseCargoLock, parseComposerLock, parseGemfileLock, parsePoetryLock } from "./frameworks";

// ---------------------------------------------------------------------------
// Popular packages
// ---------------------------------------------------------------------------
//
// npm names: gitranks.com ranking by dependents, top 100, read
// November 22, 2026 (ranks as of December 4, 2026). PyPI names:
// hugovk/top-pypi-packages, top 100 by downloads in the last 30 days,
// last update December 1, 2026. Two names that look like typosquats
// themselves (httpx2, httpcore2) are left out of the PyPI slice on
// purpose: including them would treat the real httpx and httpcore as
// clean only by accident, and a dep literally named httpx2 is itself
// one edit from httpx, so it is flagged as it should be.
// Supplement: ten more heavy-download packages that sit just outside
// those two top 100 cuts but are classic typosquat targets, taken
// from the wider rankings of the same sources (Linux Foundation and
// Harvard Census II top 500 appendices; hugovk top 200).
//
// The list is a snapshot, not a live feed. It goes stale as rankings
// move; refresh it from the same sources when a scan starts missing
// obvious targets.

export const POPULAR_PACKAGES: string[] = [
  // npm, top 100 by dependents (gitranks, November 22, 2026).
  "typescript",
  "eslint",
  "@types/node",
  "react",
  "prettier",
  "react-dom",
  "@types/react",
  "@types/react-dom",
  "vite",
  "jest",
  "@typescript-eslint/parser",
  "@babel/core",
  "@typescript-eslint/eslint-plugin",
  "axios",
  "eslint-config-prettier",
  "express",
  "webpack",
  "vitest",
  "autoprefixer",
  "eslint-plugin-import",
  "@types/jest",
  "postcss",
  "lodash",
  "husky",
  "mocha",
  "tailwindcss",
  "babel-loader",
  "@babel/preset-env",
  "vue",
  "rimraf",
  "dotenv",
  "eslint-plugin-react",
  "@eslint/js",
  "eslint-plugin-prettier",
  "cross-env",
  "css-loader",
  "@testing-library/react",
  "lint-staged",
  "ts-node",
  "@vitejs/plugin-react",
  "chai",
  "babel-eslint",
  "@testing-library/jest-dom",
  "jsdom",
  "rollup",
  "chalk",
  "babel-core",
  "globals",
  "zod",
  "esbuild",
  "next",
  "clsx",
  "eslint-plugin-react-hooks",
  "sass",
  "webpack-cli",
  "ts-jest",
  "webpack-dev-server",
  "tslib",
  "uuid",
  "typescript-eslint",
  "react-router-dom",
  "@testing-library/user-event",
  "moment",
  "@playwright/test",
  "fs-extra",
  "html-webpack-plugin",
  "gulp",
  "tsx",
  "glob",
  "file-loader",
  "babel-jest",
  "core-js",
  "nodemon",
  "eslint-plugin-vue",
  "lucide-react",
  "@types/lodash",
  "semver",
  "vue-router",
  "grunt",
  "@types/express",
  "@babel/preset-react",
  "jquery",
  "karma",
  "concurrently",
  "style-loader",
  "@vitest/coverage-v8",
  "sass-loader",
  "class-variance-authority",
  "vue-template-compiler",
  "eslint-plugin-jsx-a11y",
  "body-parser",
  "react-scripts",
  "eslint-config-next",
  "babel-preset-es2015",
  "@vitejs/plugin-vue",
  "commander",
  "date-fns",
  "bootstrap",
  "@commitlint/cli",
  // PyPI, top 100 by 30-day downloads (hugovk, December 1, 2026).
  "boto3",
  "packaging",
  "typing-extensions",
  "certifi",
  "idna",
  "urllib3",
  "charset-normalizer",
  "requests",
  "cryptography",
  "pyyaml",
  "pluggy",
  "cffi",
  "python-dateutil",
  "pycparser",
  "pygments",
  "pydantic",
  "pydantic-core",
  "numpy",
  "click",
  "setuptools",
  "anyio",
  "typing-inspection",
  "annotated-types",
  "pytest",
  "h11",
  "iniconfig",
  "botocore",
  "six",
  "attrs",
  "markupsafe",
  "httpx",
  "httpcore",
  "protobuf",
  "python-dotenv",
  "pyjwt",
  "s3transfer",
  "opentelemetry-api",
  "tzdata",
  "starlette",
  "pandas",
  "pillow",
  "jinja2",
  "uvicorn",
  "rpds-py",
  "jsonschema",
  "platformdirs",
  "referencing",
  "jsonschema-specifications",
  "pathspec",
  "filelock",
  "jmespath",
  "markdown-it-py",
  "pip",
  "tomlkit",
  "rich",
  "fsspec",
  "mdurl",
  "annotated-doc",
  "multidict",
  "aiobotocore",
  "yarl",
  "aiohttp",
  "fastapi",
  "websockets",
  "propcache",
  "python-multipart",
  "frozenlist",
  "sniffio",
  "pydantic-settings",
  "aiosignal",
  "aiohappyeyeballs",
  "googleapis-common-protos",
  "tqdm",
  "pyasn1",
  "pytz",
  "truststore",
  "wrapt",
  "ruff",
  "google-auth",
  "lxml",
  "trove-classifiers",
  "jiter",
  "sqlalchemy",
  "scipy",
  "tenacity",
  "hatchling",
  "pyarrow",
  "greenlet",
  "regex",
  "pyparsing",
  "psutil",
  "pyasn1-modules",
  "zipp",
  "openai",
  "watchfiles",
  "grpcio-status",
  "importlib-metadata",
  "grpcio",
  // Supplement: classic typosquat targets just outside the cuts above.
  "flask",
  "django",
  "celery",
  "tensorflow",
  "torch",
  "diff",
  // diff3 is a real, distinct package (an implementation of the
  // diff3 merge algorithm, a dependency of isomorphic-git) that
  // sits one edit from diff, so it is listed here as an exact
  // match exception rather than a finding.
  "diff3",
  "three",
  "debug",
  "async",
  "request",
];

/** Normalise a package name for comparison: lowercase, and collapse
 *  the separators PyPI treats as equal (-, _, .) to a dash. Scoped
 *  npm names keep their scope; only the separators change. */
function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[_ .]+/g, "-");
}

const POPULAR_SET: Set<string> = new Set(POPULAR_PACKAGES.map(normalizeName));

/** Bounded Levenshtein distance. Returns a value over maxDist as
 *  soon as the distance is provably over it, so comparing one dep
 *  against the whole popular list stays cheap. */
function levenshteinBounded(a: string, b: string, maxDist: number): number {
  if (Math.abs(a.length - b.length) > maxDist) return maxDist + 1;
  let prev: number[] = [];
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    const cur: number[] = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > maxDist) return maxDist + 1;
    prev = cur;
  }
  return prev[b.length];
}

/** The closest popular name to a dep, or null when it is not a
 *  plausible typo. Distance 1 counts for names of 4 or more
 *  characters on both sides; distance 2 only for names of 10 or
 *  more on both sides, so short names never trip on a two edit
 *  gap. An exact match is not a typo and never reaches this
 *  function. */
function closestPopular(norm: string): { name: string; dist: number } | null {
  if (norm.length < 4) return null;
  let best: { name: string; dist: number } | null = null;
  for (const popular of POPULAR_SET) {
    if (Math.abs(popular.length - norm.length) > 2) continue;
    const dist = levenshteinBounded(norm, popular, 2);
    if (dist === 1 && popular.length >= 4) return { name: popular, dist };
    if (dist === 2 && norm.length >= 10 && popular.length >= 10 && !best) {
      best = { name: popular, dist };
    }
  }
  return best;
}

/** True when a dependency spec does not come from a registry: a git
 *  URL, a GitHub shorthand, an scp style git address, a direct
 *  http(s) tarball URL, or a local file or link path. */
function isNonRegistrySource(spec: string): boolean {
  const s = spec.trim();
  return (
    s.startsWith("git+") ||
    s.startsWith("github:") ||
    s.startsWith("git://") ||
    s.startsWith("git@") ||
    s.startsWith("file:") ||
    s.startsWith("link:") ||
    /^https?:\/\//.test(s)
  );
}

function isGitSpec(spec: string): boolean {
  const s = spec.trim();
  return s.startsWith("git+") || s.startsWith("github:") || s.startsWith("git://") || s.startsWith("git@");
}

function baseOf(path: string): string {
  return path.split("/").pop() ?? path;
}

function dirOf(path: string): string {
  const idx = path.lastIndexOf("/");
  return idx === -1 ? "" : path.slice(0, idx);
}

function sanitise(s: string): string {
  return s.replace(/[^A-Za-z0-9]/g, "-");
}

function lineOf(content: string, needle: string): number | undefined {
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Semver range check (lockfile drift)
// ---------------------------------------------------------------------------

/** Numeric core of a version, or null when it is not a plain dotted
 *  version. A leading v, prerelease, and build metadata are dropped:
 *  the drift check compares the released numbers only. */
function parseVersion(v: string): number[] | null {
  const core = v.trim().replace(/^v/i, "").split("-")[0].split("+")[0];
  if (!core) return null;
  const parts = core.split(".");
  if (parts.some((p) => !/^\d+$/.test(p))) return null;
  return parts.map(Number);
}

function cmpVersion(a: number[], b: number[]): number {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** True when the locked version satisfies the declared range, false
 *  when it provably does not, null when the range cannot be judged
 *  statically (wildcards, latest, unions, hyphen ranges, aliases,
 *  workspace protocol, non-registry specs). Null means "no finding":
 *  an unjudgeable range is never reported as drift. */
function satisfiesRange(range: string, locked: string): boolean | null {
  const r = range.trim();
  if (
    !r ||
    r === "*" ||
    r.toLowerCase() === "latest" ||
    r.startsWith("workspace:") ||
    r.startsWith("npm:") ||
    isNonRegistrySource(r) ||
    r.includes("||") ||
    r.includes(" - ") ||
    r.includes(",")
  ) {
    return null;
  }
  const lockedV = parseVersion(locked);
  if (!lockedV) return null;
  const m = /^([~^>=<]*)\s*(.+)$/.exec(r);
  if (!m) return null;
  const op = m[1];
  const verPart = m[2].trim();
  // Wildcard parts: 1.x, 1.2.*, 1.*. Only a numeric prefix is judged.
  const wild = /^(\d+)(?:\.(\d+))?\.[x*]$/.exec(verPart);
  if (wild) {
    if (lockedV[0] !== Number(wild[1])) return false;
    if (wild[2] !== undefined && lockedV[1] !== Number(wild[2])) return false;
    return true;
  }
  const base = parseVersion(verPart);
  if (!base) return null;
  const cmp = cmpVersion(lockedV, base);
  if (op === "" || op === "=") {
    // A bare "1" or "1.2" pins only the parts given; "1.2.3" is exact.
    const given = verPart.split(".").length;
    for (let i = 0; i < given; i++) {
      if (lockedV[i] !== base[i]) return false;
    }
    return true;
  }
  if (op === "^") {
    if (cmp < 0) return false;
    if (base[0] > 0) return lockedV[0] === base[0];
    if ((base[1] ?? 0) > 0) return lockedV[0] === 0 && lockedV[1] === base[1];
    return cmp === 0;
  }
  if (op === "~") {
    if (cmp < 0) return false;
    if (lockedV[0] !== base[0]) return false;
    if (base.length > 1 && lockedV[1] !== base[1]) return false;
    return true;
  }
  if (op === ">=") return cmp >= 0;
  if (op === ">") return cmp > 0;
  if (op === "<=") return cmp <= 0;
  if (op === "<") return cmp < 0;
  return null;
}

// ---------------------------------------------------------------------------
// Manifest parsing (raw files, so the checks see the spec as written)
// ---------------------------------------------------------------------------

interface ManifestDep {
  name: string;
  spec: string;
  line?: number;
}

function parsePackageJsonDeps(content: string): ManifestDep[] {
  try {
    const json = JSON.parse(content) as { dependencies?: Record<string, unknown>; devDependencies?: Record<string, unknown> };
    const out: ManifestDep[] = [];
    for (const section of ["dependencies", "devDependencies"] as const) {
      const deps = json[section];
      if (!deps || typeof deps !== "object") continue;
      for (const [name, spec] of Object.entries(deps)) {
        if (typeof spec !== "string") continue;
        out.push({ name, spec, line: lineOf(content, `"${name}":`) });
      }
    }
    return out;
  } catch {
    return [];
  }
}

/** One top level entry of a package-lock.json: v3 packages map, with
 *  the v1 dependencies map as fallback. Nested node_modules entries
 *  are skipped; only the top level install is represented. Returns
 *  null when the lockfile is not parseable JSON, so callers can tell
 *  "unreadable" apart from "empty". */
interface LockEntry {
  name: string;
  version?: string;
  resolved?: string;
  integrity?: string;
  /** npm records this in lock v2/v3 for packages with install
   *  scripts. Lock v1 has no such field. */
  hasInstallScript?: boolean;
}

function parsePackageLockEntries(content: string): LockEntry[] | null {
  try {
    const json = JSON.parse(content) as {
      packages?: Record<string, { version?: string; resolved?: string; integrity?: string; hasInstallScript?: boolean }>;
      dependencies?: Record<string, { version?: string; resolved?: string; integrity?: string }>;
    };
    if (json.packages && typeof json.packages === "object") {
      const out: LockEntry[] = [];
      for (const [key, info] of Object.entries(json.packages)) {
        if (!key.startsWith("node_modules/")) continue;
        const rest = key.slice("node_modules/".length);
        if (rest.includes("node_modules/")) continue;
        out.push({ name: rest, version: info.version, resolved: info.resolved, integrity: info.integrity, hasInstallScript: info.hasInstallScript === true });
      }
      return out;
    }
    const out: LockEntry[] = [];
    for (const [name, info] of Object.entries(json.dependencies ?? {})) {
      out.push({ name, version: info.version, resolved: info.resolved, integrity: info.integrity });
    }
    return out;
  } catch {
    return null;
  }
}

/** Locked versions from a package-lock.json, one list per name (a
 *  name is normally locked once, but the list shape keeps this
 *  uniform with the yarn parser, where one name can resolve to
 *  several versions). Null when it is not parseable JSON. */
function parsePackageLockVersions(content: string): Map<string, string[]> | null {
  const entries = parsePackageLockEntries(content);
  if (entries === null) return null;
  const out = new Map<string, string[]>();
  for (const e of entries) {
    if (!e.version) continue;
    const list = out.get(e.name) ?? [];
    if (!list.includes(e.version)) list.push(e.version);
    out.set(e.name, list);
  }
  return out;
}

/** Build a name to locked versions map from a frameworks.ts lockfile
 *  parser. Names are normalised first when the ecosystem spells a
 *  name differently in the manifest and the lockfile. */
function lockMapFromDeps(deps: Dependency[], normalize?: (name: string) => string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const d of deps) {
    if (!d.version) continue;
    const name = normalize ? normalize(d.name) : d.name;
    const list = out.get(name) ?? [];
    if (!list.includes(d.version)) list.push(d.version);
    out.set(name, list);
  }
  return out;
}

/** PEP 503 normalisation: lowercase, runs of -, _, . collapse to one
 *  dash. Poetry writes lockfile names this way; a manifest may
 *  write Django or typing_extensions for the same package. */
function normalizePyName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

/** Cargo treats - and _ as the same character in a crate name, so
 *  the manifest and the lockfile can spell one crate two ways. */
function normalizeCargoName(name: string): string {
  return name.replace(/_/g, "-");
}

// ---------------------------------------------------------------------------
// Range adapters (lockfile drift, non-npm ecosystems)
// ---------------------------------------------------------------------------
//
// satisfiesRange above speaks npm semver. The other ecosystems use
// the same operators with small differences, so each gets a thin
// adapter that rewrites the one shape that differs and delegates
// the rest. Anything the adapter cannot express falls through to
// satisfiesRange, which returns null (no finding) for multi
// constraint specs, unions, and other shapes it cannot judge.

/** Cargo: a bare version is a caret requirement, not a pin. "1.2"
 *  means ^1.2 (anything below 2.0.0), where the npm bare form
 *  would pin 1.2.x. Prefix it so the shared checker judges it as
 *  a caret range. Every other Cargo shape (^, ~, =, >=, *, 1.*)
 *  already means what npm means. */
function satisfiesCargoRange(spec: string, locked: string): boolean | null {
  const s = spec.trim();
  if (/^\d/.test(s)) return satisfiesRange(`^${s}`, locked);
  return satisfiesRange(s, locked);
}

/** Ruby pessimistic operator: ~> bumps the second to last
 *  specified segment, so ~> 7.1.0 allows below 7.2.0, ~> 7.1
 *  allows below 8.0.0, and ~> 7 allows below 8.0.0. npm ~ matches
 *  only the three part form, so the two part form is rewritten to
 *  a caret (or to ~0 when the major is 0, where a caret would cap
 *  at the next minor instead of the next major). */
function satisfiesRubyRange(spec: string, locked: string): boolean | null {
  const s = spec.trim();
  const m = /^~>\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$/.exec(s);
  if (m) {
    const major = Number(m[1]);
    if (m[3] !== undefined) return satisfiesRange(`~${m[1]}.${m[2]}.${m[3]}`, locked);
    if (m[2] !== undefined) return satisfiesRange(major > 0 ? `^${m[1]}.${m[2]}` : `~${m[1]}`, locked);
    return satisfiesRange(`~${m[1]}`, locked);
  }
  return satisfiesRange(s, locked);
}

/** Composer: ~ differs from npm ~ on two part specs. ~1.2 means
 *  below 2.0.0 (like a caret), while ~1.2.3 means below 1.3.0
 *  (like npm ~). The two part form is rewritten, with the same 0.x
 *  guard as the Ruby adapter. */
function satisfiesComposerRange(spec: string, locked: string): boolean | null {
  const s = spec.trim();
  const m = /^~\s*(\d+)\.(\d+)\s*$/.exec(s);
  if (m) {
    const major = Number(m[1]);
    return satisfiesRange(major > 0 ? `^${m[1]}.${m[2]}` : `~${m[1]}`, locked);
  }
  return satisfiesRange(s, locked);
}

/** Poetry: ^ and ~ already mean what npm means, and == is the
 *  exact pin, which npm spells with a single =. */
function satisfiesPoetryRange(spec: string, locked: string): boolean | null {
  const s = spec.trim();
  if (s.startsWith("==")) return satisfiesRange(`=${s.slice(2).trim()}`, locked);
  return satisfiesRange(s, locked);
}

// ---------------------------------------------------------------------------
// Drift manifest parsers (name, declared spec, line)
// ---------------------------------------------------------------------------

interface DriftDep {
  name: string;
  /** Declared range, or null when the manifest states no version
   *  (a path or git dep, a Poetry inline table without version).
   *  A null spec still gets the missing from lockfile check; only
   *  the range check is skipped. */
  spec: string | null;
  line?: number;
}

/** Cargo.toml dependency sections: [dependencies] plus
 *  [dev-dependencies], [build-dependencies],
 *  [workspace.dependencies], and target specific
 *  [target.'cfg(...)'.dependencies], all the same `name = "spec"`
 *  or `name = { version = "spec", ... }` form. A dep with no
 *  version key (path, git, workspace inherited) yields a null
 *  spec. Line based, mirroring parseCargoToml in frameworks.ts. */
function parseCargoTomlDeps(content: string): DriftDep[] {
  const out: DriftDep[] = [];
  const lines = content.split("\n");
  let section = "";
  lines.forEach((line, idx) => {
    const header = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
    if (header) {
      section = header[1].trim();
      return;
    }
    if (!section.endsWith("dependencies")) return;
    const m = /^\s*([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{([^}]*)\})/.exec(line);
    if (!m) return;
    let spec: string | null = null;
    if (m[2] !== undefined) spec = m[2];
    else if (m[3] !== undefined) spec = /version\s*=\s*"([^"]+)"/.exec(m[3])?.[1] ?? null;
    out.push({ name: m[1], spec, line: idx + 1 });
  });
  return out;
}

/** Gemfile: `gem 'rails', '~> 7.1.0'`, with the version optional.
 *  A second quoted argument that is not a version (an options
 *  hash such as git:) leaves the spec null. */
function parseGemfileDeps(content: string): DriftDep[] {
  const out: DriftDep[] = [];
  content.split("\n").forEach((line, idx) => {
    const m = /^\s*gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?/.exec(line);
    if (!m) return;
    out.push({ name: m[1], spec: m[2] ?? null, line: idx + 1 });
  });
  return out;
}

/** composer.json require and require-dev. Platform packages (php,
 *  extensions, libs) are recorded in the lockfile's platform
 *  section, never in packages, so they can never drift and are
 *  skipped here; a real package is always vendor/name. */
function parseComposerJsonDeps(content: string): DriftDep[] {
  try {
    const json = JSON.parse(content) as { require?: Record<string, unknown>; "require-dev"?: Record<string, unknown> };
    const out: DriftDep[] = [];
    for (const section of ["require", "require-dev"] as const) {
      const deps = json[section];
      if (!deps || typeof deps !== "object") continue;
      for (const [name, spec] of Object.entries(deps)) {
        if (
          !name.includes("/") &&
          (name === "php" || name.startsWith("php-") || name.startsWith("ext-") || name.startsWith("lib-") || name.startsWith("composer-"))
        ) {
          continue;
        }
        if (typeof spec !== "string") continue;
        out.push({ name, spec, line: lineOf(content, `"${name}":`) });
      }
    }
    return out;
  } catch {
    return [];
  }
}

/** pyproject.toml Poetry tables: [tool.poetry.dependencies] and
 *  [tool.poetry.group.*.dependencies], `name = "^5.0"` or
 *  `name = { version = "5.3.0" }`. The `python` entry is the
 *  interpreter, not a package. PEP 621 [project] dependencies are
 *  not read: a Poetry project mirrors them into these tables, and
 *  a project with only [project] dependencies has no Poetry
 *  resolver output to drift against. */
function parsePoetryDeps(content: string): DriftDep[] {
  const out: DriftDep[] = [];
  const lines = content.split("\n");
  let section = "";
  lines.forEach((line, idx) => {
    const header = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
    if (header) {
      section = header[1].trim();
      return;
    }
    if (!/^tool\.poetry\.(group\..+\.)?dependencies$/.test(section)) return;
    const m = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(?:"([^"]+)"|\{([^}]*)\})/.exec(line);
    if (!m) return;
    if (m[1].toLowerCase() === "python") return;
    let spec: string | null = null;
    if (m[2] !== undefined) spec = m[2];
    else if (m[3] !== undefined) spec = /version\s*=\s*"([^"]+)"/.exec(m[3])?.[1] ?? null;
    out.push({ name: m[1], spec, line: idx + 1 });
  });
  return out;
}

// ---------------------------------------------------------------------------
// Drift lockfile parsers (name to locked versions, null when the
// file is not that lockfile format at all, so callers fail open)
// ---------------------------------------------------------------------------

/** pnpm-lock.yaml: package keys under packages: and snapshots:
 *  embed the locked version (lodash@4.17.21:, /@types/node@20.0.0:,
 *  lodash@4.17.21(react@19.0.0): for peer suffixed entries).
 *  Importer dep keys are bare names with no @version, so they
 *  never match. A key with no lockfileVersion marker is not a
 *  pnpm lockfile. Non registry version tokens (file:, link:,
 *  git+) are kept as written: the name counts as present, and the
 *  range check fails open on them. */
function parsePnpmLockVersions(content: string): Map<string, string[]> | null {
  if (!/^lockfileVersion:/m.test(content)) return null;
  const out = new Map<string, string[]>();
  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    const keyMatch = /^(?:'([^']+)'|"([^"]+)"|(\S+)):\s*$/.exec(trimmed);
    if (!keyMatch) continue;
    const key = (keyMatch[1] ?? keyMatch[2] ?? keyMatch[3] ?? "").replace(/^\//, "");
    if (!key.includes("@")) continue;
    // Peer suffixes (name@1.2.3(peer@2.0.0)) are not part of the
    // name or the version: strip them before splitting, or the @
    // inside the suffix would be read as the version separator.
    const paren = key.indexOf("(");
    const bareKey = paren !== -1 ? key.slice(0, paren) : key;
    // Aliased entries (foo@npm:bar@1.0.0): the manifest dep is the
    // alias, the locked version is the aliased package's version.
    let name: string;
    let version: string;
    const npmIdx = bareKey.indexOf("@npm:");
    if (npmIdx !== -1) {
      name = bareKey.slice(0, npmIdx);
      version = bareKey.slice(bareKey.lastIndexOf("@") + 1);
    } else {
      const at = bareKey.lastIndexOf("@");
      name = bareKey.slice(0, at);
      version = bareKey.slice(at + 1);
    }
    version = version.replace(/['"]+$/, "");
    if (!name || !version) continue;
    const list = out.get(name) ?? [];
    if (!list.includes(version)) list.push(version);
    out.set(name, list);
  }
  return out;
}

/** yarn.lock, v1 and Berry: entry headers are ranges, not locked
 *  versions ("lodash@^4.17.21":), but the `version` line inside
 *  each entry is the locked version, so the format does yield one.
 *  One name can resolve to several versions under different
 *  ranges; all of them are kept, and the drift check passes when
 *  any of them satisfies the declared range. An entry with no
 *  version line records its range token instead, so a malformed
 *  entry fails open (present, unjudgeable) rather than reporting
 *  the dep missing. Null when no entry header is found at all. */
function parseYarnLockVersions(content: string): Map<string, string[]> | null {
  const out = new Map<string, string[]>();
  // Record one locked value per name, preferring a real version
  // over a bare range token when the same name resolves twice.
  const put = (name: string, value: string) => {
    if (!value) return;
    const list = out.get(name) ?? [];
    if (list.includes(value)) return;
    if (parseVersion(value) !== null) {
      const real = list.filter((v) => parseVersion(v) !== null);
      real.push(value);
      out.set(name, real);
    } else if (!list.some((v) => parseVersion(v) !== null)) {
      list.push(value);
      out.set(name, list);
    }
  };
  let currentName: string | null = null;
  let currentRange: string | null = null;
  let sawEntry = false;
  for (const line of content.split("\n")) {
    if (/^\S/.test(line)) {
      // A new top level line closes the previous entry.
      if (currentName !== null) {
        put(currentName, currentRange ?? "");
        currentName = null;
        currentRange = null;
      }
      const header = /^(.+?):\s*$/.exec(line);
      if (!header) continue;
      // Header keys are comma separated and may be quoted:
      // "lodash@^4.17.21", "lodash@~4.17.0":
      const keys = header[1]
        .split(",")
        .map((k) => k.trim().replace(/^["']|["']$/g, ""));
      const key = keys.find((k) => k.includes("@"));
      if (!key) continue;
      const npmIdx = key.indexOf("@npm:");
      let name: string;
      let range: string;
      if (npmIdx !== -1) {
        name = key.slice(0, npmIdx);
        range = key.slice(key.lastIndexOf("@") + 1);
      } else {
        const at = key.lastIndexOf("@");
        name = key.slice(0, at);
        range = key.slice(at + 1);
      }
      if (!name) continue;
      sawEntry = true;
      currentName = name;
      currentRange = range;
    } else {
      if (currentName === null) continue;
      // v1 writes version "4.17.21", Berry writes version: 4.17.21.
      const vm = /^\s+version\s*:?\s*"?([^"\s]+)"?\s*$/.exec(line);
      if (vm) {
        put(currentName, vm[1]);
        currentName = null;
        currentRange = null;
      }
    }
  }
  if (currentName !== null) put(currentName, currentRange ?? "");
  return sawEntry ? out : null;
}

/** Entries in a package-lock.json that were fetched over http(s)
 *  but carry no integrity hash. Workspace roots and file or link
 *  entries have no hash by design and are not counted. */
function lockEntriesMissingIntegrity(content: string): string[] {
  const entries = parsePackageLockEntries(content);
  if (entries === null) return [];
  const missing: string[] = [];
  for (const e of entries) {
    if (!e.resolved || !/^https?:\/\//.test(e.resolved)) continue;
    if (!e.integrity) missing.push(e.name);
  }
  return missing;
}

/** True when any retained package-lock.json has an entry with an
 *  install script. The install-script rule in scanSupplyRisks can
 *  only fire when such an entry exists, so scanHead uses this as
 *  the gate for fetching the previous lockfile: repos without one
 *  pay no extra fetch at all. */
export function lockfileHasInstallScript(files: Map<string, string>): boolean {
  for (const [path, content] of files) {
    if (baseOf(path) !== "package-lock.json") continue;
    const entries = parsePackageLockEntries(content);
    if (entries !== null && entries.some((e) => e.hasInstallScript)) return true;
  }
  return false;
}

/** Direct references (`name @ <url>`) in a requirements.txt or in
 *  the quoted dependency strings of a pyproject.toml. PEP 508 only;
 *  plain version pins carry no source and are not returned. The
 *  optional leading quote covers pyproject dependency strings,
 *  which sit quoted on their own lines. */
function parsePythonDirectRefs(path: string, content: string): ManifestDep[] {
  const out: ManifestDep[] = [];
  const re = /^\s*"?([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)/;
  const lines = content.split("\n");
  lines.forEach((line, idx) => {
    if (baseOf(path) === "requirements.txt" && (line.trim().startsWith("#") || line.trim().startsWith("-"))) return;
    const m = re.exec(line);
    if (!m) return;
    out.push({ name: m[1], spec: m[2].replace(/["',]+$/, ""), line: idx + 1 });
  });
  return out;
}

// ---------------------------------------------------------------------------
// Submodules
// ---------------------------------------------------------------------------

const KNOWN_SUBMODULE_HOSTS = new Set(["github.com", "gitlab.com", "bitbucket.org"]);

interface SubmoduleEntry {
  name: string;
  url?: string;
  line?: number;
  urlLine?: number;
}

function parseGitmodules(content: string): SubmoduleEntry[] {
  const entries: SubmoduleEntry[] = [];
  let current: SubmoduleEntry | null = null;
  const lines = content.split("\n");
  lines.forEach((line, idx) => {
    const header = /^\s*\[submodule\s+"([^"]+)"\s*\]\s*$/.exec(line);
    if (header) {
      current = { name: header[1], line: idx + 1 };
      entries.push(current);
      return;
    }
    if (!current) return;
    const kv = /^\s*([A-Za-z]+)\s*=\s*(.+?)\s*$/.exec(line);
    if (!kv) return;
    if (kv[1] === "url") {
      current.url = kv[2];
      current.urlLine = idx + 1;
    }
  });
  return entries;
}

/** Host of a git URL, or null for a relative URL (which resolves
 *  against the superproject and has no host of its own). */
function hostOf(url: string): string | null {
  const u = url.trim();
  const scp = /^[^@\s]+@([^:/\s]+):/.exec(u);
  if (scp) return scp[1].toLowerCase();
  const withScheme = /^(?:[A-Za-z][A-Za-z0-9+.-]*):\/\/([^/:\s]+)/.exec(u);
  if (withScheme) return withScheme[1].toLowerCase();
  const bare = /^([^/:\s]+\.[^/:\s]+)\//.exec(u);
  if (bare) return bare[1].toLowerCase();
  return null;
}

// ---------------------------------------------------------------------------
// Main scan
// ---------------------------------------------------------------------------

/** Scan supply chain risks across a repo's files and its parsed
 *  dependencies. `files` maps repo relative paths to contents;
 *  `deps` is the parsed dependency list (the same list the OSV
 *  check runs on). `prevLockContent` is the previous
 *  package-lock.json, when the caller has it: depdrift's
 *  install-script rule only fires for packages that are new
 *  relative to that lockfile, because install scripts on
 *  long-established dependencies are already accepted, and a
 *  single lockfile cannot tell new from established. When it is
 *  not supplied, that one rule is skipped; every other rule runs
 *  on the current lockfile alone. One finding per bad dep or
 *  entry, except missing integrity hashes and non-default
 *  registries, which are one finding per lockfile (per host for
 *  registries) naming the count and the first few packages.
 *
 *  Category "supply" is new: it is added to the PostureIssue union
 *  in types.ts at integration time, so this file does not typecheck
 *  until then. */
export function scanSupplyRisks(files: Map<string, string>, deps: Dependency[], prevLockContent?: string | null): PostureIssue[] {
  const findings: PostureIssue[] = [];
  const seen = new Set<string>();
  const push = (issue: PostureIssue) => {
    if (seen.has(issue.id)) return;
    seen.add(issue.id);
    findings.push(issue);
  };

  // --- Typosquatting: a declared dep one edit (two for long names)
  // away from a popular package, in either ecosystem.
  for (const dep of deps) {
    if (dep.ecosystem !== "npm" && dep.ecosystem !== "pypi") continue;
    const norm = normalizeName(dep.name);
    if (POPULAR_SET.has(norm)) continue;
    const hit = closestPopular(norm);
    if (!hit) continue;
    const source = files.get(dep.sourceFile);
    // In a package.json the dep line is `"name":`, which the
    // package's own `"name":` field never matches; elsewhere the
    // bare name is the line to find.
    const needle = dep.sourceFile.endsWith(".json") ? `"${dep.name}":` : dep.name;
    const line = source ? lineOf(source, needle) : undefined;
    push({
      id: `supply-typosquat-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
      title: `Possible typosquat: ${dep.name} looks like ${hit.name}`,
      severity: "high",
      detail: `${dep.name} is ${hit.dist === 1 ? "one edit" : "two edits"} away from the popular package ${hit.name}, which is a common typosquatting shape. Check that this is the package you meant before installing it.`,
      fix: `Remove ${dep.name} if it is not the package you meant, or pin the real ${hit.name} instead.`,
      category: "supply",
      file: dep.sourceFile,
      ...(line !== undefined ? { line } : {}),
    });
  }

  // --- Dependency confusion (static approximation) and unpinned git
  // deps: both read the spec as written in the manifest.
  //
  // Limitation, stated honestly: true dependency confusion needs a
  // registry lookup to confirm the public package exists and the
  // private registry does not shadow it. This check only flags the
  // shape: a dep whose name matches a popular public package while
  // its source is not a registry. A private package that happens to
  // share a name with a public one, fetched from git on purpose, is
  // a false positive, so check the source before acting.
  const manifestDeps: { path: string; dep: ManifestDep }[] = [];
  for (const [path, content] of files) {
    const base = baseOf(path);
    if (base === "package.json") {
      for (const dep of parsePackageJsonDeps(content)) manifestDeps.push({ path, dep });
    } else if (base === "requirements.txt" || base === "pyproject.toml") {
      for (const dep of parsePythonDirectRefs(path, content)) manifestDeps.push({ path, dep });
    }
  }
  for (const { path, dep } of manifestDeps) {
    if (isNonRegistrySource(dep.spec)) {
      if (POPULAR_SET.has(normalizeName(dep.name))) {
        push({
          id: `supply-confusion-${sanitise(path)}-${sanitise(dep.name)}`,
          title: `Possible dependency confusion: ${dep.name} is fetched outside the registry`,
          severity: "high",
          detail: `${dep.name} matches a popular public package name but is declared with a non-registry source (${dep.spec}). If the private source ever stops providing it, the installer may fall back to the public package of the same name. This is a static name check only: confirm the public package exists and the private source is really the one being used.`,
          fix: `Rename the private package so it cannot collide with the public ${dep.name}, or make sure the private registry is the only source that can serve the name.`,
          category: "supply",
          file: path,
          ...(dep.line !== undefined ? { line: dep.line } : {}),
        });
      }
      // Unpinned git dep: a git source whose ref is a branch or tag
      // name, or absent, instead of a full 40 character commit SHA.
      // Tags move too, so a tag ref is flagged the same as a branch.
      if (isGitSpec(dep.spec)) {
        const hashIdx = dep.spec.indexOf("#");
        const ref = hashIdx === -1 ? null : dep.spec.slice(hashIdx + 1);
        if (!ref || !/^[0-9a-f]{40}$/i.test(ref)) {
          push({
            id: `supply-unpinned-git-${sanitise(path)}-${sanitise(dep.name)}`,
            title: `Git dependency ${dep.name} is not pinned to a commit`,
            severity: "medium",
            detail: ref
              ? `${dep.name} is fetched from git at ref "${ref}", which is a branch or tag name, not a full commit SHA. The ref can move, so a later install can pull different code.`
              : `${dep.name} is fetched from git with no ref, so it follows the default branch. A later install can pull different code.`,
            fix: `Pin ${dep.name} to a full 40 character commit SHA instead of a branch or tag.`,
            category: "supply",
            file: path,
            ...(dep.line !== undefined ? { line: dep.line } : {}),
          });
        }
      }
    }
  }

  // --- Lockfile drift: manifest deps missing from the lockfile, or
  // whose declared range the locked version does not satisfy.
  // One pair per (manifest, lockfile) in the same directory: the
  // lockfile next to the manifest is the one that locks it, so a
  // pnpm workspace lockfile at the repo root does not drift-check
  // a nested package.json, and a lockfile with no manifest next
  // to it is not checked at all. Each pair reuses satisfiesRange
  // directly or through a thin adapter for the ecosystem's version
  // semantics (see the adapters above). A lockfile that is not
  // parseable in its own format returns null from its parser and
  // the pair is skipped: an unreadable lockfile is never reported
  // as drift. A dep with no declared version still gets the
  // missing check, only the range check is skipped.
  interface DriftPair {
    manifest: string;
    lock: string;
    parseManifest: (content: string) => DriftDep[];
    parseLock: (content: string) => Map<string, string[]> | null;
    range: (spec: string, locked: string) => boolean | null;
    /** Name normalisation applied on both sides before lookup, for
     *  ecosystems where the manifest and the lockfile spell the
     *  same name differently. Finding copy still uses the name as
     *  written in the manifest. */
    normalize?: (name: string) => string;
    /** False only for package-lock.json: the original finding ids
     *  carry no lockfile component, and that shape is kept
     *  byte-identical. Other pairs add the lockfile name so the
     *  same dep missing from two lockfiles does not collapse into
     *  one id. */
    includeLockInId: boolean;
  }
  const packageJsonDeps = (content: string): DriftDep[] =>
    parsePackageJsonDeps(content).map((d) => ({ name: d.name, spec: d.spec, line: d.line }));
  const DRIFT_PAIRS: DriftPair[] = [
    { manifest: "package.json", lock: "package-lock.json", parseManifest: packageJsonDeps, parseLock: parsePackageLockVersions, range: satisfiesRange, includeLockInId: false },
    { manifest: "package.json", lock: "pnpm-lock.yaml", parseManifest: packageJsonDeps, parseLock: parsePnpmLockVersions, range: satisfiesRange, includeLockInId: true },
    { manifest: "package.json", lock: "yarn.lock", parseManifest: packageJsonDeps, parseLock: parseYarnLockVersions, range: satisfiesRange, includeLockInId: true },
    {
      manifest: "Cargo.toml",
      lock: "Cargo.lock",
      parseManifest: parseCargoTomlDeps,
      parseLock: (c) => (/^\[\[package\]\]/m.test(c) ? lockMapFromDeps(parseCargoLock(c, ""), normalizeCargoName) : null),
      range: satisfiesCargoRange,
      normalize: normalizeCargoName,
      includeLockInId: true,
    },
    {
      manifest: "Gemfile",
      lock: "Gemfile.lock",
      parseManifest: parseGemfileDeps,
      parseLock: (c) => (/^\s*specs:\s*$/m.test(c) ? lockMapFromDeps(parseGemfileLock(c, "")) : null),
      range: satisfiesRubyRange,
      includeLockInId: true,
    },
    {
      manifest: "composer.json",
      lock: "composer.lock",
      parseManifest: parseComposerJsonDeps,
      parseLock: (c) => {
        try {
          JSON.parse(c);
        } catch {
          return null;
        }
        return lockMapFromDeps(parseComposerLock(c, ""));
      },
      range: satisfiesComposerRange,
      includeLockInId: true,
    },
    {
      manifest: "pyproject.toml",
      lock: "poetry.lock",
      parseManifest: parsePoetryDeps,
      parseLock: (c) => (/^\[\[package\]\]/m.test(c) ? lockMapFromDeps(parsePoetryLock(c, ""), normalizePyName) : null),
      range: satisfiesPoetryRange,
      normalize: normalizePyName,
      includeLockInId: true,
    },
  ];
  for (const pair of DRIFT_PAIRS) {
    const manifests = [...files.entries()].filter(([p]) => baseOf(p) === pair.manifest);
    for (const [manifestPath, manifestContent] of manifests) {
      const dir = dirOf(manifestPath);
      const lockPath = dir ? `${dir}/${pair.lock}` : pair.lock;
      const lockContent = files.get(lockPath);
      if (lockContent === undefined) continue;
      const locked = pair.parseLock(lockContent);
      if (locked === null) continue;
      for (const dep of pair.parseManifest(manifestContent)) {
        const key = pair.normalize ? pair.normalize(dep.name) : dep.name;
        const lockedVersions = locked.get(key);
        const lockTag = pair.includeLockInId ? `-${sanitise(pair.lock)}` : "";
        if (lockedVersions === undefined) {
          push({
            id: `supply-drift-missing-${sanitise(manifestPath)}${lockTag}-${sanitise(dep.name)}`,
            title: `Dependency ${dep.name} is missing from the lockfile`,
            severity: "medium",
            detail: `${dep.name} is declared in ${manifestPath} but has no locked version in ${lockPath}, so installs are not reproducible for it.`,
            fix: `Regenerate the lockfile so ${dep.name} is locked, or remove the dependency if it is unused.`,
            category: "supply",
            file: manifestPath,
            ...(dep.line !== undefined ? { line: dep.line } : {}),
          });
          continue;
        }
        if (dep.spec === null) continue;
        // With several locked versions (yarn can resolve one name
        // twice), the dep is clean when any of them satisfies the
        // range, and a mismatch only when every one provably does
        // not. One unjudgeable version fails the whole check open.
        if (lockedVersions.every((v) => pair.range(dep.spec as string, v) === false)) {
          push({
            id: `supply-drift-mismatch-${sanitise(manifestPath)}${lockTag}-${sanitise(dep.name)}`,
            title: `Locked version of ${dep.name} does not match its declared range`,
            severity: "medium",
            detail: `${dep.name} is declared as ${dep.spec} in ${manifestPath} but locked at ${lockedVersions.join(", ")} in ${lockPath}, which does not satisfy the range.`,
            fix: `Regenerate the lockfile so the locked version of ${dep.name} matches its declared range.`,
            category: "supply",
            file: manifestPath,
            ...(dep.line !== undefined ? { line: dep.line } : {}),
          });
        }
      }
    }
  }

  // --- Missing integrity hashes: one finding per lockfile, naming
  // the count and the first few packages, so a lockfile with many
  // unhashed entries does not flood the report.
  for (const [lockPath, lockContent] of files) {
    if (baseOf(lockPath) !== "package-lock.json") continue;
    const missing = lockEntriesMissingIntegrity(lockContent);
    if (missing.length === 0) continue;
    const shown = missing.slice(0, 5).join(", ");
    const line = lineOf(lockContent, `"node_modules/${missing[0]}"`) ?? lineOf(lockContent, `"${missing[0]}"`);
    push({
      id: `supply-missing-integrity-${sanitise(lockPath)}`,
      title: `${missing.length} locked ${missing.length === 1 ? "package has" : "packages have"} no integrity hash`,
      severity: "medium",
      detail: `${missing.length} ${missing.length === 1 ? "entry" : "entries"} in ${lockPath} ${missing.length === 1 ? "has" : "have"} no integrity hash (${shown}${missing.length > 5 ? ", and more" : ""}), so a tampered tarball would not be caught on install.`,
      fix: `Regenerate the lockfile so every entry carries an integrity hash.`,
      category: "supply",
      file: lockPath,
      ...(line !== undefined ? { line } : {}),
    });
  }

  // --- depdrift install-script: a package that is new relative to
  // the previous lockfile and declares an install script. npm
  // records that as hasInstallScript in lock v2/v3; lock v1 has no
  // such field, so the rule cannot run on a v1 lockfile. A version
  // bump of a package that is already locked is not "new": that is
  // depdrift's major-version-jump rule, which is not in scope here.
  // Without a previous lockfile the rule is skipped outright: a
  // single lockfile cannot tell a new package from an established
  // one, and flagging every install script would fire on packages
  // the repo has shipped for years (esbuild, fsevents, and the
  // like). An unparseable previous lockfile also skips the rule
  // rather than treating every package as new.
  if (prevLockContent != null && prevLockContent !== "") {
    const prevEntries = parsePackageLockEntries(prevLockContent);
    if (prevEntries !== null) {
      const prevNames = new Set(prevEntries.map((e) => e.name));
      for (const [lockPath, lockContent] of files) {
        if (baseOf(lockPath) !== "package-lock.json") continue;
        const entries = parsePackageLockEntries(lockContent);
        if (entries === null) continue;
        for (const e of entries) {
          if (!e.hasInstallScript) continue;
          if (prevNames.has(e.name)) continue;
          const line = lineOf(lockContent, `"node_modules/${e.name}"`) ?? lineOf(lockContent, `"${e.name}"`);
          push({
            id: `supply-install-script-${sanitise(lockPath)}-${sanitise(e.name)}`,
            title: `Newly added package ${e.name} runs an install script`,
            severity: "high",
            detail: `${e.name} was added in ${lockPath} and declares an install script, which runs with the installer's permissions on install. A new dependency that runs code at install time is the highest-value lockfile signal after typosquatting.`,
            fix: `Check what ${e.name} runs at install time before keeping it, and prefer a version without an install script when one exists.`,
            category: "supply",
            file: lockPath,
            ...(line !== undefined ? { line } : {}),
          });
        }
      }
    }
  }

  // --- depdrift non-default-registry: a locked package resolved
  // from a host that is not one of the two default registries.
  // One finding per (lockfile, host), naming the count and the
  // first few packages, so a repo on a private registry gets one
  // finding per host instead of one per package. Entries with no
  // resolved URL, or a file or link URL, carry no host and are
  // skipped.
  const DEFAULT_REGISTRY_HOSTS = new Set(["registry.npmjs.org", "registry.yarnpkg.com"]);
  for (const [lockPath, lockContent] of files) {
    if (baseOf(lockPath) !== "package-lock.json") continue;
    const entries = parsePackageLockEntries(lockContent);
    if (entries === null) continue;
    const byHost = new Map<string, string[]>();
    for (const e of entries) {
      if (!e.resolved || !/^https?:\/\//.test(e.resolved)) continue;
      let host: string;
      try {
        host = new URL(e.resolved).host.toLowerCase();
      } catch {
        continue;
      }
      if (DEFAULT_REGISTRY_HOSTS.has(host)) continue;
      const names = byHost.get(host) ?? [];
      names.push(e.name);
      byHost.set(host, names);
    }
    for (const [host, names] of byHost) {
      const shown = names.slice(0, 5).join(", ");
      const line = lineOf(lockContent, `"node_modules/${names[0]}"`) ?? lineOf(lockContent, `"${names[0]}"`);
      push({
        id: `supply-non-default-registry-${sanitise(lockPath)}-${sanitise(host)}`,
        title: `${names.length} locked ${names.length === 1 ? "package resolves" : "packages resolve"} from ${host} instead of a default registry`,
        severity: "medium",
        detail: `${names.length} ${names.length === 1 ? "entry" : "entries"} in ${lockPath} resolve${names.length === 1 ? "s" : ""} from ${host} (${shown}${names.length > 5 ? ", and more" : ""}), not from registry.npmjs.org or registry.yarnpkg.com. A non-default registry is where a dependency confusion or a tampered mirror lands.`,
        fix: `Confirm ${host} is an expected registry for this repo, or move these packages to the default registry.`,
        category: "supply",
        file: lockPath,
        ...(line !== undefined ? { line } : {}),
      });
    }
  }

  // --- Submodules: plain http or git transport, a host outside the
  // usual three, or an entry with no URL. Submodule SHAs are pinned
  // in the index, so nothing here claims they are unpinned.
  for (const [path, content] of files) {
    if (baseOf(path) !== ".gitmodules") continue;
    for (const entry of parseGitmodules(content)) {
      if (!entry.url) {
        push({
          id: `supply-submodule-${sanitise(path)}-${sanitise(entry.name)}-nourl`,
          title: `Submodule ${entry.name} has no URL`,
          severity: "low",
          detail: `The submodule ${entry.name} in ${path} has no URL, so it cannot be checked out.`,
          fix: `Give ${entry.name} a URL, or remove the submodule entry if it is unused.`,
          category: "supply",
          file: path,
          ...(entry.line !== undefined ? { line: entry.line } : {}),
        });
        continue;
      }
      const url = entry.url.trim();
      if (url.startsWith("http://") || url.startsWith("git://")) {
        push({
          id: `supply-submodule-${sanitise(path)}-${sanitise(entry.name)}-http`,
          title: `Submodule ${entry.name} uses plain text transport`,
          severity: "medium",
          detail: `The submodule ${entry.name} in ${path} is fetched over ${url.startsWith("http://") ? "plain http" : "the git protocol"}, so the transfer is readable and alterable in transit.`,
          fix: `Fetch ${entry.name} over https or ssh instead.`,
          category: "supply",
          file: path,
          ...(entry.urlLine !== undefined ? { line: entry.urlLine } : {}),
        });
      }
      const host = hostOf(url);
      if (host && !KNOWN_SUBMODULE_HOSTS.has(host)) {
        push({
          id: `supply-submodule-${sanitise(path)}-${sanitise(entry.name)}-host`,
          title: `Submodule ${entry.name} points at an uncommon host`,
          severity: "low",
          detail: `The submodule ${entry.name} in ${path} points at ${host}, outside the usual hosts (github.com, gitlab.com, bitbucket.org). Check it is the host you expect.`,
          fix: `Confirm ${host} is the intended host for ${entry.name}, or move the submodule to a host you trust.`,
          category: "supply",
          file: path,
          ...(entry.urlLine !== undefined ? { line: entry.urlLine } : {}),
        });
      }
    }
  }

  return findings;
}
