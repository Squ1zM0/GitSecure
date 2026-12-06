// Phantom deps + pwned deps (Phase 22b, extended Phase 23): two ported
// checks plus a cooling-off gate and a bare-import list.
//
// phantom-deps (hahahahahahahahah6/phantom-deps, MIT): PHANTOM, a
// dependency name that does not exist on PyPI or npm at all (the
// AI-hallucination / slopsquatting case), and NEW, a package first
// published under 30 days ago. Registry existence via GET
// pypi.org/pypi/{name}/json and registry.npmjs.org/{name}; 404 means
// PHANTOM; first-release age from PyPI upload_time_iso_8601 and npm
// time.created. Ported from src/phantom_deps/registry.py, read
// December 6, 2026. Bare Python imports are collected the same way
// upstream collects them (src/phantom_deps/collect.py, read December
// 6, 2026): ast-level in upstream, line-level here (see
// collectBarePythonImports), top-level module mapped to a
// distribution name through IMPORT_ALIASES in
// src/lib/data/python-imports.ts, standard library excluded from
// the local Python's sys.stdlib_module_names. Only bare imports
// that do NOT appear in any manifest or lockfile are looked up.
//
// pwned-deps (mkbhardwas12/pwned-deps, Apache-2.0): whether a pinned
// lockfile version is a publicly flagged compromised release.
// Two-tier matching, ported from src/pwned_deps/advisory/extras.py:
// CONFIRMED exact (name, version) against a campaign entry is
// CRITICAL; SUSPECT package name under a compromised-maintainers
// entry with a compromise time window is HIGH (a lockfile carries no
// publish timestamp, so the version cannot be confirmed).
//
// Min-age cooling-off gate (Phase 23, ported from pwned-deps 0.2.0
// --min-age, src/pwned_deps/advisory/matcher.py _min_age_findings
// and registry.py publish_time, read December 6, 2026): upstream
// flags every pinned npm/PyPI version published fewer than N days
// ago as TOO NEW (rule id MIN-AGE, HIGH). This is NOT the same rule
// as NEW: NEW judges the package's first release, min-age judges
// the pinned version's own publish time, so an old package with a
// freshly published pinned version trips min-age and not NEW.
// Publish time comes from the registry payload the phantom lookup
// already fetched (npm time[version]; PyPI earliest
// upload_time_iso_8601 among the version's files, the first file
// to land, exactly as upstream's _pypi_publish_time). The gate is
// opt-in (minAgeDays, no default, same as upstream's flag) and the
// recommended value is PHANTOM_MIN_AGE_DAYS (7, upstream's README
// example and its "3-7 day quarantine" guidance). A version whose
// publish time cannot be fetched fails open with no finding, the
// same discipline as a missing first-release timestamp under NEW;
// upstream reports that case as UNCHECKED (exit 4), and here a
// failed fetch already lands in lookupErrors / phantomUnavailable
// instead. Ecosystems without a timestamp source are skipped, and
// a range or missing version is never gated (upstream: "no exact
// version"). One deliberate deviation: a publish timestamp in the
// future (clock skew) is not flagged; upstream's plain age <
// threshold comparison would flag it.
//
// The other half of upstream 0.2.0's timestamp work, resolving a
// SUSPECT hit by checking its pinned version against the
// compromise window, is NOT ported: the shipped campaign file
// carries no compromised_maintainers entries (upstream's feed
// ships none either), so there is nothing to resolve. If a
// curation ever adds one, that resolution is the follow-up.
//
// Serverless constraints (Vercel, no persistent cache): per-scan
// in-memory dedup only, bounded name count and parallel pool, and
// network failures FAIL OPEN (verdict OK plus an error note, never a
// false PHANTOM). Only package names leave the machine for the
// registry lookups, which is the check itself; no versions, file
// contents, or secrets are sent.
//
// OSV note: GitSecure already queries OSV.dev for every pinned dep
// (see osv.ts, called from assembleReport), and many of these
// campaigns have MAL-* records in OSV. The campaign file is not a
// second copy of OSV: its value is incidents ahead of OSV ingestion
// plus incident context OSV records typically lack (exposure window,
// remediation, named sources). Where OSV does NOT cover a case:
// (1) a campaign incident OSV has not ingested yet, which is the
// feed's whole point; (2) xz-utils, a system package with no
// GitSecure dependency ecosystem; (3) tj-actions/changed-files tags
// until osv.ts gains the "actions" ecosystem mapping (infra.ts
// notes the coordinator must add it) - until then the campaign
// entry is the only coverage for that incident.
//
// Limitations, stated plainly:
// - npm and PyPI only, same as the upstream tools. A dep from
//   another ecosystem is skipped, never flagged.
// - Bare Python imports are checked only for names no manifest or
//   lockfile declares. A bare import of the repo's own code (a
//   top-level .py module, or a directory with an __init__.py) is
//   never looked up, and the line-level parser is best-effort:
//   it reads import statements line by line, skips relative
//   imports and triple-quoted strings, and does not follow
//   backslash-continued import lists.
// - A private package served from your own registry, whose name was
//   never published on the public registry, reads as PHANTOM. The
//   finding text says so; check the name before acting.
// - The campaign file is a snapshot (see pwned-campaigns.ts).
//   Incidents after its last curation are not covered.

import type { Dependency, PostureIssue } from "./types";
import { PWNED_CAMPAIGNS, type PwnedCampaign } from "./data/pwned-campaigns";
import { IMPORT_ALIASES, PYTHON_STDLIB_MODULES } from "./data/python-imports";

export const PHANTOM_NEW_DAYS = 30;
/** Recommended min-age cooling-off window in days, from upstream
 *  pwned-deps (README example --min-age 7, "3-7 day quarantine").
 *  The gate itself is opt-in: pass this as minAgeDays. */
export const PHANTOM_MIN_AGE_DAYS = 7;
export const PHANTOM_MAX_NAMES = 300;
export const PHANTOM_POOL_SIZE = 8;
export const PHANTOM_REQUEST_TIMEOUT_MS = 8_000;
export const PHANTOM_BUDGET_MS = 30_000;

const PYPI_URL = "https://pypi.org/pypi/{name}/json";
const NPM_URL = "https://registry.npmjs.org/{name}";

/** Minimal fetch surface the registry lookup needs, so tests can
 *  inject a stub and never touch the live registries. The default
 *  implementation is the global fetch with a timeout. */
export interface RegistryResponse {
  status: number;
  json(): Promise<unknown>;
}

export type RegistryFetcher = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => Promise<RegistryResponse>;

export interface PhantomPwnedOptions {
  /** Registry fetcher. Defaults to the global fetch. Tests pass a stub. */
  fetchRegistry?: RegistryFetcher;
  /** Days under which a first release counts as NEW. Default 30. */
  newDays?: number;
  /** Min-age cooling-off gate, ported from pwned-deps --min-age.
   *  When set, a pinned npm/PyPI version published fewer than this
   *  many days ago is flagged HIGH (supply-min-age-). Undefined
   *  (default) disables the gate, same as upstream's opt-in flag.
   *  Pass PHANTOM_MIN_AGE_DAYS (7) for upstream's recommended
   *  window. Ranges and missing versions are never gated. */
  minAgeDays?: number;
  /** Max distinct names looked up per scan. Default 300. */
  maxNames?: number;
  /** Parallel lookups in flight. Default 8. */
  poolSize?: number;
  /** Per-request timeout in ms. Default 8000, capped at the time
   *  left to deadlineMs / budgetMs. */
  requestTimeoutMs?: number;
  /** Overall soft budget for the phantom phase in ms. Default
   *  30000. Names not started when it runs out are left unchecked
   *  and reported, never guessed. */
  budgetMs?: number;
  /** Absolute wall-clock deadline (epoch ms), from ScanOptions.
   *  In-flight fetches are capped at the time left to it. */
  deadlineMs?: number | null;
  /** Clock, for tests. Defaults to the real current time. */
  now?: Date;
  /** Campaign data for the pwned tier. Defaults to PWNED_CAMPAIGNS.
   *  Tests pass a small local fixture. */
  campaigns?: PwnedCampaign[];
}

export interface PhantomPwnedResult {
  issues: PostureIssue[];
  /** Distinct npm/PyPI names that got a definitive registry answer. */
  phantomChecked: number;
  /** Distinct npm/PyPI names eligible for a lookup. */
  phantomTotal: number;
  /** True when the name cap left eligible names unchecked. */
  phantomCapped: boolean;
  /** True when every attempted lookup failed (registry unreachable).
   *  The scan stays clean; the caller reports the check as
   *  unavailable, mirroring osv-unavailable. */
  phantomUnavailable: boolean;
  /** Names whose lookup errored (fail open, verdict OK). */
  phantomLookupErrors: number;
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

/** Normalise a package name for comparison: lowercase, and collapse
 *  the separators PyPI treats as equal (-, _, .) to a dash. Same
 *  rule as supply-risks.ts. */
function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[_ .]+/g, "-");
}

function parseIso(value: unknown): Date | null {
  if (typeof value !== "string" || !value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

// ---------------------------------------------------------------------------
// Phantom deps (registry existence + first-release age)
// ---------------------------------------------------------------------------

type PhantomVerdict = "ok" | "new" | "phantom";

interface RegistryCheck {
  verdict: PhantomVerdict;
  ageDays: number | null;
  firstReleased: string | null;
  /** Publish time of the dep's pinned version, from the same
   *  payload (npm time[version]; PyPI earliest upload of that
   *  version's files). Null when the version is not pinned, the
   *  version is absent from the payload, or the payload carries no
   *  timestamp for it. Feeds the min-age gate only. */
  versionPublishedAt: Date | null;
  /** Set when the lookup failed and the verdict is fail-open OK. */
  error?: string;
}

function defaultFetcher(): RegistryFetcher {
  return async (url, init) => {
    const res = await fetch(url, { headers: init?.headers, signal: init?.signal });
    return { status: res.status, json: async () => (await res.json()) as unknown };
  };
}

/** Earliest first-file upload time across all PyPI releases, the
 *  same field upstream reads (upload_time_iso_8601, with the older
 *  upload_time as fallback). All files of one release share an
 *  upload time in practice, so scanning every file is the same
 *  answer with no dependence on file order. */
function pypiFirstUpload(payload: Record<string, unknown>): Date | null {
  const releases = (payload.releases ?? {}) as Record<string, unknown>;
  let earliest: Date | null = null;
  for (const files of Object.values(releases)) {
    if (!Array.isArray(files)) continue;
    for (const f of files) {
      if (!f || typeof f !== "object") continue;
      const ts = (f as Record<string, unknown>).upload_time_iso_8601 ?? (f as Record<string, unknown>).upload_time;
      const d = parseIso(ts);
      if (d && (earliest === null || d < earliest)) earliest = d;
    }
  }
  return earliest;
}

function npmFirstUpload(payload: Record<string, unknown>): Date | null {
  const time = (payload.time ?? {}) as Record<string, unknown>;
  return parseIso(time.created);
}

/** Publish time of one exact npm version, from the registry doc's
 *  time map (upstream registry.py _npm_publish_time: times[version]).
 *  The "created" / "modified" keys are never a version, so an exact
 *  key lookup cannot mistake them for one. */
function npmVersionUpload(payload: Record<string, unknown>, version: string): Date | null {
  const time = (payload.time ?? {}) as Record<string, unknown>;
  return parseIso(time[version]);
}

/** Publish time of one exact PyPI version: the earliest upload
 *  among that version's files, the first file to land (upstream
 *  registry.py _pypi_publish_time takes min over the version's
 *  urls). A version key absent from releases means the version was
 *  never published (yanked or removed) and yields null. */
function pypiVersionUpload(payload: Record<string, unknown>, version: string): Date | null {
  const releases = (payload.releases ?? {}) as Record<string, unknown>;
  const files = releases[version];
  if (!Array.isArray(files)) return null;
  let earliest: Date | null = null;
  for (const f of files) {
    if (!f || typeof f !== "object") continue;
    const ts = (f as Record<string, unknown>).upload_time_iso_8601 ?? (f as Record<string, unknown>).upload_time;
    const d = parseIso(ts);
    if (d && (earliest === null || d < earliest)) earliest = d;
  }
  return earliest;
}

async function lookupOne(
  name: string,
  ecosystem: "npm" | "pypi",
  fetcher: RegistryFetcher,
  timeoutMs: number,
  now: Date,
  newDays: number,
  pinnedVersion: string | null,
): Promise<RegistryCheck> {
  const encoded = encodeURIComponent(ecosystem === "npm" ? name : name.toLowerCase());
  const url = (ecosystem === "npm" ? NPM_URL : PYPI_URL).replace("{name}", encoded);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(100, timeoutMs));
  try {
    const res = await fetcher(url, {
      headers: { "User-Agent": "gitsecure/1.0 (phantom-pwned check)", Accept: "application/json" },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.status === 404) return { verdict: "phantom", ageDays: null, firstReleased: null, versionPublishedAt: null };
    if (res.status !== 200) return { verdict: "ok", ageDays: null, firstReleased: null, versionPublishedAt: null, error: `registry answered ${res.status}` };
    const payload = (await res.json()) as Record<string, unknown>;
    const first = ecosystem === "npm" ? npmFirstUpload(payload) : pypiFirstUpload(payload);
    // The pinned version's own publish time, for the min-age gate.
    // Null here is fail-open for the gate only: the phantom / NEW
    // verdicts above still stand on their own evidence.
    const versionPublishedAt =
      pinnedVersion === null ? null : ecosystem === "npm" ? npmVersionUpload(payload, pinnedVersion) : pypiVersionUpload(payload, pinnedVersion);
    // A package that exists but carries no usable first-release
    // timestamp is OK, not NEW: age cannot be judged, and an
    // unjudgeable age is never reported as a finding. Same rule as
    // upstream (first === null returns OK).
    if (first === null) return { verdict: "ok", ageDays: null, firstReleased: null, versionPublishedAt };
    const ageDays = Math.floor((now.getTime() - first.getTime()) / 86_400_000);
    if (ageDays < newDays) return { verdict: "new", ageDays, firstReleased: first.toISOString().slice(0, 10), versionPublishedAt };
    return { verdict: "ok", ageDays, firstReleased: first.toISOString().slice(0, 10), versionPublishedAt };
  } catch (e) {
    clearTimeout(timer);
    // Fail open: any network failure, timeout, or malformed payload
    // is verdict OK plus an error note, never a false PHANTOM.
    return { verdict: "ok", ageDays: null, firstReleased: null, versionPublishedAt: null, error: e instanceof Error ? e.message : "lookup failed" };
  }
}

// ---------------------------------------------------------------------------
// Bare Python imports (Phase 23, ported from phantom-deps collect.py)
// ---------------------------------------------------------------------------

export interface BarePythonImport {
  /** Top-level module as written, e.g. cv2 from "import cv2". */
  topModule: string;
  /** Distribution name after alias mapping, e.g. opencv-python. */
  packageName: string;
  /** True when the name went through IMPORT_ALIASES. */
  aliased: boolean;
  sourceFile: string;
  line: number;
}

/** Path segments the import scan never reads: vendored, generated,
 *  or virtualenv trees. The scanned files map already excludes
 *  SKIP_DIRS (paths.ts), but a repo can still carry a plain venv/
 *  or .tox/ tree, so the scan skips those segments too, mirroring
 *  upstream collect.py's walk filter. */
const IMPORT_SKIP_DIRS = new Set(["__pycache__", ".venv", "venv", ".git", "node_modules", ".tox", "build", "dist", ".next", "target", "vendor"]);

/** One parsed import statement: top-level module name and its line.
 *  Line-level, best-effort (upstream uses ast; this runs on
 *  serverless with no Python parser): "import x", "import x, y",
 *  "import x as y", "import x.y", and "from x import y" all yield
 *  the top-level name; relative imports ("from . import x",
 *  "from .foo import y") are skipped as local code. Lines inside
 *  triple-quoted strings are skipped, so a docstring that mentions
 *  an import is not collected. Backslash-continued import lists
 *  are not followed; the first line still yields its names. */
export function parsePythonImports(content: string): { topModule: string; line: number }[] {
  const out: { topModule: string; line: number }[] = [];
  const lines = content.split("\n");
  let triple: string | null = null;
  const ident = /^[A-Za-z_][A-Za-z0-9_]*$/;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    // Track triple-quoted string state across lines. A line that
    // opens and closes a triple-quoted string on the same line
    // leaves the state unchanged (two delimiters cancel).
    let rest = raw;
    while (true) {
      const idxSingle = rest.indexOf("'''");
      const idxDouble = rest.indexOf('"""');
      let idx = -1;
      let quote = "";
      if (idxSingle !== -1 && (idxDouble === -1 || idxSingle < idxDouble)) {
        idx = idxSingle;
        quote = "'''";
      } else if (idxDouble !== -1) {
        idx = idxDouble;
        quote = '"""';
      }
      if (idx === -1) break;
      if (triple === null) triple = quote;
      else if (triple === quote) triple = null;
      rest = rest.slice(idx + 3);
    }
    if (triple !== null) continue;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const importMatch = /^import\s+(.+)$/.exec(raw);
    if (importMatch) {
      for (const part of importMatch[1].split(",")) {
        const token = part.trim().split(/\s+/)[0] ?? "";
        const top = token.split(".")[0];
        if (top && ident.test(top)) out.push({ topModule: top, line: i + 1 });
      }
      continue;
    }
    const fromMatch = /^from\s+(\.+)?([A-Za-z_][A-Za-z0-9_.]*)\s+import\b/.exec(raw);
    if (fromMatch) {
      // A leading dot means a relative import: local code, skip.
      if (fromMatch[1]) continue;
      const top = fromMatch[2].split(".")[0];
      if (top && ident.test(top)) out.push({ topModule: top, line: i + 1 });
    }
  }
  return out;
}

/** Top-level module names that are the repo's own code, never a
 *  PyPI lookup: stems of .py files at the tree root, and directory
 *  names that contain an __init__.py (a real package). A namespace
 *  package with no __init__.py is not recognised; its top-level
 *  name is still looked up, and a 404 on it reads as PHANTOM, so
 *  check the name before acting. */
function localTopModules(files: Map<string, string>): Set<string> {
  const local = new Set<string>();
  const packageDirs = new Set<string>();
  for (const path of files.keys()) {
    if (!path.endsWith(".py")) continue;
    const parts = path.split("/");
    if (parts.length === 2 && parts[1] === "__init__.py") packageDirs.add(parts[0]);
    else if (parts.length > 2 && parts[parts.length - 1] === "__init__.py") packageDirs.add(parts[parts.length - 2]);
    if (parts.length === 1) local.add(parts[0].slice(0, -3));
  }
  for (const d of packageDirs) local.add(d);
  return local;
}

/** Collect bare Python imports from every .py file in the scanned
 *  tree, mapped to PyPI distribution names. Excludes the standard
 *  library (PYTHON_STDLIB_MODULES), underscore-private names, the
 *  repo's own modules, and any name already declared in a manifest
 *  or lockfile (declaredPypi, normalised). First occurrence wins
 *  for file and line; names are deduped per scan, same as the
 *  manifest names. Returns the imports in first-seen order. */
export function collectBarePythonImports(files: Map<string, string>, declaredPypi: Set<string>): BarePythonImport[] {
  const local = localTopModules(files);
  const byKey = new Map<string, BarePythonImport>();
  for (const [path, content] of files) {
    if (!path.endsWith(".py")) continue;
    if (path.split("/").some((seg) => IMPORT_SKIP_DIRS.has(seg))) continue;
    for (const imp of parsePythonImports(content)) {
      const top = imp.topModule;
      if (top.startsWith("_")) continue;
      if (PYTHON_STDLIB_MODULES.has(top)) continue;
      if (local.has(top)) continue;
      const aliased = Object.prototype.hasOwnProperty.call(IMPORT_ALIASES, top);
      const packageName = aliased ? IMPORT_ALIASES[top] : top;
      const key = normalizeName(packageName);
      if (declaredPypi.has(key)) continue;
      if (!byKey.has(key)) byKey.set(key, { topModule: top, packageName, aliased, sourceFile: path, line: imp.line });
    }
  }
  return [...byKey.values()];
}

export async function scanPhantomDeps(
  files: Map<string, string>,
  deps: Dependency[],
  opts: PhantomPwnedOptions = {},
): Promise<{ issues: PostureIssue[]; checked: number; total: number; capped: boolean; unavailable: boolean; lookupErrors: number }> {
  const newDays = opts.newDays ?? PHANTOM_NEW_DAYS;
  const minAgeDays = opts.minAgeDays ?? null;
  const maxNames = opts.maxNames ?? PHANTOM_MAX_NAMES;
  const poolSize = Math.max(1, opts.poolSize ?? PHANTOM_POOL_SIZE);
  const requestTimeoutMs = opts.requestTimeoutMs ?? PHANTOM_REQUEST_TIMEOUT_MS;
  const budgetMs = opts.budgetMs ?? PHANTOM_BUDGET_MS;
  const now = opts.now ?? new Date();
  const fetcher = opts.fetchRegistry ?? defaultFetcher();
  const startedAt = Date.now();
  const deadlineMs = opts.deadlineMs ?? null;

  // Distinct eligible names, first occurrence kept for file/line.
  // npm and PyPI only; every other ecosystem is skipped silently.
  // The narrowed record keeps the registry lookup typed: after the
  // guard above, dep.ecosystem is "npm" | "pypi" only.
  interface PhantomDep {
    name: string;
    ecosystem: "npm" | "pypi";
    sourceFile: string;
    version: string | null;
    /** Set when the name came from a bare Python import, not a
     *  manifest or lockfile. Carries the import site for the
     *  finding text and line; version is always null for imports. */
    bareImport?: BarePythonImport;
  }
  const byKey = new Map<string, PhantomDep>();
  for (const dep of deps) {
    if (dep.ecosystem !== "npm" && dep.ecosystem !== "pypi") continue;
    if (!dep.name) continue;
    const key = `${dep.ecosystem}:${normalizeName(dep.name)}`;
    if (!byKey.has(key)) byKey.set(key, { name: dep.name, ecosystem: dep.ecosystem, sourceFile: dep.sourceFile, version: dep.version });
  }
  // Bare Python imports join the same lookup, after the manifest
  // and lockfile names, so the shared cap prioritises declared
  // deps. Only imports no manifest or lockfile declares are added
  // (collectBarePythonImports already excluded the declared names);
  // a bare import never carries a version, so the min-age gate
  // never applies to one.
  const declaredPypi = new Set([...byKey.values()].filter((d) => d.ecosystem === "pypi").map((d) => normalizeName(d.name)));
  for (const imp of collectBarePythonImports(files, declaredPypi)) {
    const key = `pypi:${normalizeName(imp.packageName)}`;
    if (!byKey.has(key)) byKey.set(key, { name: imp.packageName, ecosystem: "pypi", sourceFile: imp.sourceFile, version: null, bareImport: imp });
  }
  const names = [...byKey.values()];
  const total = names.length;
  const capped = total > maxNames;
  const toCheck = names.slice(0, maxNames);

  const issues: PostureIssue[] = [];
  let checked = 0;
  let attempted = 0;
  let lookupErrors = 0;

  const timeLeft = (): number | null => {
    const left: number[] = [];
    if (deadlineMs != null) left.push(deadlineMs - Date.now());
    left.push(startedAt + budgetMs - Date.now());
    return Math.min(...left);
  };

  for (let i = 0; i < toCheck.length; i += poolSize) {
    // Stop starting new waves when the budget or deadline is spent.
    // Names never started are left unchecked and counted in the
    // result, never guessed.
    if (i > 0 && (timeLeft() ?? Infinity) <= 0) break;
    const wave = toCheck.slice(i, i + poolSize);
    const results = await Promise.all(
      wave.map((dep) => {
        attempted++;
        const left = timeLeft();
        const timeout = left == null ? requestTimeoutMs : Math.min(requestTimeoutMs, Math.max(500, left));
        return lookupOne(dep.name, dep.ecosystem, fetcher, timeout, now, newDays, isPinnedVersion(dep.version) ? dep.version : null);
      }),
    );
    results.forEach((check, j) => {
      const dep = wave[j];
      if (check.error) lookupErrors++;
      else checked++;
      // A bare import's line is the import statement itself, known
      // exactly from the parse; a declared dep's line is found by
      // searching its source file for the name.
      const bareLine = dep.bareImport?.line;
      const source = files.get(dep.sourceFile);
      const needle = dep.sourceFile.endsWith(".json") ? `"${dep.name}":` : dep.name;
      const line = bareLine ?? (source ? lineOf(source, needle) : undefined);
      const registry = dep.ecosystem === "npm" ? "npm" : "PyPI";
      // Import provenance for the finding text: "import cv2" maps
      // to opencv-python, so the detail names both sides.
      const importNote = dep.bareImport
        ? dep.bareImport.aliased
          ? ` Imported as \`${dep.bareImport.topModule}\` in ${dep.sourceFile}, which maps to the distribution ${dep.name}.`
          : ` Imported as \`${dep.bareImport.topModule}\` in ${dep.sourceFile} but declared in no manifest or lockfile.`
        : "";
      if (check.verdict === "phantom") {
        issues.push({
          id: `supply-phantom-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
          title: `Dependency ${dep.name} does not exist on ${registry}`,
          severity: "high",
          detail: dep.bareImport
            ? `${dep.name} is imported by Python code but no package of that name exists on ${registry}.${importNote} A name that does not exist is the AI-hallucination case: if the name is ever registered later, installs will pull whatever the registrant publishes. If this is a private package served from your own registry, ignore this finding.`
            : `${dep.name} is declared as a dependency but no package of that name exists on ${registry}. A name that does not exist is the AI-hallucination case: if the name is ever registered later, installs will pull whatever the registrant publishes. If this is a private package served from your own registry, ignore this finding.`,
          fix: dep.bareImport
            ? `Add ${dep.name} to your requirements if the import is real, or remove the import if it is not needed.`
            : `Remove ${dep.name} if it is not a real package, or replace it with the package you meant.`,
          category: "supply",
          file: dep.sourceFile,
          ...(line !== undefined ? { line } : {}),
        });
      } else if (check.verdict === "new") {
        issues.push({
          id: `supply-new-package-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
          title: `Dependency ${dep.name} was first published ${check.ageDays} ${check.ageDays === 1 ? "day" : "days"} ago`,
          severity: "medium",
          detail: dep.bareImport
            ? `${dep.name} exists on ${registry} but was first published on ${check.firstReleased}, under ${newDays} days ago.${importNote} A brand-new package has no track record yet, which is the window slopsquatting and typosquats live in. Check it is the package you meant before trusting it.`
            : `${dep.name} exists on ${registry} but was first published on ${check.firstReleased}, under ${newDays} days ago. A brand-new package has no track record yet, which is the window slopsquatting and typosquats live in. Check it is the package you meant before trusting it.`,
          fix: `Confirm ${dep.name} is the package you meant, pin the version, and review what it runs at install time.`,
          category: "supply",
          file: dep.sourceFile,
          ...(line !== undefined ? { line } : {}),
        });
      }
      // Min-age cooling-off gate (upstream pwned-deps --min-age):
      // the pinned version itself was published fewer than
      // minAgeDays days ago. Judges the version, not the package,
      // so it fires where NEW does not: an old package with a
      // freshly published pinned version. Fail open: a missing
      // publish time, a range version, or a future-dated timestamp
      // (clock skew) never produces a finding. Age text follows
      // upstream: hours under 48 hours, whole days otherwise.
      if (minAgeDays !== null && check.versionPublishedAt !== null && isPinnedVersion(dep.version)) {
        const ageMs = now.getTime() - check.versionPublishedAt.getTime();
        if (ageMs >= 0 && ageMs < minAgeDays * 86_400_000) {
          const hours = Math.floor(ageMs / 3_600_000);
          const days = Math.floor(ageMs / 86_400_000);
          const ageText = hours < 48 ? `${hours} hour${hours === 1 ? "" : "s"}` : `${days} day${days === 1 ? "" : "s"}`;
          issues.push({
            id: `supply-min-age-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
            title: `Dependency ${dep.name} ${dep.version} was published ${ageText} ago`,
            severity: "high",
            detail: `${dep.name} ${dep.version} was published on ${check.versionPublishedAt.toISOString().slice(0, 10)}, younger than the ${minAgeDays} day cooling-off policy. Most hijacked releases are pulled within days; wait, or pin the previous version.`,
            fix: `Wait out the ${minAgeDays} day cooling-off window before adopting ${dep.name} ${dep.version}, or pin the previous version.`,
            category: "supply",
            file: dep.sourceFile,
            ...(line !== undefined ? { line } : {}),
          });
        }
      }
    });
  }

  return { issues, checked, total, capped, unavailable: attempted > 0 && checked === 0, lookupErrors };
}

// ---------------------------------------------------------------------------
// Pwned deps (curated compromised-release campaigns, no network)
// ---------------------------------------------------------------------------

/** Feed ecosystem vocabulary to GitSecure Dependency ecosystems.
 *  "Linux" maps to nothing on purpose: xz-utils is a system
 *  package, not a lockfile dep, and is kept in the data file as
 *  reference only. */
const CAMPAIGN_ECOSYSTEM: Record<string, Dependency["ecosystem"] | null> = {
  npm: "npm",
  PyPI: "pypi",
  "GitHub Actions": "actions",
  Linux: null,
};

/** A pinned version only: null, a range, or a wildcard cannot be
 *  confirmed against a campaign entry, so it never matches. Same
 *  queryable rule as osv.ts. */
function isPinnedVersion(version: string | null): version is string {
  return version != null && version !== "" && !/[\^~><*]/.test(version);
}

/** Version equality with a leading "v" ignored on either side, so a
 *  lockfile that records "45" still matches a campaign entry for
 *  "v45" (and vice versa). Everything else is exact. */
function versionMatches(locked: string, campaignVersion: string): boolean {
  const a = locked.trim().replace(/^v/i, "");
  const b = campaignVersion.trim().replace(/^v/i, "");
  return a === b;
}

function depLine(files: Map<string, string>, dep: Dependency): number | undefined {
  const source = files.get(dep.sourceFile);
  if (!source) return undefined;
  const needle = dep.sourceFile.endsWith(".json") ? `"${dep.name}":` : dep.name;
  return lineOf(source, needle);
}

export function scanPwnedDeps(files: Map<string, string>, deps: Dependency[], campaigns: PwnedCampaign[] = PWNED_CAMPAIGNS): PostureIssue[] {
  const findings: PostureIssue[] = [];
  const seen = new Set<string>();
  const push = (issue: PostureIssue) => {
    if (seen.has(issue.id)) return;
    seen.add(issue.id);
    findings.push(issue);
  };

  for (const campaign of campaigns) {
    // CONFIRMED: exact (name, version) against the campaign's
    // packages block. A dep matches only on its own ecosystem, or
    // on a per-package ecosystem override.
    const confirmedKeys = new Set<string>();
    for (const entry of campaign.packages) {
      const eco = CAMPAIGN_ECOSYSTEM[entry.ecosystem ?? campaign.ecosystem] ?? null;
      if (eco === null) continue;
      for (const dep of deps) {
        if (dep.ecosystem !== eco) continue;
        if (normalizeName(dep.name) !== normalizeName(entry.name)) continue;
        if (!isPinnedVersion(dep.version)) continue;
        if (!entry.versions.some((v) => versionMatches(dep.version as string, v))) continue;
        confirmedKeys.add(`${eco}:${normalizeName(dep.name)}`);
        const line = depLine(files, dep);
        const window = campaign.exposureWindow ? ` Exposure window ${campaign.exposureWindow[0]} to ${campaign.exposureWindow[1]}.` : "";
        push({
          id: `supply-pwned-confirmed-${sanitise(campaign.id)}-${sanitise(dep.name)}`,
          title: `Locked ${dep.name} ${dep.version} is a known compromised release (${campaign.name})`,
          severity: "critical",
          detail: `${dep.name} ${dep.version} is a compromised release from the ${campaign.name} incident (${campaign.id}). ${campaign.summary}${window} Treat any host that installed it as compromised: remove the version and rotate credentials reachable from that host.`,
          fix: `Remove ${dep.name} ${dep.version} immediately and upgrade to a clean version. Rotate npm, cloud, and CI credentials that were on any host that installed it.`,
          category: "supply",
          file: dep.sourceFile,
          ...(line !== undefined ? { line } : {}),
        });
      }
    }

    // SUSPECT: package name under a compromised-maintainers entry.
    // A lockfile carries no publish timestamp, so the version
    // cannot be confirmed against the compromise window. A dep
    // already CONFIRMED in this campaign is not double-reported
    // as SUSPECT (same rule as upstream extras.py).
    for (const maintainer of campaign.compromisedMaintainers) {
      const eco = CAMPAIGN_ECOSYSTEM[maintainer.ecosystem ?? campaign.ecosystem] ?? null;
      if (eco === null) continue;
      const wanted = new Set(maintainer.packages.map(normalizeName));
      for (const dep of deps) {
        if (dep.ecosystem !== eco) continue;
        if (!wanted.has(normalizeName(dep.name))) continue;
        if (!isPinnedVersion(dep.version)) continue;
        if (confirmedKeys.has(`${eco}:${normalizeName(dep.name)}`)) continue;
        const line = depLine(files, dep);
        const window =
          maintainer.compromisedAfter && maintainer.compromisedUntil
            ? ` Compromise window ${maintainer.compromisedAfter} to ${maintainer.compromisedUntil}.`
            : maintainer.compromisedAfter
              ? ` Compromised after ${maintainer.compromisedAfter}.`
              : "";
        push({
          id: `supply-pwned-suspect-${sanitise(campaign.id)}-${sanitise(maintainer.handle)}-${sanitise(dep.name)}`,
          title: `Dependency ${dep.name} was published by a compromised maintainer (${maintainer.handle})`,
          severity: "high",
          detail: `${dep.name} ${dep.version} was published by maintainer ${maintainer.handle}, whose account was compromised during the ${campaign.name} incident (${campaign.id}).${window} This lockfile carries no publish timestamp, so the version cannot be confirmed against the window: check when ${dep.version} was published before trusting it.`,
          fix: `Check the publish date of ${dep.name} ${dep.version} on the registry. If it was published inside the compromise window, treat it as compromised: remove it and rotate credentials.`,
          category: "supply",
          file: dep.sourceFile,
          ...(line !== undefined ? { line } : {}),
        });
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Combined scan (one call site in scan.ts)
// ---------------------------------------------------------------------------

export async function scanPhantomPwned(files: Map<string, string>, deps: Dependency[], opts: PhantomPwnedOptions = {}): Promise<PhantomPwnedResult> {
  const pwned = scanPwnedDeps(files, deps, opts.campaigns);
  const phantom = await scanPhantomDeps(files, deps, opts);
  return {
    issues: [...pwned, ...phantom.issues],
    phantomChecked: phantom.checked,
    phantomTotal: phantom.total,
    phantomCapped: phantom.capped,
    phantomUnavailable: phantom.unavailable,
    phantomLookupErrors: phantom.lookupErrors,
  };
}
