// Omni-audit, dependency-confusion half (Phase 23). Three parts,
// all read-only and fail-open:
//
// 1. Live registry checks for dependency confusion: a dependency
//    the repo fetches from outside the public registry (git, file,
//    link, or a direct http(s) tarball, plus pip deps when a pip
//    config adds an extra index) is looked up on the public
//    registry. A name that exists publicly while the repo fetches
//    it privately is a confirmed confusion risk (high). A name
//    that does not exist publicly stays clean. Any lookup failure
//    fails open with a note, never a flag. Same serverless bounds
//    as phantom-pwned: per-scan in-memory dedup only, max 300
//    names, pool 8, 8 s per request, 30 s soft budget, deadlineMs,
//    injectable fetcher for tests. Only package names leave the
//    machine.
//
// 2. OpenSSF MAL-DB: researched live on December 6, 2026. No data
//    file is added, because OSV.dev already ingests the database
//    and GitSecure already queries OSV.dev for every pinned dep
//    (see osv.ts). Evidence: OSV.dev lists "OpenSSF Malicious
//    Packages" as a current native data source
//    (google.github.io/osv.dev/data/); MAL- records are served by
//    the OSV API (api.osv.dev/v1/vulns/MAL-2024-2379 returns the
//    float-kit record live, with database_specific.source pointing
//    at ossf/malicious-packages); the corpus holds about 239,225
//    active reports as of November 2, 2026, about 93 percent npm,
//    far too large for a bounded data file in a serverless bundle.
//    The bounded way to consume MAL-DB is the OSV querybatch
//    GitSecure already makes, so a second copy would add no
//    coverage, only staleness. A MAL- record for a pinned dep
//    already surfaces as a vulnerability under its MAL- id.
//
// 3. Registry config audit (.npmrc, pip.conf): risky shapes only.
//    http index or registry URLs, trusted-host entries,
//    strict-ssl false, and credentials embedded in the file.
//    Private registries over https are legitimate and are never
//    findings. Unparseable files fail open: they are skipped,
//    never flagged. Credential values are never copied into a
//    finding; URLs are redacted to user:***@host.
//
// Relationship to the static check in supply-risks.ts: that check
// flags the shape (a non-registry spec whose name matches a
// popular public package) and says so in its own detail. This
// live check is the upgrade: it confirms the public package
// actually exists, for any name, not just popular ones. The two
// findings have distinct ids (supply-confusion- vs
// supply-confusion-live-), so a popular name fetched privately
// can carry both: the static one as the shape, the live one as
// the confirmation.

import type { Dependency, PostureIssue } from "./types";
import type { RegistryFetcher } from "./phantom-pwned";

export const OMNI_MAX_NAMES = 300;
export const OMNI_POOL_SIZE = 8;
export const OMNI_REQUEST_TIMEOUT_MS = 8_000;
export const OMNI_BUDGET_MS = 30_000;

const PYPI_URL = "https://pypi.org/pypi/{name}/json";
const NPM_URL = "https://registry.npmjs.org/{name}";

export interface OmniAuditOptions {
  /** Registry fetcher. Defaults to the global fetch. Tests pass a stub. */
  fetchRegistry?: RegistryFetcher;
  /** Max distinct names looked up per scan. Default 300. */
  maxNames?: number;
  /** Parallel lookups in flight. Default 8. */
  poolSize?: number;
  /** Per-request timeout in ms. Default 8000, capped at the time
   *  left to deadlineMs / budgetMs. */
  requestTimeoutMs?: number;
  /** Overall soft budget for the confusion phase in ms. Default
   *  30000. Names not started when it runs out are left unchecked
   *  and reported, never guessed. */
  budgetMs?: number;
  /** Absolute wall-clock deadline (epoch ms), from ScanOptions.
   *  In-flight fetches are capped at the time left to it. */
  deadlineMs?: number | null;
}

export interface OmniAuditResult {
  issues: PostureIssue[];
  /** Distinct npm/PyPI names that got a definitive registry answer. */
  confusionChecked: number;
  /** Distinct npm/PyPI names eligible for a lookup. */
  confusionTotal: number;
  /** True when the name cap left eligible names unchecked. */
  confusionCapped: boolean;
  /** True when every attempted lookup failed (registry unreachable).
   *  The scan stays clean; the caller reports the check as
   *  unavailable, mirroring osv-unavailable. */
  confusionUnavailable: boolean;
  /** Names whose lookup errored (fail open, verdict clean). */
  confusionLookupErrors: number;
}

function sanitise(s: string): string {
  return s.replace(/[^A-Za-z0-9]/g, "-");
}

function baseOf(path: string): string {
  return path.split("/").pop() ?? path;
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
 *  rule as supply-risks.ts and phantom-pwned.ts. */
function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[_ .]+/g, "-");
}

/** Redact a password embedded in a URL authority, so a finding
 *  never repeats a credential: https://user:secret@host/ becomes
 *  https://user:***@host/. A URL without a password is unchanged. */
function redactCredentials(url: string): string {
  return url.replace(/:\/\/([^:/?#\s]+):[^@/?#\s]*@/g, "://$1:***@");
}

/** True when a URL authority carries a username and a password
 *  (user:pass@host). A bare user@host with no colon is not a
 *  credential. */
function hasEmbeddedCredentials(value: string): boolean {
  return /:\/\/[^:/?#\s]+:[^@/?#\s]*@/.test(value);
}

// ---------------------------------------------------------------------------
// Manifest parsing (raw files, so the check sees the spec as written)
// ---------------------------------------------------------------------------

/** True when a dependency spec does not come from a registry: a git
 *  URL, a GitHub shorthand, an scp style git address, a direct
 *  http(s) tarball URL, or a local file or link path. Same shape as
 *  isNonRegistrySource in supply-risks.ts. */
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

/** Direct references (`name @ <url>`) in a requirements.txt or in
 *  the quoted dependency strings of a pyproject.toml. PEP 508 only;
 *  plain version pins carry no source and are not returned. The
 *  optional leading quote covers pyproject dependency strings,
 *  which sit quoted on their own lines. Same shape as
 *  parsePythonDirectRefs in supply-risks.ts. */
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
// Registry config parsing (.npmrc, pip.conf)
// ---------------------------------------------------------------------------

interface ConfigEntry {
  key: string;
  value: string;
  line: number;
  /** INI section the entry sat in, lowercased, or "" for .npmrc. */
  section: string;
}

function stripQuotes(value: string): string {
  const v = value.trim();
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) return v.slice(1, -1);
  return v;
}

/** .npmrc entries: key=value lines, # and ; comments. No sections. */
export function parseNpmrcEntries(content: string): ConfigEntry[] {
  const out: ConfigEntry[] = [];
  content.split("\n").forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) return;
    const eq = line.indexOf("=");
    if (eq === -1) return;
    const key = line.slice(0, eq).trim();
    if (!key) return;
    out.push({ key, value: stripQuotes(line.slice(eq + 1)), line: idx + 1, section: "" });
  });
  return out;
}

/** INI style entries for pip.conf, pip.ini, setup.cfg, and the
 *  [tool.pip] section of pyproject.toml: [section] headers, key =
 *  value or key : value lines, # and ; comments, inline comments
 *  after whitespace. Lines that do not parse are skipped, never
 *  flagged: an unparseable file fails open. */
export function parsePipIniEntries(content: string): ConfigEntry[] {
  const out: ConfigEntry[] = [];
  let section = "";
  content.split("\n").forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) return;
    const sec = /^\[([^\]]+)\]\s*$/.exec(line);
    if (sec) {
      section = sec[1].trim().toLowerCase();
      return;
    }
    const m = /^([^=:]+)\s*[=:]\s*(.*)$/.exec(line);
    if (!m) return;
    let value = m[2].trim();
    const commentAt = value.search(/\s[#;]/);
    if (commentAt !== -1) value = value.slice(0, commentAt).trim();
    // setup.cfg spells the same keys with underscores (index_url);
    // pip.conf uses hyphens (index-url). Normalise so both match.
    out.push({ key: m[1].trim().toLowerCase().replace(/_/g, "-"), value: stripQuotes(value), line: idx + 1, section });
  });
  return out;
}

/** Sections whose pip options count. pip itself reads [global] and
 *  [install] from pip.conf; setup.cfg carries the same keys for
 *  setuptools and easy_install, and [tool.pip] in pyproject.toml is
 *  read by pip wrappers. A pip option in any other section is not
 *  an install-time setting and is ignored. */
const PIP_SECTIONS = new Set(["global", "install", "pip", "easy_install", "tool.pip"]);

function isPipOptionsEntry(entry: ConfigEntry): boolean {
  return PIP_SECTIONS.has(entry.section);
}

/** True when any pip config file in the repo declares an
 *  extra-index-url. pip checks every configured index and installs
 *  the highest version it finds, so a private extra index plus the
 *  public index is the classic dependency confusion shape: any
 *  manifest dep whose name also exists publicly can be shadowed. */
function pipHasExtraIndex(files: Map<string, string>): boolean {
  for (const [path, content] of files) {
    const base = baseOf(path);
    if (base !== "pip.conf" && base !== ".pip.conf" && base !== "pip.ini" && base !== "setup.cfg" && base !== "pyproject.toml") continue;
    for (const entry of parsePipIniEntries(content)) {
      if (!isPipOptionsEntry(entry)) continue;
      if (entry.key === "extra-index-url" && entry.value) return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Live dependency confusion (registry existence)
// ---------------------------------------------------------------------------

function defaultFetcher(): RegistryFetcher {
  return async (url, init) => {
    const res = await fetch(url, { headers: init?.headers, signal: init?.signal });
    return { status: res.status, json: async () => (await res.json()) as unknown };
  };
}

type ConfusionVia = "non-registry-spec" | "pip-extra-index";

interface ConfusionCandidate {
  name: string;
  ecosystem: "npm" | "pypi";
  sourceFile: string;
  spec: string | null;
  line?: number;
  via: ConfusionVia;
}

async function lookupExists(
  name: string,
  ecosystem: "npm" | "pypi",
  fetcher: RegistryFetcher,
  timeoutMs: number,
): Promise<{ exists: boolean | null; error?: string }> {
  const encoded = encodeURIComponent(ecosystem === "npm" ? name : name.toLowerCase());
  const url = (ecosystem === "npm" ? NPM_URL : PYPI_URL).replace("{name}", encoded);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(100, timeoutMs));
  try {
    const res = await fetcher(url, {
      headers: { "User-Agent": "gitsecure/1.0 (omni-audit check)", Accept: "application/json" },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.status === 200) return { exists: true };
    if (res.status === 404) return { exists: false };
    // Any other answer is not evidence either way: fail open.
    return { exists: null, error: `registry answered ${res.status}` };
  } catch (e) {
    clearTimeout(timer);
    return { exists: null, error: e instanceof Error ? e.message : "lookup failed" };
  }
}

export async function scanLiveConfusion(
  files: Map<string, string>,
  deps: Dependency[],
  opts: OmniAuditOptions = {},
): Promise<{ issues: PostureIssue[]; checked: number; total: number; capped: boolean; unavailable: boolean; lookupErrors: number }> {
  const maxNames = opts.maxNames ?? OMNI_MAX_NAMES;
  const poolSize = Math.max(1, opts.poolSize ?? OMNI_POOL_SIZE);
  const requestTimeoutMs = opts.requestTimeoutMs ?? OMNI_REQUEST_TIMEOUT_MS;
  const budgetMs = opts.budgetMs ?? OMNI_BUDGET_MS;
  const fetcher = opts.fetchRegistry ?? defaultFetcher();
  const startedAt = Date.now();
  const deadlineMs = opts.deadlineMs ?? null;

  // Distinct eligible names, first occurrence kept.
  const byKey = new Map<string, ConfusionCandidate>();
  const add = (c: ConfusionCandidate) => {
    const key = `${c.ecosystem}:${normalizeName(c.name)}`;
    if (!byKey.has(key)) byKey.set(key, c);
  };
  for (const [path, content] of files) {
    const base = baseOf(path);
    if (base === "package.json") {
      for (const dep of parsePackageJsonDeps(content)) {
        if (isNonRegistrySource(dep.spec)) {
          add({ name: dep.name, ecosystem: "npm", sourceFile: path, spec: dep.spec, line: dep.line, via: "non-registry-spec" });
        }
      }
    } else if (base === "requirements.txt" || base === "pyproject.toml") {
      for (const dep of parsePythonDirectRefs(path, content)) {
        if (isNonRegistrySource(dep.spec)) {
          add({ name: dep.name, ecosystem: "pypi", sourceFile: path, spec: dep.spec, line: dep.line, via: "non-registry-spec" });
        }
      }
    }
  }
  // pip extra-index: every manifest pip dep resolves across the
  // configured indexes, so each one is a candidate. Lockfile deps
  // are not added: a lockfile records what was resolved, not what
  // the installer will choose next time.
  if (pipHasExtraIndex(files)) {
    for (const dep of deps) {
      if (dep.ecosystem !== "pypi") continue;
      const base = baseOf(dep.sourceFile);
      if (base !== "requirements.txt" && base !== "pyproject.toml") continue;
      if (!dep.name) continue;
      const source = files.get(dep.sourceFile);
      add({
        name: dep.name,
        ecosystem: "pypi",
        sourceFile: dep.sourceFile,
        spec: null,
        line: source ? lineOf(source, dep.name) : undefined,
        via: "pip-extra-index",
      });
    }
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
    // result, never guessed. Same rule as phantom-pwned.
    if (i > 0 && (timeLeft() ?? Infinity) <= 0) break;
    const wave = toCheck.slice(i, i + poolSize);
    const results = await Promise.all(
      wave.map((dep) => {
        attempted++;
        const left = timeLeft();
        const timeout = left == null ? requestTimeoutMs : Math.min(requestTimeoutMs, Math.max(500, left));
        return lookupExists(dep.name, dep.ecosystem, fetcher, timeout);
      }),
    );
    results.forEach((check, j) => {
      const dep = wave[j];
      if (check.exists === null) {
        lookupErrors++;
        return;
      }
      checked++;
      if (!check.exists) return;
      const registry = dep.ecosystem === "npm" ? "npm" : "PyPI";
      const detail =
        dep.via === "non-registry-spec"
          ? `${dep.name} is declared with a non-registry source (${redactCredentials(dep.spec ?? "")}) but a package of the same name exists on the public ${registry} registry. If the private source ever stops providing it, or an installer resolves the name without the private source configured, the install can pull the public package instead. That public package is not yours: anyone can register a name that does not exist yet, and a name that already exists publicly is already taken.`
          : `${dep.name} is installed from a pip configuration that adds an extra index, so pip checks every configured index and installs the highest version it finds. A package of the same name exists on the public PyPI registry, so a public release with a higher version than the private one wins the install.`;
      const fix =
        dep.via === "non-registry-spec"
          ? `Rename the private package so it cannot collide with the public ${dep.name}, or pin the private source so no installer can resolve the name from the public registry.`
          : `Remove the extra index, pin ${dep.name} to the private index with --index-url only, or rename the private package so it cannot collide with the public ${dep.name}.`;
      issues.push({
        id: `supply-confusion-live-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
        title: `Dependency ${dep.name} is fetched privately but also exists on the public ${registry} registry`,
        severity: "high",
        detail,
        fix,
        category: "supply",
        file: dep.sourceFile,
        ...(dep.line !== undefined ? { line: dep.line } : {}),
      });
    });
  }

  return { issues, checked, total, capped, unavailable: attempted > 0 && checked === 0, lookupErrors };
}

// ---------------------------------------------------------------------------
// Registry config audit (.npmrc, pip.conf)
// ---------------------------------------------------------------------------

/** Risky shapes only. A private registry over https is legitimate
 *  and is never a finding; neither is an extra index over https.
 *  One finding per risky line, with the line number, so the fix
 *  points at the exact setting. */
export function scanRegistryConfig(files: Map<string, string>): PostureIssue[] {
  const findings: PostureIssue[] = [];
  const seen = new Set<string>();
  const push = (issue: PostureIssue) => {
    if (seen.has(issue.id)) return;
    seen.add(issue.id);
    findings.push(issue);
  };

  for (const [path, content] of files) {
    const base = baseOf(path);

    if (base === ".npmrc") {
      for (const entry of parseNpmrcEntries(content)) {
        const isRegistryKey = entry.key === "registry" || /^@[^/]+:registry$/.test(entry.key);
        if (isRegistryKey && /^http:\/\//i.test(entry.value)) {
          push({
            id: `supply-npmrc-http-registry-${sanitise(path)}-${entry.line}`,
            title: `npm registry URL in ${path} uses plain http`,
            severity: "high",
            detail: `${path} line ${entry.line} sets the npm registry to ${redactCredentials(entry.value)}, over plain http. Registry traffic without TLS can be read and modified in transit, so installs can be served tampered packages.`,
            fix: `Change the registry URL in ${path} to https.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
        if (entry.key === "strict-ssl" && entry.value.toLowerCase() === "false") {
          push({
            id: `supply-npmrc-strict-ssl-${sanitise(path)}-${entry.line}`,
            title: `strict-ssl is disabled in ${path}`,
            severity: "high",
            detail: `${path} line ${entry.line} sets strict-ssl=false, so npm accepts registry TLS certificates it cannot verify. That removes the protection TLS gives against a tampered registry or a middlebox serving fake packages.`,
            fix: `Remove strict-ssl=false from ${path}, or set it to true.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
        if (hasEmbeddedCredentials(entry.value)) {
          push({
            id: `supply-npmrc-credentials-${sanitise(path)}-${entry.line}`,
            title: `Credentials embedded in a URL in ${path}`,
            severity: "high",
            detail: `${path} line ${entry.line} carries a username and password inside a URL (${redactCredentials(entry.value)}). Anyone who can read the repo can read the credential, and it travels in logs and error messages that print the URL.`,
            fix: `Remove the username and password from the URL in ${path} and authenticate with an environment variable reference instead, for example \${NPM_TOKEN}.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
        const isPasswordKey = entry.key === "_password" || entry.key.endsWith(":_password");
        if (isPasswordKey && entry.value) {
          push({
            id: `supply-npmrc-credentials-${sanitise(path)}-${entry.line}`,
            title: `npm password embedded in ${path}`,
            severity: "high",
            detail: `${path} line ${entry.line} stores an npm password (${entry.key}) in the file. A committed password is a leaked credential even base64 encoded: anyone who can read the repo can decode and use it.`,
            fix: `Remove ${entry.key} from ${path} and authenticate with an environment variable reference instead, for example \${NPM_TOKEN}.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
        const isTokenKey = entry.key === "_authToken" || entry.key.endsWith(":_authToken");
        if (isTokenKey && entry.value && !entry.value.startsWith("${")) {
          push({
            id: `supply-npmrc-token-${sanitise(path)}-${entry.line}`,
            title: `Literal npm auth token in ${path}`,
            severity: "medium",
            detail: `${path} line ${entry.line} stores a literal auth token (${entry.key}) in the file instead of a variable reference. A committed token is a leaked credential: anyone who can read the repo can publish as that account.`,
            fix: `Replace the literal token in ${path} with an environment variable reference, for example \${NPM_TOKEN}, and revoke the token that was committed.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
      }
      continue;
    }

    if (base === "pip.conf" || base === ".pip.conf" || base === "pip.ini" || base === "setup.cfg" || base === "pyproject.toml") {
      for (const entry of parsePipIniEntries(content)) {
        if (!isPipOptionsEntry(entry)) continue;
        const isIndexKey = entry.key === "index-url" || entry.key === "extra-index-url";
        if (isIndexKey && /^http:\/\//i.test(entry.value)) {
          push({
            id: `supply-pip-http-index-${sanitise(path)}-${entry.line}`,
            title: `pip index URL in ${path} uses plain http`,
            severity: "high",
            detail: `${path} line ${entry.line} sets ${entry.key} to ${redactCredentials(entry.value)}, over plain http. Index traffic without TLS can be read and modified in transit, so installs can be served tampered packages.`,
            fix: `Change the index URL in ${path} to https.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
        if (entry.key === "trusted-host" && entry.value) {
          push({
            id: `supply-pip-trusted-host-${sanitise(path)}-${entry.line}`,
            title: `trusted-host disables TLS verification in ${path}`,
            severity: "high",
            detail: `${path} line ${entry.line} sets trusted-host to ${entry.value}, so pip skips TLS certificate verification for that host. That removes the protection TLS gives against a tampered index or a middlebox serving fake packages.`,
            fix: `Remove trusted-host from ${path} and serve the index over https with a valid certificate instead.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
        if (hasEmbeddedCredentials(entry.value)) {
          push({
            id: `supply-pip-credentials-${sanitise(path)}-${entry.line}`,
            title: `Credentials embedded in a URL in ${path}`,
            severity: "high",
            detail: `${path} line ${entry.line} carries a username and password inside a URL (${redactCredentials(entry.value)}). Anyone who can read the repo can read the credential, and it travels in logs and error messages that print the URL.`,
            fix: `Remove the username and password from the URL in ${path} and authenticate with an environment variable or a pip keyring instead.`,
            category: "supply",
            file: path,
            line: entry.line,
          });
        }
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Combined scan (one call site in scan.ts)
// ---------------------------------------------------------------------------

export async function scanOmniAudit(files: Map<string, string>, deps: Dependency[], opts: OmniAuditOptions = {}): Promise<OmniAuditResult> {
  const configIssues = scanRegistryConfig(files);
  const live = await scanLiveConfusion(files, deps, opts);
  return {
    issues: [...live.issues, ...configIssues],
    confusionChecked: live.checked,
    confusionTotal: live.total,
    confusionCapped: live.capped,
    confusionUnavailable: live.unavailable,
    confusionLookupErrors: live.lookupErrors,
  };
}
