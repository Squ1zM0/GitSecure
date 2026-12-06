// Phantom deps + pwned deps (Phase 22b): two ported checks.
//
// phantom-deps (hahahahahahahahah6/phantom-deps, MIT): PHANTOM, a
// dependency name that does not exist on PyPI or npm at all (the
// AI-hallucination / slopsquatting case), and NEW, a package first
// published under 30 days ago. Registry existence via GET
// pypi.org/pypi/{name}/json and registry.npmjs.org/{name}; 404 means
// PHANTOM; first-release age from PyPI upload_time_iso_8601 and npm
// time.created. Ported from src/phantom_deps/registry.py, read
// December 6, 2026.
//
// pwned-deps (mkbhardwas12/pwned-deps, Apache-2.0): whether a pinned
// lockfile version is a publicly flagged compromised release.
// Two-tier matching, ported from src/pwned_deps/advisory/extras.py:
// CONFIRMED exact (name, version) against a campaign entry is
// CRITICAL; SUSPECT package name under a compromised-maintainers
// entry with a compromise time window is HIGH (a lockfile carries no
// publish timestamp, so the version cannot be confirmed).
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
// - Bare Python imports are NOT checked: GitSecure's dep parsers
//   extract manifest and lockfile deps only, so there is no import
//   list to check. Adding a bare-import parser is a follow-up.
// - A private package served from your own registry, whose name was
//   never published on the public registry, reads as PHANTOM. The
//   finding text says so; check the name before acting.
// - The campaign file is a snapshot (see pwned-campaigns.ts).
//   Incidents after its last curation are not covered.

import type { Dependency, PostureIssue } from "./types";
import { PWNED_CAMPAIGNS, type PwnedCampaign } from "./data/pwned-campaigns";

export const PHANTOM_NEW_DAYS = 30;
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

async function lookupOne(
  name: string,
  ecosystem: "npm" | "pypi",
  fetcher: RegistryFetcher,
  timeoutMs: number,
  now: Date,
  newDays: number,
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
    if (res.status === 404) return { verdict: "phantom", ageDays: null, firstReleased: null };
    if (res.status !== 200) return { verdict: "ok", ageDays: null, firstReleased: null, error: `registry answered ${res.status}` };
    const payload = (await res.json()) as Record<string, unknown>;
    const first = ecosystem === "npm" ? npmFirstUpload(payload) : pypiFirstUpload(payload);
    // A package that exists but carries no usable first-release
    // timestamp is OK, not NEW: age cannot be judged, and an
    // unjudgeable age is never reported as a finding. Same rule as
    // upstream (first === null returns OK).
    if (first === null) return { verdict: "ok", ageDays: null, firstReleased: null };
    const ageDays = Math.floor((now.getTime() - first.getTime()) / 86_400_000);
    if (ageDays < newDays) return { verdict: "new", ageDays, firstReleased: first.toISOString().slice(0, 10) };
    return { verdict: "ok", ageDays, firstReleased: first.toISOString().slice(0, 10) };
  } catch (e) {
    clearTimeout(timer);
    // Fail open: any network failure, timeout, or malformed payload
    // is verdict OK plus an error note, never a false PHANTOM.
    return { verdict: "ok", ageDays: null, firstReleased: null, error: e instanceof Error ? e.message : "lookup failed" };
  }
}

export async function scanPhantomDeps(
  files: Map<string, string>,
  deps: Dependency[],
  opts: PhantomPwnedOptions = {},
): Promise<{ issues: PostureIssue[]; checked: number; total: number; capped: boolean; unavailable: boolean; lookupErrors: number }> {
  const newDays = opts.newDays ?? PHANTOM_NEW_DAYS;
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
  }
  const byKey = new Map<string, PhantomDep>();
  for (const dep of deps) {
    if (dep.ecosystem !== "npm" && dep.ecosystem !== "pypi") continue;
    if (!dep.name) continue;
    const key = `${dep.ecosystem}:${normalizeName(dep.name)}`;
    if (!byKey.has(key)) byKey.set(key, { name: dep.name, ecosystem: dep.ecosystem, sourceFile: dep.sourceFile, version: dep.version });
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
        return lookupOne(dep.name, dep.ecosystem, fetcher, timeout, now, newDays);
      }),
    );
    results.forEach((check, j) => {
      const dep = wave[j];
      if (check.error) lookupErrors++;
      else checked++;
      if (check.verdict === "phantom") {
        const source = files.get(dep.sourceFile);
        const needle = dep.sourceFile.endsWith(".json") ? `"${dep.name}":` : dep.name;
        const line = source ? lineOf(source, needle) : undefined;
        const registry = dep.ecosystem === "npm" ? "npm" : "PyPI";
        issues.push({
          id: `supply-phantom-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
          title: `Dependency ${dep.name} does not exist on ${registry}`,
          severity: "high",
          detail: `${dep.name} is declared as a dependency but no package of that name exists on ${registry}. A name that does not exist is the AI-hallucination case: if the name is ever registered later, installs will pull whatever the registrant publishes. If this is a private package served from your own registry, ignore this finding.`,
          fix: `Remove ${dep.name} if it is not a real package, or replace it with the package you meant.`,
          category: "supply",
          file: dep.sourceFile,
          ...(line !== undefined ? { line } : {}),
        });
      } else if (check.verdict === "new") {
        const source = files.get(dep.sourceFile);
        const needle = dep.sourceFile.endsWith(".json") ? `"${dep.name}":` : dep.name;
        const line = source ? lineOf(source, needle) : undefined;
        const registry = dep.ecosystem === "npm" ? "npm" : "PyPI";
        issues.push({
          id: `supply-new-package-${sanitise(dep.sourceFile)}-${sanitise(dep.name)}`,
          title: `Dependency ${dep.name} was first published ${check.ageDays} ${check.ageDays === 1 ? "day" : "days"} ago`,
          severity: "medium",
          detail: `${dep.name} exists on ${registry} but was first published on ${check.firstReleased}, under ${newDays} days ago. A brand-new package has no track record yet, which is the window slopsquatting and typosquats live in. Check it is the package you meant before trusting it.`,
          fix: `Confirm ${dep.name} is the package you meant, pin the version, and review what it runs at install time.`,
          category: "supply",
          file: dep.sourceFile,
          ...(line !== undefined ? { line } : {}),
        });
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
