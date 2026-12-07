// GitSecure CPU fix - persistent finished-report cache.
//
// THE HOLE IT CLOSES: every scan re-ran the full scan from scratch,
// even for a repo whose HEAD had not moved since the last scan.
// The per-commit history cache (history.ts) is in-memory only, so a
// cold start or a different serverless instance lost it; the
// scan-state store (scan-state.ts) holds IN-PROGRESS findings only
// and deletes them when the scan finishes. A burst of repeat scans
// of the same repos - the Nov 26-28 and Dec 6-7 spikes that pushed
// Fluid Active CPU to 4h17m against the 4h Hobby limit - paid the
// full ~11.5 s of Active CPU per scan, every time.
//
// WHAT IS STORED: one document per finished report, keyed by
// owner/repo/HEAD sha:
//
//   gs:report:v1:{owner}:{repo}:{headSha}
//
// The value is the finished FullReport exactly as the API returns
// it - redacted secret fragments only, never a full secret, never
// file contents beyond what the report already contains. A report
// for a moved HEAD can never be served for another HEAD: the key
// carries the sha, and the validator re-checks owner/repo/commit
// on load. TTL is 7 days, matching SCAN_STATE_TTL_SECONDS; a
// report is also only ever served for the exact HEAD the tip
// check just resolved, so a repo that moves gets a fresh scan.
//
// INERT UNTIL PROVISIONED: the store activates ONLY when the same
// Upstash Redis REST pair the scan-state store uses is present -
// UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN, falling back
// to KV_REST_API_URL + KV_REST_API_TOKEN (Vercel Marketplace,
// auto-injected - the gitsecure-scan-state store provisioned
// 2026-11-27 already injects these into production, so no new
// env var is needed). With no pair set, getReportCacheStore()
// returns NoopReportCacheStore and scans behave exactly as today.
//
// DEGRADATION: a store failure (network error, non-2xx, timeout,
// over-quota) must NEVER fail a scan. Every store call in the
// driver is best-effort (see chunks.ts): a failed load reads as
// "no cached report", a failed save is swallowed, and the scan
// runs and returns exactly as it would with no cache.
//
// SIZE BOUND: a finished report is bounded the same way stored
// scan state is (5 MB). Anything past it is not cached - the scan
// still returns the report, it just is not stored.

import { SCAN_STATE_TTL_SECONDS } from "./scan-state";
import type { FullReport } from "./types";

/** Finished-report cache TTL, in seconds - same 7-day backstop
 *  as the in-progress scan state. */
export const REPORT_CACHE_TTL_SECONDS = SCAN_STATE_TTL_SECONDS;
/** Per-call timeout: a slow store must never eat a scan's budget. */
export const REPORT_CACHE_STORE_TIMEOUT_MS = 5000;
/** Safety bound for a stored report. Worst case observed live
 *  (Phase 5): DefinitelyTyped, 403 secrets, ≈ 400 KB. The bound
 *  sits far above that; anything past it is not cached, never
 *  trusted, never a crash. */
export const REPORT_CACHE_MAX_BYTES = 5_000_000;

const SHA_RE = /^[0-9a-f]{40}$/;

/** Key for one finished report. Owner/repo come from the
 *  validated scan request and headSha is 40-hex, so the key is
 *  safe to use verbatim. Distinct prefix from the scan-state keys
 *  (gs:scan:v1:...) so the loop's delete-at-assemble of in-progress
 *  state can never delete a finished report. */
export function reportCacheKey(owner: string, repo: string, headSha: string): string {
  return `gs:report:v1:${owner}:${repo}:${headSha}`;
}

/** Validate a stored value on load. A corrupt, oversized, or
 *  mismatched value is "no cached report" - never a crash, never
 *  trusted. The report must be a finished full report for exactly
 *  the owner/repo/HEAD asked for, with the arrays the API returns.
 *  Returns the report with `cached` unset - the caller marks the
 *  copy it serves, so a stored document never claims to be cached
 *  before it is served as one. */
export function validateCachedReport(
  value: unknown,
  owner: string,
  repo: string,
  headSha: string,
): FullReport | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const r = value as Record<string, unknown>;
  if (r.kind !== "full") return null;
  if (r.owner !== owner || r.repo !== repo || r.commit !== headSha) return null;
  if (typeof r.commit !== "string" || !SHA_RE.test(r.commit)) return null;
  if (typeof r.branch !== "string" || r.branch.length === 0) return null;
  if (typeof r.score !== "number" || !Number.isFinite(r.score)) return null;
  if (typeof r.grade !== "string" || typeof r.summary !== "string") return null;
  if (typeof r.scannedAt !== "string") return null;
  if (!Array.isArray(r.secrets) || !Array.isArray(r.frameworks) || !Array.isArray(r.dependencies)) return null;
  if (!Array.isArray(r.vulnerabilities) || !Array.isArray(r.posture) || !Array.isArray(r.limits)) return null;
  if (typeof r.counts !== "object" || r.counts === null) return null;
  if (typeof r.scoreDetail !== "object" || r.scoreDetail === null) return null;
  if (typeof r.allowlist !== "object" || r.allowlist === null) return null;
  if (Buffer.byteLength(JSON.stringify(value), "utf8") > REPORT_CACHE_MAX_BYTES) return null;
  const { cached: _ignored, ...rest } = value as unknown as FullReport & { cached?: unknown };
  void _ignored;
  return rest as FullReport;
}

export interface ReportCacheStore {
  load(key: string): Promise<FullReport | null>;
  save(key: string, report: FullReport, ttlSeconds?: number): Promise<void>;
}

/** Default when no env vars are set: every method resolves
 *  immediately. Scans behave exactly as today (plus the rate
 *  limit and dedup, which do not need the store). */
export class NoopReportCacheStore implements ReportCacheStore {
  async load(_key: string): Promise<FullReport | null> {
    return null;
  }
  async save(_key: string, _report: FullReport, _ttlSeconds?: number): Promise<void> {
    return;
  }
}

/** Test-only in-memory store (never wired in production). Stores
 *  the JSON round-tripped, like a real store, so validation is
 *  exercised; honours TTL so expiry can be tested with a short
 *  default TTL. */
export class MemoryReportCacheStore implements ReportCacheStore {
  private map = new Map<string, { json: string; expiresAtMs: number }>();
  constructor(private defaultTtlSeconds: number = REPORT_CACHE_TTL_SECONDS) {}
  async load(key: string): Promise<FullReport | null> {
    const entry = this.map.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAtMs) {
      this.map.delete(key);
      return null;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(entry.json) as unknown;
    } catch {
      return null;
    }
    // Owner/repo/HEAD are embedded in the key; the validator
    // re-checks them from the stored report itself.
    // Key shape: gs:report:v1:{owner}:{repo}:{headSha}
    const parts = key.split(":");
    const owner = parts[3] ?? "";
    const repo = parts[4] ?? "";
    const headSha = parts[5] ?? "";
    return validateCachedReport(parsed, owner, repo, headSha);
  }
  async save(key: string, report: FullReport, ttlSeconds?: number): Promise<void> {
    const json = JSON.stringify(report);
    if (Buffer.byteLength(json, "utf8") > REPORT_CACHE_MAX_BYTES) return;
    this.map.set(key, {
      json,
      expiresAtMs: Date.now() + (ttlSeconds ?? this.defaultTtlSeconds) * 1000,
    });
  }
  /** Test helper: how many reports are currently stored. */
  size(): number {
    return this.map.size;
  }
}

export interface UpstashRestConfig {
  url: string;
  token: string;
  timeoutMs?: number;
}

/** Upstash Redis via the REST API, plain fetch - no SDK, no new
 *  dependency. Same body-style commands as scan-state.ts:
 *  ["GET", key], ["SET", key, json, "EX", ttl]. Any non-2xx, error
 *  field, or timeout throws - the caller treats that as "cache
 *  unavailable" and degrades, never as a scan failure. The token
 *  is a Bearer token with full access to one single-purpose
 *  database holding only finished reports (redacted fragments
 *  only); it is server-side only - never in client code, never
 *  committed. */
export class UpstashReportCacheStore implements ReportCacheStore {
  constructor(private config: UpstashRestConfig) {}

  private async command<T>(args: unknown[]): Promise<T> {
    const timeoutMs = this.config.timeoutMs ?? REPORT_CACHE_STORE_TIMEOUT_MS;
    let res: Response;
    try {
      res = await fetch(this.config.url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.config.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(args),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw new Error(`Report cache unreachable: ${err instanceof Error ? err.message : "fetch failed"}`);
    }
    if (!res.ok) throw new Error(`Report cache answered ${res.status}`);
    let body: unknown;
    try {
      body = (await res.json()) as unknown;
    } catch {
      throw new Error("Report cache answered with unreadable JSON");
    }
    if (typeof body === "object" && body !== null && "error" in body && (body as { error?: unknown }).error != null) {
      throw new Error(`Report cache error: ${String((body as { error: unknown }).error)}`);
    }
    if (typeof body !== "object" || body === null || !("result" in body)) {
      throw new Error("Report cache answered without a result");
    }
    return (body as { result: T }).result;
  }

  async load(key: string): Promise<FullReport | null> {
    const result = await this.command<string | null>(["GET", key]);
    if (result == null) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(result) as unknown;
    } catch {
      return null;
    }
    // Key shape: gs:report:v1:{owner}:{repo}:{headSha}
    const parts = key.split(":");
    const owner = parts[3] ?? "";
    const repo = parts[4] ?? "";
    const headSha = parts[5] ?? "";
    return validateCachedReport(parsed, owner, repo, headSha);
  }

  async save(key: string, report: FullReport, ttlSeconds: number = REPORT_CACHE_TTL_SECONDS): Promise<void> {
    const json = JSON.stringify(report);
    if (Buffer.byteLength(json, "utf8") > REPORT_CACHE_MAX_BYTES) return;
    const result = await this.command<string>(["SET", key, json, "EX", String(ttlSeconds)]);
    if (result !== "OK") throw new Error(`Report cache did not confirm the write (got ${String(result)})`);
  }
}

/** Resolve the cache store for this process. Activates ONLY when
 *  a complete REST pair is present - the SAME pair the scan-state
 *  store uses, so no new env var is needed: prefer the
 *  Upstash-console names (UPSTASH_REDIS_REST_URL /
 *  UPSTASH_REDIS_REST_TOKEN); fall back to the Vercel Marketplace
 *  names (KV_REST_API_URL / KV_REST_API_TOKEN, auto-injected). A
 *  half pair (URL without token, or vice versa) is the same as no
 *  pair - NoopReportCacheStore. `env` is injectable so tests can
 *  prove the activation rule without touching process.env. */
export function getReportCacheStore(env: NodeJS.ProcessEnv = process.env): ReportCacheStore {
  const upstashUrl = env.UPSTASH_REDIS_REST_URL;
  const upstashToken = env.UPSTASH_REDIS_REST_TOKEN;
  if (upstashUrl && upstashToken) return new UpstashReportCacheStore({ url: upstashUrl, token: upstashToken });
  const kvUrl = env.KV_REST_API_URL;
  const kvToken = env.KV_REST_API_TOKEN;
  if (kvUrl && kvToken) return new UpstashReportCacheStore({ url: kvUrl, token: kvToken });
  return new NoopReportCacheStore();
}
