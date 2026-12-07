// GitSecure CPU fix - per-IP rate limiting on the scan entry
// points.
//
// WHY: the Fluid CPU burn was burst-driven repeat scans, not
// cron. A single address could start unlimited full scans (each
// ~11.5 s of Active CPU) and burn the shared Hobby budget in a
// day. This module caps that at a level no real user hits, while
// a cached repeat scan never counts at all - the driver checks
// the finished-report cache BEFORE charging the bucket (see
// chunks.ts), so re-reading an unchanged repo is always free.
//
// LIMITS (generous on purpose - real users scan a handful of
// repos; the cap only bites a burst or a loop):
//   - New scans: 10 per IP per hour, plus a 60 s cooldown per
//     IP + repo (no re-scanning the same repo twice in a minute).
//   - Chunk continuations: 120 per IP per hour. A big repo can
//     take dozens of chunks; 120 leaves ample headroom.
//   - MCP transport calls: 60 per IP per hour. list_checks and
//     the HTML guide are not counted (the guide is a static page;
//     list_checks runs no scan).
//
// SHAPE: fixed windows in process memory. Serverless instances
// each hold their own counters, so this is a per-instance brake,
// not a global quota - the finished-report cache is the
// cross-instance layer. A 429 here is a plain-English error with
// a Retry-After, never a crash, and the browser driver already
// treats a 429 as "fail fast, do not retry" (ScanProgress.tsx).
// The GitHub-side limit (60 unauthenticated requests/hour,
// rate-limit.ts) is unchanged and separate.

export const NEW_SCAN_LIMIT = 10;
export const NEW_SCAN_WINDOW_MS = 3_600_000;
export const NEW_SCAN_REPO_COOLDOWN_MS = 60_000;
export const CHUNK_LIMIT = 120;
export const CHUNK_WINDOW_MS = 3_600_000;
export const MCP_LIMIT = 60;
export const MCP_WINDOW_MS = 3_600_000;

/** Extract the client IP from a request. Vercel sets
 *  x-forwarded-for (first entry is the client); x-real-ip is the
 *  fallback. "unknown" is its own bucket - it can only ever
 *  throttle callers with no forwarding headers at all. */
export function clientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim();
    if (first) return first;
  }
  const real = req.headers.get("x-real-ip");
  if (real?.trim()) return real.trim();
  return "unknown";
}

export interface RateLimitDecision {
  allowed: boolean;
  /** Seconds until the caller may retry (0 when allowed). */
  retryAfterSeconds: number;
}

interface WindowState {
  windowStartMs: number;
  count: number;
}

/** One bucket family: fixed windows keyed by an arbitrary string.
 *  Prunes expired windows lazily when the map grows, so a long-lived
 *  instance cannot grow it without bound. */
class FixedWindowBucket {
  private windows = new Map<string, WindowState>();

  check(key: string, limit: number, windowMs: number, now: number): RateLimitDecision {
    if (this.windows.size > 10_000) {
      for (const [k, w] of this.windows) {
        if (now - w.windowStartMs >= windowMs) this.windows.delete(k);
      }
    }
    const existing = this.windows.get(key);
    if (!existing || now - existing.windowStartMs >= windowMs) {
      this.windows.set(key, { windowStartMs: now, count: 1 });
      return { allowed: true, retryAfterSeconds: 0 };
    }
    if (existing.count >= limit) {
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.windowStartMs + windowMs - now) / 1000));
      return { allowed: false, retryAfterSeconds };
    }
    existing.count += 1;
    return { allowed: true, retryAfterSeconds: 0 };
  }

  /** Test helper: forget every window. */
  reset(): void {
    this.windows.clear();
  }
}

const newScanBucket = new FixedWindowBucket();
const chunkBucket = new FixedWindowBucket();
const mcpBucket = new FixedWindowBucket();
/** Last new-scan start per IP + repo, for the cooldown. */
const repoCooldown = new Map<string, number>();

/** Charge one new scan to an IP's hourly budget and enforce the
 *  per-repo cooldown. Call only when a full scan is actually
 *  about to start (after the cache lookup misses) - a cached
 *  repeat never reaches here. On allow, the attempt is recorded;
 *  on deny, nothing is recorded. */
export function checkNewScan(
  ip: string,
  repoKey: string,
  now: number = Date.now(),
): RateLimitDecision {
  const cooldownKey = `${ip}|${repoKey}`;
  const last = repoCooldown.get(cooldownKey);
  if (last !== undefined && now - last < NEW_SCAN_REPO_COOLDOWN_MS) {
    return {
      allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((NEW_SCAN_REPO_COOLDOWN_MS - (now - last)) / 1000)),
    };
  }
  const decision = newScanBucket.check(`new:${ip}`, NEW_SCAN_LIMIT, NEW_SCAN_WINDOW_MS, now);
  if (!decision.allowed) return decision;
  repoCooldown.set(cooldownKey, now);
  return decision;
}

/** Charge one chunk continuation to an IP's hourly budget. */
export function checkChunk(ip: string, now: number = Date.now()): RateLimitDecision {
  return chunkBucket.check(`chunk:${ip}`, CHUNK_LIMIT, CHUNK_WINDOW_MS, now);
}

/** Charge one MCP transport call to an IP's hourly budget. */
export function checkMcp(ip: string, now: number = Date.now()): RateLimitDecision {
  return mcpBucket.check(`mcp:${ip}`, MCP_LIMIT, MCP_WINDOW_MS, now);
}

/** Plain-English 429 copy. `what` names what was capped so the
 *  caller can say it honestly ("new scans", "scan chunks",
 *  "MCP requests"). */
export function newScanRateLimitMessage(retryAfterSeconds: number): string {
  const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  return `Too many new scans from this address - GitSecure lets each visitor start ${NEW_SCAN_LIMIT} new scans an hour so one address can't burn the shared scan budget. Try again in about ${minutes} minute${minutes === 1 ? "" : "s"} - and re-scanning a repo whose code hasn't changed is instant, because the last report for that exact version is kept for 7 days.`;
}

export function chunkRateLimitMessage(retryAfterSeconds: number): string {
  const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  return `Too many scan chunks from this address in the last hour - try again in about ${minutes} minute${minutes === 1 ? "" : "s"}. A scan that is already running picks up from its cursor, so nothing is lost.`;
}

export function mcpRateLimitMessage(retryAfterSeconds: number): string {
  const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  return `Too many MCP requests from this address in the last hour - try again in about ${minutes} minute${minutes === 1 ? "" : "s"}.`;
}

/** Test helper: forget every window and cooldown. */
export function resetScanRateLimitsForTests(): void {
  newScanBucket.reset();
  chunkBucket.reset();
  mcpBucket.reset();
  repoCooldown.clear();
}
