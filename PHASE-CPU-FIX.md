# GitSecure CPU fix — finished-report cache, dedup, rate limits

Date: 2026-12-07. Reason: Vercel Hobby deployments paused Dec 7 2026
09:49 MST — Fluid Active CPU 4h17m / 4h. GitSecure was 2h43m (64%),
from burst-driven repeat scans (~11.5 s Active CPU per scan), not cron.

## What changed

| File | Change |
|---|---|
| `src/lib/report-cache.ts` (new) | Finished-report cache on the existing Upstash Redis store. Key `gs:report:v1:{owner}:{repo}:{headSha}`, 7-day TTL, 5 MB cap, strict validation on load. Same env pair as scan-state (`UPSTASH_REDIS_REST_URL`/`TOKEN`, fallback `KV_REST_API_URL`/`TOKEN`); Noop when unset. Store failure never fails a scan. |
| `src/lib/scan-rate-limit.ts` (new) | Per-IP fixed-window limits: 10 new scans/IP/hour + 60 s per-repo cooldown; 120 chunk continuations/IP/hour; 60 MCP transport calls/IP/hour. Plain-English 429s with Retry-After. In-memory per instance; the cache is the cross-instance layer. |
| `src/lib/chunks.ts` | `runScanLoop` now: dedup → cache lookup → rate limit → scan. Saves finished reports to cache on done. Test-only `setAdvanceScanForTests` driver override (same pattern as `setRemoteHeadResolverForTests`). |
| `src/lib/types.ts` | `FullReport.cached?: boolean` — true only on the copy served from cache. |
| `src/app/api/scan/[owner]/[repo]/route.ts` | Passes client IP into `runScanLoop` (cache + limit live there). |
| `src/app/api/scan/start/route.ts` | Cache lookup first — a hit answers as a finished `done` NDJSON result line, which the page driver already handles. Cache miss charges the new-scan budget, then the HEAD chunk runs. |
| `src/app/api/scan/chunk/route.ts` | Chunk budget check per call; saves the finished report from the assemble chunk to cache. |
| `src/lib/mcp.ts`, `src/app/mcp/route.ts`, `src/app/api/mcp/route.ts` | Client IP threaded into scan tools (same cache + limit); POST/DELETE transport calls charge the MCP bucket. GET HTML guide copy updated for the cache (see copy row). |
| `src/lib/mcp.ts`, `README.md`, `src/app/layout.tsx`, `src/lib/chunks.ts` (comment), `src/app/mcp/guide.ts`, `src/app/page.tsx`, `src/lib/types.ts` (comment) | Copy honesty: "finished reports are never stored" → cached up to 7 days per HEAD, redacted fragments only, never a full secret. Guide `get_report` section now says it returns the cached report when the repo has not changed, fresh scan when it has. `scripts/test-mcp.ts` guide check updated to assert "never stored in full" + "cached for up to 7 days". Scoring, detectors, report content, cursor protocol, and error kinds/messages unchanged. |
| `scripts/test-cpu-fix.ts` (new), `package.json` | `npm run test:cpu-fix` — 51 checks, all passing (see below). |
| `src/lib/scan.ts` (`buildLimits` line) | Unchanged on purpose: "No secret is ever stored … or shown in full" is about full secret values. The cache stores only the already-public report (redacted fragments, first 4 chars … last 2), never a full secret. |

## How the cache works

1. Fresh scan (GET, MCP, or page `POST /api/scan/start`): resolve the
   live HEAD cheaply (one git info/refs round trip, no GitHub REST
   quota), then `GET gs:report:v1:{owner}:{repo}:{headSha}`.
2. Hit → return the report immediately with `cached: true`. Cost:
   ~0 CPU, no rate-limit charge.
3. Miss → charge the new-scan budget (10/IP/hour + 60 s per-repo
   cooldown), run the full scan, save the finished report on done
   (best-effort; a failed save never changes the returned report).
4. HEAD moved → key misses → fresh scan. TTL 7 days
   (`REPORT_CACHE_TTL_SECONDS` = `SCAN_STATE_TTL_SECONDS`).
5. Concurrent identical fresh scans in one instance share one run
   (in-memory single-flight map); the cache covers other instances.
6. Store down or unprovisioned → behaves exactly as before the fix
   (full scan, honest limits lines unchanged).

## Rate limits chosen

- New scans: 10 per IP per hour, plus a 60 s cooldown per IP + repo.
  A cached repeat never counts. Real users scan a handful of repos;
  the cap only bites a burst or a loop.
- Chunk continuations: 120 per IP per hour (a big repo can take
  dozens of chunks).
- MCP transport: 60 per IP per hour (POST/DELETE only).
- All 429s are plain-English with a retry time; the page driver
  already fails fast on 429 instead of retrying.

## Env vars needed on deploy

None new. The cache reuses the scan-state store's env vars, which
production already has: the `gitsecure-scan-state` Upstash Redis
store was provisioned via the Vercel Marketplace on 2026-11-27 and
its `KV_REST_API_URL` / `KV_REST_API_TOKEN` are auto-injected on
deploy. No secret values were read or changed here. If the store
were ever unlinked, the code degrades to Noop (full scans, no
cache) — it never fails a scan.

## Tests

- `npm run test:cpu-fix` — 51/51 PASS (exit 0). Covers: cache
  round-trip + validation + activation rule + Upstash adapter
  against a fake server; second scan of an unchanged HEAD returns
  the cached report without re-running the scan (driver calls stay
  at 1); moved HEAD re-runs; concurrent identical scans share one
  run; 10 new scans/IP allowed, 11th is 429 and never scans
  (loop level and GET route level); chunk bucket 120/hour;
  store-down degrades to a normal scan.
- `npx tsc --noEmit` — exit 0. `npm run build` — exit 0.
- Existing suite (files touched): `test:cursor-phase9`,
  `test:phase17-worker-c` (81 checks), `test:phase21-resume`
  (28/28), `test:phase24-resume` (82 checks),
  `test:resilience-phase15`, `test:phase24-progress` (61 checks) —
  all exit 0. `test:mcp` needs a live production server
  (`npm run build && npm start`); re-run it against the deployed
  build after push.

## Verify live after deploy

1. Scan a repo twice in a row (page, API, or MCP). Second scan
   should return instantly with `"cached": true` in the JSON.
2. Vercel Observability for `gitsecure` → Functions: the second
   identical scan should show ~0 Active CPU (only the tip + cache
   read); repeat-scan CPU should drop to near zero overall.
3. Usage page → Fluid Active CPU: daily burn should fall to the
   cost of genuinely new HEADs only. The Nov 26–28 / Dec 6–7
   pattern (repeat scans of the same repos) cannot recur at the
   old rate — a repeat scan costs one tip lookup, not a full scan.
4. Abuse check: 11 fresh scans of 11 different repos from one IP
   within an hour → the 11th answers 429 with a plain-English
   message and a retry time. A repeat scan of an unchanged repo
   still answers 200 (cached, uncharged).
5. Confirm no behaviour change for a moved HEAD: push a commit,
   re-scan, fresh report with the new commit sha and no `cached`
   flag.

## Not done here (out of scope)

- No push, no deploy (deployments are paused until the Vercel Pro
  upgrade lands; the main agent pushes after this).
- motdhvacr polling (`/api/bugs` ~1/min) and the Etsy Blob store
  are separate burn sources, untouched here.
- The in-memory rate limiter is per-instance; a determined
  distributed burst would need a store-backed limiter. The cache
  makes that burst cheap anyway (repeats are cache hits).
