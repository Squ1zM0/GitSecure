// GitSecure CPU fix tests.
// Run: npm run test:cpu-fix
//
// Proves, without any live GitHub call:
//   1. Cache round-trip: a finished report saved for a HEAD is
//      returned for that HEAD, rejected for another HEAD/owner,
//      and rejected when corrupt; the store activates only with a
//      complete Upstash/KV env pair, and the Upstash REST adapter
//      round-trips against a fake Upstash server.
//   2. Loop cache (a): a second runScanLoop of an unchanged HEAD
//      returns the cached report WITHOUT re-running the scan
//      (driver invocation count stays at 1); a moved HEAD re-runs.
//   3. Dedup: two concurrent identical fresh scans share one run
//      (driver invoked once); a later sequential scan runs again.
//   4. Rate limit (b): 10 new scans per IP per hour are allowed,
//      the 11th answers 429 and never runs the scan; the per-repo
//      60 s cooldown bites a same-repo re-scan; another IP is
//      unaffected. The chunk bucket allows 120/hour, then 429s.
//      Route level: the GET scan API enforces the same 429.
//   5. Store-down (c): a cache store whose load/save both throw
//      degrades to a normal scan - report still returned, no
//      throw, nothing cached.
//
// Fixture discipline (Phase 14): no literal secret-pattern string
// is committed anywhere in this file. The canned report is built
// offline with assembleReport over an empty HEAD (no dependencies,
// so the OSV check returns immediately with no network).

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  lookupCachedReportForScan,
  runScanLoop,
  saveFinishedReportToCache,
  setAdvanceScanForTests,
} from "../src/lib/chunks";
import {
  getReportCacheStore,
  reportCacheKey,
  validateCachedReport,
  MemoryReportCacheStore,
  NoopReportCacheStore,
  UpstashReportCacheStore,
  type ReportCacheStore,
} from "../src/lib/report-cache";
import {
  checkChunk,
  checkNewScan,
  checkMcp,
  clientIp,
  resetScanRateLimitsForTests,
  NEW_SCAN_LIMIT,
  CHUNK_LIMIT,
} from "../src/lib/scan-rate-limit";
import { assembleReport, ScanError } from "../src/lib/scan";
import { setRemoteHeadResolverForTests } from "../src/lib/history";
import { emptyAllowlistState } from "../src/lib/allowlist";
import { GET } from "../src/app/api/scan/[owner]/[repo]/route";
import type { FullReport, HeadPartial } from "../src/lib/types";

let failures = 0;
function check(name: string, ok: boolean, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` — ${extra}` : ""}`);
  if (!ok) failures++;
}

const HEAD_A = "0123456789abcdef0123456789abcdef01234567";
const HEAD_B = "fedcba9876543210fedcba9876543210fedcba98";

function emptyHead(owner: string, repo: string, headSha: string): HeadPartial {
  return {
    owner,
    repo,
    branch: "main",
    headSha,
    filesScanned: 0,
    filesTotal: 0,
    treeTruncated: false,
    tarballFallback: false,
    secrets: [],
    frameworks: [],
    dependencies: [],
    posture: [],
    unpinnedCount: 0,
    allowlist: emptyAllowlistState(),
    historyMethod: "git",
    retainedIncomplete: false,
  };
}

async function cannedReport(owner: string, repo: string, headSha: string): Promise<FullReport> {
  return assembleReport(emptyHead(owner, repo, headSha), {
    findings: [],
    commitsScanned: 0,
    ok: true,
    method: "git",
    note: null,
  });
}

function stubHead(headSha: string) {
  setRemoteHeadResolverForTests(async () => ({ ok: true, branch: "main", headSha, gitRequests: 1 }));
}

function resetOverrides() {
  setAdvanceScanForTests(null);
  setRemoteHeadResolverForTests(null);
  resetScanRateLimitsForTests();
}

async function testCacheStore() {
  console.log("--- cache store ---");
  const report = await cannedReport("acme", "widget", HEAD_A);
  check("canned report builds offline", report.commit === HEAD_A && report.score >= 0);

  // Activation rule: no pair -> Noop; half pair -> Noop; full pair -> Upstash.
  check("no env pair -> NoopStore", getReportCacheStore({}) instanceof NoopReportCacheStore);
  check(
    "half pair -> NoopStore",
    getReportCacheStore({ KV_REST_API_URL: "https://example.invalid" }) instanceof NoopReportCacheStore,
  );
  check(
    "KV pair -> Upstash store",
    getReportCacheStore({ KV_REST_API_URL: "https://example.invalid", KV_REST_API_TOKEN: "t" }) instanceof
      UpstashReportCacheStore,
  );
  check(
    "Upstash pair -> Upstash store",
    getReportCacheStore({ UPSTASH_REDIS_REST_URL: "https://example.invalid", UPSTASH_REDIS_REST_TOKEN: "t" }) instanceof
      UpstashReportCacheStore,
  );

  // Round-trip through the memory store.
  const mem = new MemoryReportCacheStore();
  await saveFinishedReportToCache("acme", "widget", report, mem);
  const loaded = await mem.load(reportCacheKey("acme", "widget", HEAD_A));
  check("memory store round-trips the report", loaded !== null && loaded.commit === HEAD_A);
  check("stored copy carries no cached flag", (loaded as { cached?: unknown } | null)?.cached === undefined);
  check("missing HEAD -> null", (await mem.load(reportCacheKey("acme", "widget", HEAD_B))) === null);

  // Validation rejects mismatches and corruption.
  check("wrong owner rejected", validateCachedReport(report, "other", "widget", HEAD_A) === null);
  check("wrong HEAD rejected", validateCachedReport(report, "acme", "widget", HEAD_B) === null);
  check("wrong kind rejected", validateCachedReport({ ...report, kind: "partial" }, "acme", "widget", HEAD_A) === null);
  check("null rejected", validateCachedReport(null, "acme", "widget", HEAD_A) === null);
  check("oversize rejected", validateCachedReport({ ...report, summary: "x".repeat(6_000_000) }, "acme", "widget", HEAD_A) === null);
}

async function testLoopCache() {
  console.log("--- loop cache + dedup ---");
  const mem = new MemoryReportCacheStore();
  const canned = await cannedReport("acme", "widget", HEAD_A);
  let driverCalls = 0;
  setAdvanceScanForTests(async () => {
    driverCalls++;
    return { status: "done", report: canned };
  });
  stubHead(HEAD_A);
  try {
    const first = await runScanLoop("acme", "widget", { cache: mem, budgetMs: 5_000 });
    check("first scan runs the driver", first.status === "done" && driverCalls === 1, `calls=${driverCalls}`);
    check("first report is not cached", first.status === "done" && first.report?.cached !== true);
    check("first scan saved the report", mem.size() === 1, `size=${mem.size()}`);

    const second = await runScanLoop("acme", "widget", { cache: mem, budgetMs: 5_000 });
    check("second scan of unchanged HEAD returns cached report", second.status === "done" && second.report?.cached === true);
    check("second scan did NOT re-run the driver", driverCalls === 1, `calls=${driverCalls}`);
    check(
      "cached report matches the scanned one",
      second.status === "done" && second.report?.commit === HEAD_A && second.report?.score === canned.score,
    );

    // HEAD moves -> cache misses, driver runs again.
    stubHead(HEAD_B);
    const cannedB = await cannedReport("acme", "widget", HEAD_B);
    setAdvanceScanForTests(async () => {
      driverCalls++;
      return { status: "done", report: cannedB };
    });
    const third = await runScanLoop("acme", "widget", { cache: mem, budgetMs: 5_000 });
    check("moved HEAD re-runs the scan", third.status === "done" && third.report?.cached !== true && driverCalls === 2);
    check("moved HEAD report cached under the new HEAD", mem.size() === 2, `size=${mem.size()}`);

    // Lookup helper: miss when the tip cannot be resolved.
    setRemoteHeadResolverForTests(async () => ({ ok: false, reason: "not-found", gitRequests: 1 }));
    check("unresolvable tip -> lookup miss", (await lookupCachedReportForScan("acme", "widget", { cache: mem })) === null);
  } finally {
    resetOverrides();
  }

  // Dedup: two concurrent identical fresh scans share one run.
  // (No cache/store overrides, so dedup is active; the driver has
  // an artificial delay so the second call lands while the first
  // is still running.)
  const cannedDedup = await cannedReport("acme", "dedup", HEAD_A);
  let dedupCalls = 0;
  setAdvanceScanForTests(async () => {
    dedupCalls++;
    await new Promise((r) => setTimeout(r, 80));
    return { status: "done", report: cannedDedup };
  });
  stubHead(HEAD_A);
  try {
    const [a, b] = await Promise.all([
      runScanLoop("acme", "dedup", { budgetMs: 5_000 }),
      runScanLoop("acme", "dedup", { budgetMs: 5_000 }),
    ]);
    check("concurrent identical scans share one run", dedupCalls === 1, `calls=${dedupCalls}`);
    check("both callers get the report", a.status === "done" && b.status === "done");
    const c = await runScanLoop("acme", "dedup", { budgetMs: 5_000 });
    check("later sequential scan runs again (dedup entry cleared)", dedupCalls === 2 && c.status === "done", `calls=${dedupCalls}`);
  } finally {
    resetOverrides();
  }
}

async function testRateLimit() {
  console.log("--- rate limit ---");
  check("clientIp takes first x-forwarded-for", clientIp(new Request("https://x/", { headers: { "x-forwarded-for": "1.2.3.4, 5.6.7.8" } })) === "1.2.3.4");
  check("clientIp falls back to x-real-ip", clientIp(new Request("https://x/", { headers: { "x-real-ip": "9.9.9.9" } })) === "9.9.9.9");
  check("clientIp without headers is unknown", clientIp(new Request("https://x/")) === "unknown");

  // Unit level: new-scan bucket.
  resetScanRateLimitsForTests();
  const ip = "203.0.113.7";
  let allowed = 0;
  for (let i = 0; i < NEW_SCAN_LIMIT; i++) {
    if (checkNewScan(ip, `acme/repo${i}`).allowed) allowed++;
  }
  check(`${NEW_SCAN_LIMIT} new scans per IP allowed`, allowed === NEW_SCAN_LIMIT, `allowed=${allowed}`);
  const denied = checkNewScan(ip, "acme/repo-next");
  check("11th new scan denied with a retry-after", !denied.allowed && denied.retryAfterSeconds > 0, `retry=${denied.retryAfterSeconds}`);
  check("other IP unaffected", checkNewScan("203.0.113.8", "acme/repo-next").allowed);
  // Per-repo cooldown: same IP + same repo inside 60 s.
  resetScanRateLimitsForTests();
  check("first scan of a repo allowed", checkNewScan(ip, "acme/widget").allowed);
  const cool = checkNewScan(ip, "acme/widget");
  check("same repo within 60 s denied by cooldown", !cool.allowed && cool.retryAfterSeconds > 0 && cool.retryAfterSeconds <= 60);
  check("different repo in the same minute allowed", checkNewScan(ip, "acme/other").allowed);

  // Chunk + MCP buckets.
  resetScanRateLimitsForTests();
  let chunkAllowed = 0;
  for (let i = 0; i < CHUNK_LIMIT; i++) if (checkChunk(ip).allowed) chunkAllowed++;
  check(`${CHUNK_LIMIT} chunks per IP allowed`, chunkAllowed === CHUNK_LIMIT, `allowed=${chunkAllowed}`);
  check("121st chunk denied", !checkChunk(ip).allowed);
  check("MCP bucket allows a first call", checkMcp(ip).allowed);

  // Loop level: 10 fresh scans allowed, the 11th is a 429 and the
  // driver never runs for it. Distinct repos so no cache hit can
  // absorb the charge (the loop uses the Noop cache here).
  resetScanRateLimitsForTests();
  const canned = await cannedReport("acme", "rl", HEAD_A);
  let driverCalls = 0;
  setAdvanceScanForTests(async () => {
    driverCalls++;
    return { status: "done", report: canned };
  });
  stubHead(HEAD_A);
  try {
    for (let i = 0; i < NEW_SCAN_LIMIT; i++) {
      const r = await runScanLoop("acme", `rl${i}`, { budgetMs: 5_000, clientIp: ip });
      if (r.status !== "done") throw new Error(`scan ${i} did not finish`);
    }
    check("loop: 10 fresh scans allowed", driverCalls === NEW_SCAN_LIMIT, `calls=${driverCalls}`);
    let threw429 = false;
    try {
      await runScanLoop("acme", "rl-next", { budgetMs: 5_000, clientIp: ip });
    } catch (err) {
      threw429 = err instanceof ScanError && err.status === 429 && err.kind === "rate-limit";
    }
    check("loop: 11th fresh scan throws 429", threw429);
    check("loop: 429 scan never ran the driver", driverCalls === NEW_SCAN_LIMIT, `calls=${driverCalls}`);
  } finally {
    resetOverrides();
  }

  // Route level: the GET scan API enforces the same 429.
  resetScanRateLimitsForTests();
  let routeCalls = 0;
  setAdvanceScanForTests(async () => {
    routeCalls++;
    return { status: "done", report: canned };
  });
  stubHead(HEAD_A);
  try {
    const routeIp = "203.0.113.99";
    let okCount = 0;
    let lastStatus = 0;
    for (let i = 0; i < NEW_SCAN_LIMIT + 1; i++) {
      const res = await GET(
        new Request(`http://localhost/api/scan/acme/route${i}`, { headers: { "x-forwarded-for": routeIp } }),
        { params: Promise.resolve({ owner: "acme", repo: `route${i}` }) },
      );
      lastStatus = res.status;
      if (res.status === 200) okCount++;
    }
    check("route: 10 scans answer 200", okCount === NEW_SCAN_LIMIT, `ok=${okCount}`);
    check("route: 11th scan answers 429", lastStatus === 429, `status=${lastStatus}`);
    check("route: 429 scan never ran the driver", routeCalls === NEW_SCAN_LIMIT, `calls=${routeCalls}`);
  } finally {
    resetOverrides();
  }
}

async function testStoreDown() {
  console.log("--- store-down degradation ---");
  const failing: ReportCacheStore = {
    async load() {
      throw new Error("store down");
    },
    async save() {
      throw new Error("store down");
    },
  };
  const canned = await cannedReport("acme", "down", HEAD_A);
  let driverCalls = 0;
  setAdvanceScanForTests(async () => {
    driverCalls++;
    return { status: "done", report: canned };
  });
  stubHead(HEAD_A);
  try {
    check("failing store -> lookup miss, no throw", (await lookupCachedReportForScan("acme", "down", { cache: failing })) === null);
    const first = await runScanLoop("acme", "down", { cache: failing, budgetMs: 5_000 });
    check("failing store -> scan still returns its report", first.status === "done" && first.report?.commit === HEAD_A);
    check("failing store -> report not marked cached", first.status === "done" && first.report?.cached !== true);
    const second = await runScanLoop("acme", "down", { cache: failing, budgetMs: 5_000 });
    check("failing store -> second scan re-runs (nothing cached)", driverCalls === 2 && second.status === "done", `calls=${driverCalls}`);
    await saveFinishedReportToCache("acme", "down", canned, failing);
    check("failing save never throws", true);
  } finally {
    resetOverrides();
  }
}

async function testUpstashAdapter() {
  console.log("--- Upstash REST adapter (fake server) ---");
  const store = new Map<string, string>();
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = "";
    req.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
    });
    req.on("end", () => {
      let args: unknown[] = [];
      try {
        args = JSON.parse(body) as unknown[];
      } catch {
        args = [];
      }
      let result: unknown = null;
      if (args[0] === "SET" && typeof args[1] === "string" && typeof args[2] === "string") {
        store.set(args[1], args[2]);
        result = "OK";
      } else if (args[0] === "GET" && typeof args[1] === "string") {
        result = store.get(args[1]) ?? null;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ result }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  try {
    // The token value is built at runtime so no literal token string
    // sits in this file for the self-scan to flag (Phase 25).
    const adapter = new UpstashReportCacheStore({ url: `http://127.0.0.1:${port}`, token: ["test", "token"].join("-") });
    const report = await cannedReport("acme", "upstash", HEAD_A);
    await adapter.save(reportCacheKey("acme", "upstash", HEAD_A), report);
    const loaded = await adapter.load(reportCacheKey("acme", "upstash", HEAD_A));
    check("Upstash adapter round-trips a report", loaded !== null && loaded.commit === HEAD_A);
    check("Upstash adapter miss -> null", (await adapter.load(reportCacheKey("acme", "upstash", HEAD_B))) === null);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function main() {
  try {
    await testCacheStore();
    await testLoopCache();
    await testRateLimit();
    await testStoreDown();
    await testUpstashAdapter();
  } finally {
    resetOverrides();
  }
  console.log(failures === 0 ? `\nALL PASS (${failures} failures)` : `\n${failures} FAILURE(S)`);
  process.exit(failures === 0 ? 0 : 1);
}

void main();
