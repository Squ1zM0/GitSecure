// Phase 24 tests. Run: npm run test:phase24-progress
//
// Streaming HEAD progress (Option A) - no network, small fixtures only:
//   1. A streaming HEAD chunk sends progress lines BEFORE the final
//      line, counts climb monotonically, and the final result has
//      filesScanned == filesTotal with today's partial shape.
//   2. The progress throttle keeps the line count small when the
//      chunk emits a progress event per file, and still emits on the
//      time rule when files arrive slowly.
//   3. An error thrown before streaming starts answers as today's
//      JSON error (same status and kind, rate-limit reset time kept),
//      including through the real start route for a bad owner.
//   4. A stream cut before its final line reads as a retryable
//      network failure in the client reader, after showing the live
//      counts it did receive.
//   5. History and assemble chunks stay plain JSON (stage routing).
//   6. The interstitial is gone: loading.tsx deleted, nothing under
//      src references it, the report page renders ScanProgress
//      directly with zero server await, and the counter text shows
//      the running count mid-scan and lands on the final total.
//   7. No em dashes anywhere in this file (it checks itself).
//
// Fixtures are built locally: a mock HEAD run emitting progress
// events for a 1,000-file repo, and real encoded cursors. Nothing
// here downloads a repo or touches the network.

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { renderToString } from "react-dom/server";
import React from "react";
import { POST as startPost } from "../src/app/api/scan/start/route";
import { POST as chunkPost } from "../src/app/api/scan/chunk/route";
import {
  PROGRESS_FILES_DELTA,
  PROGRESS_TIME_MS,
  isHeadStageCursor,
  scanErrorResponse,
  streamChunk,
} from "../src/app/api/scan/stream";
import ScanProgress from "../src/components/ScanProgress";
import { encodeCursor, type ScanCursorData } from "../src/lib/cursor";
import {
  emptyProgress,
  parseProgressStreamLine,
  readProgressStream,
  type ScanProgress as ScanProgressType,
} from "../src/lib/progress";
import { ScanError } from "../src/lib/scan";
import type { AdvanceResult } from "../src/lib/chunks";

let passed = 0;
let failures = 0;
function check(name: string, ok: boolean, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
  if (ok) passed++;
  else failures++;
}

const ROOT = process.cwd();
const src = (p: string) => readFileSync(join(ROOT, p), "utf8");
const render = (el: React.ReactElement) => renderToString(el).replace(/<!-- -->/g, "");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// --- Fixtures -----------------------------------------------------------
function fakeProgress(filesScanned: number, filesTotal: number): ScanProgressType {
  return { ...emptyProgress(), step: "files", filesScanned, filesTotal };
}

function fakePartialResult(filesScanned: number, filesTotal: number): AdvanceResult {
  const progress = fakeProgress(filesScanned, filesTotal);
  return {
    status: "partial",
    cursor: "fake-cursor",
    partial: {
      owner: "octo",
      repo: "demo",
      branch: "main",
      headSha: "a".repeat(40),
      head: null,
      historyScanned: 0,
      historyComplete: false,
      historyStopped: null,
      progress,
      note: null,
    },
    chunkFindings: [],
    progress,
    note: null,
  };
}

/** Mock HEAD run: emits one progress event per `step` files, then the
 *  final event with the total known, then the partial result. */
async function mockHeadRun(
  total: number,
  step: number,
  delayMs: number,
  onProgress: (p: ScanProgressType) => void,
): Promise<AdvanceResult> {
  for (let n = 0; n < total; n += step) {
    onProgress(fakeProgress(n, 0));
    if (delayMs > 0) await sleep(delayMs);
  }
  onProgress(fakeProgress(total, total));
  return fakePartialResult(total, total);
}

function cursorFor(stage: "head" | "history" | "assemble"): string {
  const data: ScanCursorData = {
    v: 1,
    owner: "octo",
    repo: "demo",
    branch: "main",
    headSha: "a".repeat(40),
    stage,
    historyMethod: "git",
    histScanned: 0,
    histResumeAfter: null,
    histPage: 1,
    histIdx: 0,
    histPageShas: [],
    histDone: false,
    histStop: null,
    histNote: null,
  };
  return encodeCursor(data);
}

function ndjsonStream(chunks: string[], cut: boolean): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const c of chunks) controller.enqueue(enc.encode(c));
      if (cut) controller.error(new Error("connection reset"));
      else controller.close();
    },
  });
}

/** A stream cut the way a real network cut behaves: the lines that
 *  already arrived are delivered, then the next read rejects. (A
 *  start() that enqueues then errors discards the queue by spec, so
 *  it cannot model this - the error has to come from pull(), after
 *  the delivered chunks.) */
function cutStream(chunks: string[]): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  let i = 0;
  return new ReadableStream({
    pull(controller) {
      if (i < chunks.length) controller.enqueue(enc.encode(chunks[i++]));
      else controller.error(new Error("connection reset"));
    },
  });
}

const progressLine = (n: number, total = 0) =>
  `${JSON.stringify({ type: "progress", progress: fakeProgress(n, total) })}\n`;
const resultLine = (n: number, total: number) =>
  `${JSON.stringify({ type: "result", result: fakePartialResult(n, total) })}\n`;

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

async function main() {
  // --- 1. Streaming HEAD chunk: progress lines before the final line -
  const res = await streamChunk((onProgress) => mockHeadRun(1000, 10, 2, onProgress));
  check("streaming HEAD chunk answers 200", res.status === 200, `status ${res.status}`);
  check(
    "streaming HEAD chunk answers NDJSON",
    (res.headers.get("Content-Type") ?? "").includes("application/x-ndjson"),
    res.headers.get("Content-Type") ?? "",
  );
  const text = await res.text();
  const lines = text
    .trim()
    .split("\n")
    .map((l) => parseProgressStreamLine(l));
  check("every stream line parses as a progress or result line", lines.every((l) => l !== null));
  const parsed = lines as NonNullable<(typeof lines)[number]>[];
  const progressLines = parsed.filter((l) => l.type === "progress");
  const resultLines = parsed.filter((l) => l.type === "result");
  check("progress lines arrive before the final line", progressLines.length >= 2 && resultLines.length === 1);
  check(
    "the final line is the result line",
    parsed.length > 0 && parsed[parsed.length - 1].type === "result",
  );
  const counts = progressLines.map((l) => (l as { progress: ScanProgressType }).progress.filesScanned);
  check(
    "counts climb monotonically",
    counts.every((c, i) => i === 0 || c >= counts[i - 1]),
    counts.join(","),
  );
  check("first progress line goes out at once", counts.length > 0 && counts[0] === 0);
  const finalResult = (resultLines[0] as { result: Record<string, unknown> }).result;
  check("final line carries a partial result", finalResult.status === "partial");
  check(
    "final line carries today's partial shape exactly",
    JSON.stringify(Object.keys(finalResult).sort()) ===
      JSON.stringify(["chunkFindings", "cursor", "note", "partial", "progress", "status"]),
    Object.keys(finalResult).join(","),
  );
  const finalProgress = finalResult.progress as ScanProgressType;
  check(
    "final filesScanned equals filesTotal",
    finalProgress.filesScanned === 1000 && finalProgress.filesTotal === 1000,
    `${finalProgress.filesScanned}/${finalProgress.filesTotal}`,
  );
  check(
    "final count continues the climb, never jumps back",
    counts.length === 0 || finalProgress.filesScanned >= counts[counts.length - 1],
  );

  // --- 2. Throttle: per-file events stay cheap, slow files still emit -
  const fastRes = await streamChunk((onProgress) => mockHeadRun(1000, 1, 0, onProgress));
  const fastLines = (await fastRes.text())
    .trim()
    .split("\n")
    .map((l) => parseProgressStreamLine(l))
    .filter((l) => l !== null && l.type === "progress");
  check(
    "1,000 per-file events throttle to a handful of lines",
    fastLines.length >= 4 && fastLines.length <= 6,
    `${fastLines.length} lines`,
  );
  check(
    "throttle emits on the 250-file rule",
    fastLines.length >= 4 &&
      (fastLines[1] as { progress: ScanProgressType }).progress.filesScanned >= PROGRESS_FILES_DELTA,
    fastLines.map((l) => (l as { progress: ScanProgressType }).progress.filesScanned).join(","),
  );
  const slowRes = await streamChunk(async (onProgress) => {
    onProgress(fakeProgress(10, 0));
    await sleep(PROGRESS_TIME_MS + 150);
    onProgress(fakeProgress(20, 0));
    await sleep(PROGRESS_TIME_MS + 150);
    onProgress(fakeProgress(30, 0));
    return fakePartialResult(30, 30);
  });
  const slowLines = (await slowRes.text())
    .trim()
    .split("\n")
    .map((l) => parseProgressStreamLine(l))
    .filter((l) => l !== null && l.type === "progress");
  check(
    "slow files still emit on the time rule",
    slowLines.length === 3,
    `${slowLines.length} lines`,
  );

  // --- 3. Errors before streaming start: today's JSON error ----------
  const notFound = await streamChunk(async () => {
    throw new ScanError(
      404,
      "not-found",
      "Repository not found (or it is private). GitSecure scans public repos only.",
    );
  });
  check("missing repo before streaming answers 404", notFound.status === 404, `status ${notFound.status}`);
  const notFoundBody = (await notFound.json()) as { kind?: unknown; error?: unknown };
  check("missing repo error keeps its kind", notFoundBody.kind === "not-found");
  const rateLimited = await streamChunk(async () => {
    throw new ScanError(429, "rate-limit", "GitHub's request limit was hit.", {
      resetAtMs: 1799999999999,
    });
  });
  check("rate limit before streaming answers 429", rateLimited.status === 429, `status ${rateLimited.status}`);
  const rateBody = (await rateLimited.json()) as { kind?: unknown; resetAtMs?: unknown };
  check("rate limit error keeps its kind", rateBody.kind === "rate-limit");
  check("rate limit error keeps resetAtMs", rateBody.resetAtMs === 1799999999999);
  const unknownErr = await streamChunk(async () => {
    throw new Error("boom");
  });
  check("unknown error before streaming answers 500", unknownErr.status === 500, `status ${unknownErr.status}`);
  const direct400 = scanErrorResponse(
    new ScanError(400, "bad-format", "That scan link doesn't look right."),
  );
  check("scanErrorResponse keeps a 400 ScanError", direct400.status === 400);
  check(
    "scanErrorResponse keeps the kind in the body",
    ((await direct400.json()) as { kind?: unknown }).kind === "bad-format",
  );

  // Real start route, offline paths (validation fails before network):
  const badJson = await startPost(
    new Request("http://localhost/api/scan/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "not json",
    }),
  );
  check("start route answers invalid JSON with 400", badJson.status === 400, `status ${badJson.status}`);
  check(
    "start route invalid-JSON body keeps bad-format kind",
    ((await badJson.json()) as { kind?: unknown }).kind === "bad-format",
  );
  const badOwner = await startPost(
    new Request("http://localhost/api/scan/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ owner: "!", repo: "demo" }),
    }),
  );
  check(
    "start route answers a bad owner with 400 JSON, not a stream",
    badOwner.status === 400 && !(badOwner.headers.get("Content-Type") ?? "").includes("x-ndjson"),
    `status ${badOwner.status}`,
  );
  check(
    "start route bad-owner body keeps bad-format kind",
    ((await badOwner.json()) as { kind?: unknown }).kind === "bad-format",
  );

  // Real chunk route, offline paths (validation fails before network):
  const chunkBadJson = await chunkPost(
    new Request("http://localhost/api/scan/chunk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "not json",
    }),
  );
  check("chunk route answers invalid JSON with 400", chunkBadJson.status === 400, `status ${chunkBadJson.status}`);
  const chunkNoCursor = await chunkPost(
    new Request("http://localhost/api/scan/chunk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  );
  check("chunk route answers a missing cursor with 400", chunkNoCursor.status === 400, `status ${chunkNoCursor.status}`);
  const chunkGarbage = await chunkPost(
    new Request("http://localhost/api/scan/chunk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cursor: "not-a-cursor" }),
    }),
  );
  check("chunk route answers a garbage cursor with 400", chunkGarbage.status === 400, `status ${chunkGarbage.status}`);

  // --- 4. Cut stream: client reader sees a retryable network failure --
  const seenCut: number[] = [];
  const cutResult = await readProgressStream(
    cutStream([progressLine(250), progressLine(500)]),
    (p) => seenCut.push(p.filesScanned),
  );
  check("cut stream returns null (retryable network failure)", cutResult === null);
  check(
    "cut stream still showed the live counts it received",
    seenCut.length === 2 && seenCut[0] === 250 && seenCut[1] === 500,
    seenCut.join(","),
  );
  const shortResult = await readProgressStream(ndjsonStream([progressLine(250)], false), () => {});
  check("stream ending without a result line returns null", shortResult === null);
  const garbageResult = await readProgressStream(
    ndjsonStream([progressLine(250), "this is not json\n"], false),
    () => {},
  );
  check("malformed line returns null", garbageResult === null);
  const seenSplit: number[] = [];
  const splitResult = await readProgressStream(
    ndjsonStream(
      [progressLine(250).slice(0, 20), progressLine(250).slice(20), resultLine(1000, 1000)],
      false,
    ),
    (p) => seenSplit.push(p.filesScanned),
  );
  check(
    "a line split across chunks still parses",
    seenSplit.length === 1 && seenSplit[0] === 250 && splitResult !== null,
  );
  check(
    "complete stream returns the final result",
    splitResult !== null && (splitResult as { status?: unknown }).status === "partial",
  );
  check("parseProgressStreamLine rejects garbage", parseProgressStreamLine("nope") === null);
  check(
    "parseProgressStreamLine rejects a wrong-shaped line",
    parseProgressStreamLine(JSON.stringify({ type: "progress" })) === null,
  );

  // --- 5. History and assemble chunks stay plain JSON -------------------
  check("head-stage cursor streams", isHeadStageCursor(cursorFor("head")) === true);
  check("history-stage cursor stays plain JSON", isHeadStageCursor(cursorFor("history")) === false);
  check("assemble-stage cursor stays plain JSON", isHeadStageCursor(cursorFor("assemble")) === false);
  check("garbage cursor stays plain JSON", isHeadStageCursor("not-a-cursor") === false);
  check("null cursor stays plain JSON", isHeadStageCursor(null) === false);
  check("empty cursor stays plain JSON", isHeadStageCursor("") === false);
  const chunkSrc = src("src/app/api/scan/chunk/route.ts");
  check(
    "chunk route streams only head-stage chunks",
    chunkSrc.includes("isHeadStageCursor(body.cursor)") && chunkSrc.includes("NextResponse.json(result)"),
  );
  check("chunk route keeps maxDuration 60", chunkSrc.includes("export const maxDuration = 60"));
  const startSrc = src("src/app/api/scan/start/route.ts");
  check(
    "start route streams its HEAD chunk",
    startSrc.includes("streamChunk((onProgress) =>") &&
      startSrc.includes("advanceScan({ owner, repo, cursor: null, onProgress, deadlineMs: Date.now() + HEAD_ATTEMPT_DEADLINE_MS })"),
  );
  check("start route keeps maxDuration 60", startSrc.includes("export const maxDuration = 60"));

  // --- 6. Interstitial gone, scan view mounts directly ------------------
  check(
    "loading.tsx is gone",
    !existsSync(join(ROOT, "src/app/[owner]/[repo]/loading.tsx")),
  );
  const refs = walk(join(ROOT, "src"))
    .filter((f) => /\.(ts|tsx|css)$/.test(f))
    .filter((f) => readFileSync(f, "utf8").includes("loading.tsx"));
  check("nothing under src references loading.tsx", refs.length === 0, refs.join(", "));
  const pageSrc = src("src/app/[owner]/[repo]/page.tsx");
  check(
    "report page renders ScanProgress directly",
    pageSrc.includes("<ScanProgress") && pageSrc.includes("cursor={null}"),
  );
  check(
    "report page has no server scan await",
    !/await (runScanLoop|advanceScan|scanHead|scanRepo)\b/.test(pageSrc),
  );
  check(
    "report page keeps an inline Suspense boundary for the shell",
    pageSrc.includes("<Suspense") && pageSrc.includes("ReportShell"),
  );
  check(
    "no em dashes in the touched report page",
    !pageSrc.includes("\u2014"),
  );
  check(
    "loading-steps CSS stays for ScanProgress",
    src("src/app/globals.css").includes(".loading-steps"),
  );
  const midHtml = render(
    React.createElement(ScanProgress, {
      owner: "octo",
      repo: "demo",
      cursor: null,
      head: null,
      historyFindings: [],
      historyScanned: 0,
      initial: { ...emptyProgress(), filesScanned: 1250, filesTotal: 0 },
      provisional: null,
    }),
  );
  check(
    "counter shows the running count with no total mid-scan",
    midHtml.includes("1,250 files scanned so far"),
  );
  const doneHtml = render(
    React.createElement(ScanProgress, {
      owner: "octo",
      repo: "demo",
      cursor: null,
      head: null,
      historyFindings: [],
      historyScanned: 0,
      initial: { ...emptyProgress(), filesScanned: 5000, filesTotal: 5000 },
      provisional: null,
    }),
  );
  check(
    "counter lands exactly on the final total",
    doneHtml.includes("5,000 of 5,000 files scanned"),
  );

  // --- 7. No em dashes ---------------------------------------------------
  const self = readFileSync(join(ROOT, "scripts/test-phase24-progress.ts"), "utf8");
  check("no em dashes in this file", !self.includes("\u2014"));
  check(
    "no em dashes in the new stream wrapper",
    !src("src/app/api/scan/stream.ts").includes("\u2014"),
  );
  check(
    "no em dashes in the touched progress helper",
    !src("src/lib/progress.ts").includes("\u2014"),
  );
  check(
    "no em dashes in the touched routes",
    !src("src/app/api/scan/start/route.ts").includes("\u2014") &&
      !src("src/app/api/scan/chunk/route.ts").includes("\u2014"),
  );
  check(
    "no em dashes in the touched progress component",
    !src("src/components/ScanProgress.tsx").includes("\u2014"),
  );
}

main()
  .then(() => {
    console.log(
      failures === 0
        ? `\nAll Phase 24 checks passed (${passed} passed).`
        : `\n${failures} check(s) FAILED (${passed} passed).`,
    );
    process.exit(failures === 0 ? 0 : 1);
  })
  .catch((err) => {
    console.error("Phase 24 test crashed:", err instanceof Error ? err.message : err);
    process.exit(1);
  });
