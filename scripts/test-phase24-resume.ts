// Phase 24 tarball resume tests.
// Run: npm run test:phase24-resume
//
// Resumable HEAD chunks for the tarball path (the zip-range resume
// from test-phase24-zip cannot run live because codeload ignores
// Range requests, so the tarball retry re-downloads the archive but
// skips the entries it already scanned). Offline only: the tarball
// is built in memory, global fetch is patched to serve it, the
// remote-head resolver is stubbed, and the registry is stubbed to
// 404 - nothing here touches the live GitHub API or a real repo.
//
// Asserts: a timed-out head chunk returns its partial head instead
// of discarding it; the retry resumes from the cursor and the scan
// converges (final filesScanned == total, findings identical to a
// one-shot scan of the same repo, no file scanned twice, none
// missed); the counter is monotonic across chunks and lands exactly
// on the total; progress lines arrive spread over time on the
// whole-buffer path (first line well before the parse loop ends),
// not in one end burst; a start attempt with a deadline ends with
// a partial + cursor inside the deadline; the streaming reader skips
// already-scanned entries cheaply and rejects an order mismatch;
// a tampered or missing accumulator restarts from scratch with an
// honest note; the start route passes its deadline through; and a
// timer abort after substantial bytes routes to streaming instead
// of a 0-file timeout (the slow-link dead zone). The wire
// accumulator is gzip compressed, so a linux-scale chunk-2 body
// fits under Vercel's 4.5 MB request cap with margin; the wire
// form round-trips exactly and the legacy object form still
// decodes. The file checks itself for em dashes at the end.

import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { createHeadScanState, HEAD_ACCUM_FILES_WIRE_BYTES, headAccumFromWire, headResumeAccumToState, HeadTimeoutPartialError, intermediateHeadFromState, scanHead, streamHeadFilesViaTarball, TarballResumeMismatchError, type HeadZipAccum } from "../src/lib/scan";
import type { HeadPartial } from "../src/lib/types";
import { advanceScan, headResumeWasStreaming, HEAD_ATTEMPT_DEADLINE_MS } from "../src/lib/chunks";
import { encodeCursor, decodeCursor, type ScanCursorData } from "../src/lib/cursor";
import { setRemoteHeadResolverForTests } from "../src/lib/history";
import { readProgressStream, type ScanProgress } from "../src/lib/progress";
import { streamChunk } from "../src/app/api/scan/stream";
import { POST as startPost } from "../src/app/api/scan/start/route";
import type { RegistryFetcher, RegistryResponse } from "../src/lib/phantom-pwned";
import { leaksSecret } from "../src/lib/redact";

let failures = 0;
let checks = 0;
function check(name: string, ok: boolean, extra = "") {
  checks++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
  if (!ok) failures++;
}

/** Decode the accumulator off an intermediate head, whatever wire
 *  form it rides (compressed `headAccumZ`, or the legacy object
 *  `headAccum`). Null when the head carries none. */
function accumOf(head: (HeadPartial & { headAccumZ?: unknown; headAccum?: unknown }) | null): HeadZipAccum | null {
  if (head === null) return null;
  return headAccumFromWire(head.headAccumZ ?? head.headAccum ?? null);
}
/** True when a head still carries an accumulator (either form). */
function carriesAccum(head: (HeadPartial & { headAccumZ?: unknown; headAccum?: unknown }) | null): boolean {
  return head !== null && (head.headAccumZ !== undefined || head.headAccum !== undefined);
}

/** Registry stub: every lookup 404s, so phantom + omni fail open
 *  deterministically and the suite never touches a live registry. */
const stubRegistry: RegistryFetcher = async (): Promise<RegistryResponse> => ({
  status: 404,
  json: async () => ({}),
});

// ---------------------------------------------------------------------------
// Fixture repo: 2 files with fake secrets, a manifest, and 6000 filler
// files. The fillers are .txt (scanned, never retained), so the
// intermediate head stays small while the parse loop takes seconds.
// ---------------------------------------------------------------------------

const FAKE = "FAKE";
const fakeWebhookA =
  "https://discord.com/api/webhooks/" + "123456789012345678/" + FAKE.repeat(6) + "123456";
const fakeWebhookB =
  "https://discord.com/api/webhooks/" + "876543210987654321/" + FAKE.repeat(6) + "654321";
const HEAD_SHA = "a".repeat(40);
const FILLER_COUNT = 6000;

const FIXTURE_FILES: { path: string; content: string }[] = [
  { path: "package.json", content: JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { express: "4.18.2", lodash: "4.17.21" } }, null, 2) + "\n" },
  { path: "src/secret-a.ts", content: `export const HOOK_A = "${fakeWebhookA}";\n` },
  { path: "src/secret-b.ts", content: `export const HOOK_B = "${fakeWebhookB}";\n` },
  ...Array.from({ length: FILLER_COUNT }, (_, i) => ({
    path: `notes/filler-${String(i).padStart(5, "0")}.txt`,
    content: `This is filler file number ${i} for the resume test. Nothing secret here, just ordinary words.\n`.repeat(75),
  })),
];
const TOTAL_FILES = FIXTURE_FILES.length;
const FIXTURE_PATHS = FIXTURE_FILES.map((f) => f.path);

/** Minimal tar writer: ustar headers, one file per entry, two zero
 *  blocks at the end. Names carry the tarball root prefix
 *  "{owner}-{repo}-{sha}/", which the tarball parser strips. */
function buildTarGz(entries: { path: string; content: Buffer }[]): Buffer {
  const parts: Buffer[] = [];
  for (const entry of entries) {
    const name = `fixture-repo-${HEAD_SHA}/${entry.path}`;
    const header = Buffer.alloc(512);
    header.write(name, 0, "utf8");
    header.write("0000644\0", 100, "utf8");
    header.write("0000000\0", 108, "utf8");
    header.write("0000000\0", 116, "utf8");
    header.write(entry.content.length.toString(8).padStart(11, "0") + "\0", 124, "utf8");
    header.write("00000000000\0", 136, "utf8");
    header.write("        ", 148, "utf8");
    header.write("0", 156, "utf8");
    header.write("ustar\0", 257, "utf8");
    header.write("00", 263, "utf8");
    let sum = 0;
    for (const b of header) sum += b;
    header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "utf8");
    parts.push(header, entry.content, Buffer.alloc((512 - (entry.content.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(parts));
}

/** Deep equality that returns the first differing path (or null). */
function deepDiff(a: unknown, b: unknown, path = ""): string | null {
  if (a === b) return null;
  if (typeof a !== typeof b) return `${path} (type ${typeof a} vs ${typeof b})`;
  if (a === null || b === null) return `${path} (null mismatch)`;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b)) return `${path} (array mismatch)`;
    if (a.length !== b.length) return `${path}.length (${a.length} vs ${b.length})`;
    for (let i = 0; i < a.length; i++) {
      const d = deepDiff(a[i], b[i], `${path}[${i}]`);
      if (d !== null) return d;
    }
    return null;
  }
  if (typeof a === "object") {
    const aKeys = Object.keys(a as Record<string, unknown>).sort();
    const bKeys = Object.keys(b as Record<string, unknown>).sort();
    if (aKeys.join(",") !== bKeys.join(",")) return `${path} (keys ${aKeys.join(",")} vs ${bKeys.join(",")})`;
    for (const k of aKeys) {
      const d = deepDiff((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], path ? `${path}.${k}` : k);
      if (d !== null) return d;
    }
    return null;
  }
  return `${path} (${JSON.stringify(a)} vs ${JSON.stringify(b)})`;
}

function sortSecrets(head: HeadPartial) {
  return [...head.secrets].sort((a, b) =>
    a.file.localeCompare(b.file) || a.line - b.line || a.type.localeCompare(b.type),
  );
}

async function main() {
  const tarGz = buildTarGz(FIXTURE_FILES.map((f) => ({ path: f.path, content: Buffer.from(f.content, "utf8") })));
  console.log(`fixture: ${TOTAL_FILES} files, tarball ${tarGz.length} bytes`);

  // Patch global fetch so the codeload tarball URL serves the fixture.
  const realFetch = globalThis.fetch;
  (globalThis as unknown as { fetch: typeof fetch }).fetch = ((...args: Parameters<typeof fetch>) => {
    const url = String(args[0]);
    if (url.startsWith("https://codeload.github.com/fixture/repo/tar.gz/")) {
      return Promise.resolve(
        new Response(new Uint8Array(tarGz), {
          status: 200,
          headers: { "Content-Type": "application/gzip", "Content-Length": String(tarGz.length) },
        }),
      );
    }
    return realFetch(...args);
  }) as typeof fetch;
  setRemoteHeadResolverForTests(async () => ({ ok: true, branch: "main", headSha: HEAD_SHA, gitRequests: 0 }));

  try {
    // --- Cursor: headScanned defaults, round-trips, validates ---
    const baseCursor: ScanCursorData = {
      v: 1, owner: "fixture", repo: "repo", branch: "main", headSha: HEAD_SHA,
      stage: "head", historyMethod: "git",
      histScanned: 0, histResumeAfter: null, histPage: 1, histIdx: 0, histPageShas: [],
      histDone: false, histStop: null, histNote: null,
    };
    const decodedOld = decodeCursor(encodeCursor(baseCursor), "fixture", "repo");
    check("cursor: old cursor (no headScanned) decodes with headScanned 0", decodedOld.headScanned === 0);
    const resumeCursor: ScanCursorData = { ...baseCursor, headScanned: 768 };
    const decodedResume = decodeCursor(encodeCursor(resumeCursor), "fixture", "repo");
    check("cursor: headScanned round-trips", decodedResume.headScanned === 768);
    const rawCursor = (c: Record<string, unknown>) => Buffer.from(JSON.stringify(c), "utf8").toString("base64url");
    const expectDecodeThrows = (name: string, mutate: (c: Record<string, unknown>) => void) => {
      const raw = JSON.parse(Buffer.from(encodeCursor(resumeCursor), "base64url").toString("utf8")) as Record<string, unknown>;
      mutate(raw);
      let threw = false;
      try {
        decodeCursor(rawCursor(raw), "fixture", "repo");
      } catch {
        threw = true;
      }
      check(`cursor: rejects ${name}`, threw);
    };
    expectDecodeThrows("a negative headScanned", (c) => { c.headScanned = -1; });
    expectDecodeThrows("a non-integer headScanned", (c) => { c.headScanned = 1.5; });
    expectDecodeThrows("a nonzero headScanned on a history-stage cursor", (c) => { c.stage = "history"; });
    expectDecodeThrows("a headScanned past the bound", (c) => { c.headScanned = 10_000_001; });

    // --- Streaming reader: skip-forward + order mismatch ---
    const delivered: string[] = [];
    const streamSkip = await streamHeadFilesViaTarball("fixture", "repo", "main", (path) => {
      delivered.push(path);
    }, { skipEntries: 100, skipPaths: FIXTURE_PATHS.slice(0, 100) });
    check("stream-skip: skipped entries are not delivered", streamSkip.scanned === TOTAL_FILES - 100, `scanned=${streamSkip.scanned} expected=${TOTAL_FILES - 100}`);
    check("stream-skip: delivered paths are the tail in order", delivered.join(",") === FIXTURE_PATHS.slice(100).join(","), `${delivered.length} delivered`);
    check("stream-skip: no skipped path was delivered", delivered.every((p) => !FIXTURE_PATHS.slice(0, 100).includes(p)));
    let mismatchThrew = false;
    try {
      await streamHeadFilesViaTarball("fixture", "repo", "main", () => undefined, {
        skipEntries: 3,
        skipPaths: [FIXTURE_PATHS[0], "wrong/path.txt", FIXTURE_PATHS[2]],
      });
    } catch (err) {
      mismatchThrew = err instanceof TarballResumeMismatchError;
    }
    check("stream-skip: an order mismatch throws TarballResumeMismatchError", mismatchThrew);
    const fullStream = await streamHeadFilesViaTarball("fixture", "repo", "main", () => undefined, {});
    check("stream-skip: no skip scans every file", fullStream.scanned === TOTAL_FILES, `scanned=${fullStream.scanned}`);

    // --- One-shot baseline: the whole-buffer scan with no deadline ---
    const tOneShot0 = Date.now();
    const oneShot = await scanHead("fixture", "repo", { fetchRegistry: stubRegistry });
    const tOneShot = Date.now() - tOneShot0;
    console.log(`one-shot scanHead took ${tOneShot}ms`);
    check("one-shot: counts all files", oneShot.filesScanned === TOTAL_FILES && oneShot.filesTotal === TOTAL_FILES, `scanned=${oneShot.filesScanned} total=${oneShot.filesTotal}`);
    check("one-shot: finds both fake webhooks", oneShot.secrets.filter((s) => s.type === "discord-webhook").length === 2, `${oneShot.secrets.length} secrets`);
    check("one-shot: no full fake secret in the head", !leaksSecret(JSON.stringify(oneShot), fakeWebhookA) && !leaksSecret(JSON.stringify(oneShot), fakeWebhookB));

    // --- Deadline attempt: ends with a partial + cursor, inside the deadline ---
    const deadlineMs = 500;
    const tFirst0 = Date.now();
    const first = await advanceScan({ owner: "fixture", repo: "repo", cursor: null, deadlineMs: Date.now() + deadlineMs, fetchRegistry: stubRegistry });
    const tFirst = Date.now() - tFirst0;
    check("deadline: a short-deadline start attempt returns instead of throwing", first.status === "partial", `status=${first.status}`);
    if (first.status !== "partial") throw new Error("first chunk did not return a partial");
    check("deadline: the attempt ends inside its deadline plus unwind", tFirst < deadlineMs + 3000, `${tFirst}ms for a ${deadlineMs}ms deadline`);
    check("deadline: the partial stays at the head stage", decodeCursor(first.cursor, "fixture", "repo").stage === "head");
    const firstHead = first.partial.head as (HeadPartial & { headAccumZ?: string }) | null;
    check("deadline: the partial carries an intermediate head with an accumulator", firstHead !== null && carriesAccum(firstHead));
    // Regression check for accumulator aliasing (see
    // headScanStateToZipAccum): the drives below must not mutate the
    // head they resume from. Record its finding count now; it must
    // be identical after both drives.
    const firstHeadSecrets = accumOf(firstHead)?.headSecrets.length ?? -1;
    const firstScanned = firstHead?.filesScanned ?? 0;
    check("deadline: the wire accumulator decodes to the same count", accumOf(firstHead)?.scannedCount === firstScanned, `decoded=${accumOf(firstHead)?.scannedCount} scanned=${firstScanned}`);
    check("deadline: the partial kept files scanned before the deadline", firstScanned > 0 && firstScanned < TOTAL_FILES, `filesScanned=${firstScanned}`);
    check("deadline: the cursor carries the resume count", decodeCursor(first.cursor, "fixture", "repo").headScanned === firstScanned, `headScanned=${decodeCursor(first.cursor, "fixture", "repo").headScanned}`);
    check("deadline: the counter reads the kept count, not zero", first.progress.filesScanned === firstScanned, `progress=${first.progress.filesScanned}`);

    // --- Multi-chunk drive: resume until the head converges ---
    // Each chunk gets a 1500 ms deadline: the per-chunk setup
    // (re-download + gunzip + parse the whole tarball into a Map)
    // costs ~200 ms quiet, ~1 s loaded, so a 300 ms budget leaves
    // nothing for scanning and the drive stalls - the per-file
    // deadline check no longer lends each chunk 256 files of
    // overtime past its deadline, which is what used to mask that.
    // 1500 ms still forces many chunks (the head takes ~10-20),
    // and the cap is a guard against an infinite loop, not a
    // target.
    let cursor: string | null = first.cursor;
    let head: (HeadPartial & { headAccumZ?: string }) | null = firstHead;
    const chunkCounts: number[] = [firstScanned];
    let chunks = 1;
    let finalHead: HeadPartial | null = null;
    const tDrive0 = Date.now();
    for (;;) {
      if (head === null) throw new Error("head-stage partial without a head");
      const result = await advanceScan({
        owner: "fixture", repo: "repo", cursor, head,
        deadlineMs: Date.now() + 1500,
        fetchRegistry: stubRegistry,
      });
      chunks++;
      if (result.status !== "partial") throw new Error(`expected a partial, got ${result.status}`);
      const nextHead = result.partial.head as (HeadPartial & { headAccumZ?: string }) | null;
      if (nextHead === null) throw new Error("head-stage partial without a head");
      chunkCounts.push(nextHead.filesScanned);
      if (!carriesAccum(nextHead)) {
        // Finished head: the cursor moved to history.
        finalHead = nextHead;
        check("converge: the final chunk moves the cursor to history", decodeCursor(result.cursor, "fixture", "repo").stage === "history");
        break;
      }
      cursor = result.cursor;
      head = nextHead;
      if (chunks > 60) throw new Error("head resume did not converge in 60 chunks");
    }
    const tDrive = Date.now() - tDrive0;
    console.log(`multi-chunk drive: ${chunks} chunks in ${tDrive}ms, counts ${chunkCounts.join(" -> ")}`);
    check("converge: the head takes at least 3 chunks", chunks >= 3, `${chunks} chunks`);
    const monotonic = chunkCounts.every((n, i) => i === 0 || n >= chunkCounts[i - 1]);
    check("converge: the counter never resets across chunks", monotonic, chunkCounts.join(" -> "));
    // Non-decreasing, not strictly climbing: a chunk may legitimately
    // add zero files when its whole budget goes to re-downloading
    // and skipping (live linux advanced 36 files on one chunk), so
    // a flat chunk is not a restart - only a drop would be. The
    // convergence and sum checks below are the tripwires for that.
    const incrementsSum = chunkCounts.reduce((sum, n, i) => sum + (i === 0 ? n : n - chunkCounts[i - 1]), 0);
    check("converge: per-chunk increments sum to the total (no file counted twice)", incrementsSum === TOTAL_FILES, `sum=${incrementsSum} total=${TOTAL_FILES}`);
    check("converge: final filesScanned equals filesTotal equals the fixture size", finalHead !== null && finalHead.filesScanned === TOTAL_FILES && finalHead.filesTotal === TOTAL_FILES, `scanned=${finalHead?.filesScanned} total=${finalHead?.filesTotal}`);
    check("converge: the final head carries no accumulator", finalHead !== null && !carriesAccum(finalHead));
    if (finalHead !== null) {
      check("converge: resumed secrets match the one-shot scan exactly", deepDiff(sortSecrets(finalHead), sortSecrets(oneShot)) === null, deepDiff(sortSecrets(finalHead), sortSecrets(oneShot)) ?? "");
      check("converge: resumed frameworks match the one-shot scan", deepDiff(finalHead.frameworks, oneShot.frameworks) === null);
      check("converge: resumed dependencies match the one-shot scan", deepDiff(finalHead.dependencies, oneShot.dependencies) === null, `resumed=${finalHead.dependencies.length} one-shot=${oneShot.dependencies.length}`);
      check("converge: resumed posture matches the one-shot scan", deepDiff(finalHead.posture, oneShot.posture) === null, deepDiff(finalHead.posture, oneShot.posture) ?? "");
      check("converge: no full fake secret in the resumed head", !leaksSecret(JSON.stringify(finalHead), fakeWebhookA) && !leaksSecret(JSON.stringify(finalHead), fakeWebhookB));
    }

    // --- Streaming resume: a retry of a streaming head chunk skips
    // the whole-buffer attempt ---
    // The decision rule first: only a streaming timeout has
    // filesTotal 0 with files scanned (a whole-buffer timeout always
    // knows the list; a download timeout scanned nothing).
    check("streaming-resume: null head was not streaming", headResumeWasStreaming(null) === false);
    check("streaming-resume: filesTotal 0 with files scanned was streaming", headResumeWasStreaming({ filesTotal: 0, filesScanned: 1024 } as HeadPartial) === true);
    check("streaming-resume: filesTotal known was not streaming", headResumeWasStreaming({ filesTotal: TOTAL_FILES, filesScanned: 1024 } as HeadPartial) === false);
    check("streaming-resume: filesTotal 0 with nothing scanned was not streaming", headResumeWasStreaming({ filesTotal: 0, filesScanned: 0 } as HeadPartial) === false);
    check("streaming-resume: a finished head was not streaming", headResumeWasStreaming({ filesTotal: TOTAL_FILES, filesScanned: TOTAL_FILES } as HeadPartial) === false);
    // Then the drive: take the same intermediate head, but present
    // it in streaming-timeout shape (filesTotal 0, as a streaming
    // chunk returns it). The retry must take the streaming reader
    // directly - skipping the whole-buffer download - and still
    // converge with identical findings and no restart. A restart
    // would show up as a count below the resume point, so the
    // strictly-climbing check is the tripwire. The fixture order is
    // the tar order (see the converge drive above), so the skip
    // verification passes instead of restarting.
    const streamHead = { ...firstHead, filesTotal: 0 } as HeadPartial & { headAccumZ?: string };
    let streamCursor: string | null = first.cursor;
    let streamHeadCur: (HeadPartial & { headAccumZ?: string }) | null = streamHead;
    const streamCounts: number[] = [firstScanned];
    let streamChunks = 1;
    let streamFinal: HeadPartial | null = null;
    for (;;) {
      if (streamHeadCur === null) throw new Error("streaming-resume partial without a head");
      const result = await advanceScan({
        owner: "fixture", repo: "repo", cursor: streamCursor, head: streamHeadCur,
        deadlineMs: Date.now() + 300,
        fetchRegistry: stubRegistry,
      });
      streamChunks++;
      if (result.status !== "partial") throw new Error(`expected a partial, got ${result.status}`);
      const nextHead = result.partial.head as (HeadPartial & { headAccumZ?: string }) | null;
      if (nextHead === null) throw new Error("streaming-resume partial without a head");
      streamCounts.push(nextHead.filesScanned);
      if (!carriesAccum(nextHead)) {
        streamFinal = nextHead;
        break;
      }
      streamCursor = result.cursor;
      streamHeadCur = nextHead;
      if (streamChunks > 40) throw new Error("streaming resume did not converge in 40 chunks");
    }
    console.log(`streaming-resume drive: ${streamChunks} chunks, counts ${streamCounts.join(" -> ")}`);
    check("streaming-resume: the retry converges", streamFinal !== null && streamFinal.filesScanned === TOTAL_FILES && streamFinal.filesTotal === TOTAL_FILES, `scanned=${streamFinal?.filesScanned} total=${streamFinal?.filesTotal}`);
    // Non-decreasing, not strictly climbing: see the note on the
    // converge drive above - a chunk may add zero files when its
    // budget goes to the skip, so only a drop proves a restart.
    check("streaming-resume: the counter never drops below the resume point", streamCounts.every((n, i) => i === 0 || n >= streamCounts[i - 1]), streamCounts.join(" -> "));
    if (streamFinal !== null) {
      // The streaming reader scans in tar order and the one-shot scan
      // in sorted order, so the finding SETS must match, not the
      // order. Secrets are already order-normalised by sortSecrets.
      const byJson = (xs: unknown[]) => [...xs].map((x) => JSON.stringify(x)).sort();
      check("streaming-resume: resumed secrets match the one-shot scan exactly", deepDiff(sortSecrets(streamFinal), sortSecrets(oneShot)) === null, deepDiff(sortSecrets(streamFinal), sortSecrets(oneShot)) ?? "");
      check("streaming-resume: resumed frameworks match the one-shot scan", deepDiff(byJson(streamFinal.frameworks), byJson(oneShot.frameworks)) === null);
      check("streaming-resume: resumed dependencies match the one-shot scan", deepDiff(byJson(streamFinal.dependencies), byJson(oneShot.dependencies)) === null);
      check("streaming-resume: resumed posture matches the one-shot scan", deepDiff(byJson(streamFinal.posture), byJson(oneShot.posture)) === null, deepDiff(byJson(streamFinal.posture), byJson(oneShot.posture)) ?? "");
    }
    check("streaming-resume: the input head was not mutated by the drives", (accumOf(firstHead)?.headSecrets.length ?? -2) === firstHeadSecrets, `before=${firstHeadSecrets} after=${accumOf(firstHead)?.headSecrets.length}`);

    // --- Wire cap: the intermediate head never carries unbounded
    // retained contents (DT grows it to hundreds of megabytes) ---
    check("wire-cap: the budget is 5 MB", HEAD_ACCUM_FILES_WIRE_BYTES === 5_000_000, `${HEAD_ACCUM_FILES_WIRE_BYTES}`);
    const bigState = createHeadScanState("fixture", "repo", "main", HEAD_SHA, false);
    bigState.files.set("package.json", JSON.stringify({ name: "fixture", version: "1.0.0" }));
    bigState.files.set("src/big-a.ts", "a".repeat(2_000_000));
    bigState.files.set("src/big-b.ts", "b".repeat(2_000_000));
    bigState.files.set("src/big-c.ts", "c".repeat(2_000_000));
    bigState.scannedPaths = ["package.json", "src/big-a.ts", "src/big-b.ts", "src/big-c.ts"];
    bigState.scannedCount = 4;
    bigState.retainedBytes = 2_000_000 * 3 + 40;
    const bigHead = intermediateHeadFromState(bigState, 4);
    const bigAccum = headAccumFromWire(bigHead.headAccumZ);
    if (bigAccum === null) throw new Error("wire-cap head did not decode");
    const bigBytes = bigAccum.files.reduce((sum, [, content]) => sum + Buffer.byteLength(content, "utf8"), 0);
    const bigPaths = bigAccum.files.map(([path]) => path);
    check("wire-cap: retained contents are capped at the budget", bigBytes <= HEAD_ACCUM_FILES_WIRE_BYTES, `${bigBytes} bytes`);
    check("wire-cap: the manifest is always kept, even past the budget", bigPaths.includes("package.json"), bigPaths.join(","));
    check("wire-cap: truncation is disclosed as incomplete retention", bigHead.retainedIncomplete === true && bigAccum.retainedIncomplete === true);
    check("wire-cap: the counter and paths survive truncation", bigHead.filesScanned === 4 && bigAccum.scannedPaths.length === 4 && bigAccum.scannedCount === 4);
    check("wire-cap: the truncated accumulator still restores", headResumeAccumToState("fixture", "repo", "main", HEAD_SHA, bigAccum) !== null);
    const smallState = createHeadScanState("fixture", "repo", "main", HEAD_SHA, false);
    smallState.files.set("package.json", JSON.stringify({ name: "fixture", version: "1.0.0" }));
    smallState.files.set("src/small.ts", "export const x = 1;\n");
    smallState.scannedPaths = ["package.json", "src/small.ts"];
    smallState.scannedCount = 2;
    smallState.retainedBytes = 60;
    const smallHead = intermediateHeadFromState(smallState, 2);
    check("wire-cap: a retained set under the budget passes through whole", (headAccumFromWire(smallHead.headAccumZ)?.files.length ?? -1) === 2 && smallHead.retainedIncomplete === false);

    // --- 413 fix: a linux-scale intermediate head fits the chunk-2
    // request body with margin ---
    // Live torvalds/linux chunk 1 returned a 6,943,882-byte result
    // line (33,450 files) and chunk 2 answered 413, because the
    // client posts the intermediate head back and Vercel caps
    // serverless request bodies at 4.5 MB. The accumulator now
    // rides gzip compressed (headAccumZ), so the same scale of head
    // must serialise well under that cap. Build a linux-scale state
    // directly: 40,000 scanned paths at linux-like lengths,
    // retained contents past the 5 MB wire cap (truncation
    // exercised, as on the real repo), one manifest, one finding
    // file. The body measured is exactly what ScanProgress posts:
    // { cursor, head, historyFindings }.
    const WIRE_BODY_BUDGET = 3_500_000; // 1 MB of margin under Vercel's 4.5 MB cap
    const linuxState = createHeadScanState("fixture", "linux", "main", HEAD_SHA, true);
    linuxState.files.set("package.json", JSON.stringify({ name: "linux", version: "1.0.0" }));
    const linuxContent = (i: number): string =>
      Array.from({ length: 25 }, (_, j) => `static int device_${i}_op_${j}(struct device *dev, u32 flags) { return ${i * 131 + j * 17}; }\n`).join("");
    for (let i = 0; i < 3400; i++) {
      linuxState.files.set(`drivers/net/ethernet/vendor-${i % 50}/device-${i}.c`, linuxContent(i));
    }
    linuxState.scannedPaths = Array.from({ length: 40000 }, (_, i) => `drivers/net/ethernet/vendor-${i % 50}/device-${i}.c`);
    linuxState.scannedCount = 40000;
    linuxState.retainedBytes = 6_500_000;
    linuxState.retainedIncomplete = true;
    const linuxHead = intermediateHeadFromState(linuxState, 60053);
    const linuxCursor = encodeCursor({ v: 1, owner: "fixture", repo: "linux", branch: "main", headSha: HEAD_SHA, stage: "head", historyMethod: "git", histScanned: 0, histResumeAfter: null, histPage: 1, histIdx: 0, histPageShas: [], histDone: false, histStop: null, histNote: null, headScanned: 40000 });
    const linuxBody = JSON.stringify({ cursor: linuxCursor, head: linuxHead, historyFindings: [] });
    const linuxBodyBytes = Buffer.byteLength(linuxBody, "utf8");
    check("wire-budget: a linux-scale chunk-2 body fits under the 3.5 MB budget", linuxBodyBytes < WIRE_BODY_BUDGET, `${linuxBodyBytes} bytes`);
    const linuxAccum = headAccumFromWire(linuxHead.headAccumZ);
    if (linuxAccum === null) throw new Error("linux-scale head did not decode");
    // The same head in the old plain-JSON form, for the before
    // number: the field is swapped, not duplicated, so this is
    // exactly what chunk 2 used to post.
    const { headAccumZ: _linuxZ, ...linuxHeadNoZ } = linuxHead as HeadPartial & { headAccumZ?: string };
    void _linuxZ;
    const legacyBody = JSON.stringify({ cursor: linuxCursor, head: { ...linuxHeadNoZ, headAccum: linuxAccum }, historyFindings: [] });
    const legacyBodyBytes = Buffer.byteLength(legacyBody, "utf8");
    check("wire-budget: the plain-JSON form of the same head would still 413", legacyBodyBytes > 4_500_000, `${legacyBodyBytes} bytes`);
    check("wire-budget: the decoded accumulator restores", headResumeAccumToState("fixture", "linux", "main", HEAD_SHA, linuxAccum) !== null);
    const linuxRestored = headResumeAccumToState("fixture", "linux", "main", HEAD_SHA, linuxAccum);
    check("wire-budget: the round-trip keeps the count and paths", linuxRestored !== null && linuxRestored.scannedCount === 40000 && linuxRestored.scannedPaths.length === 40000, `scanned=${linuxRestored?.scannedCount} paths=${linuxRestored?.scannedPaths.length}`);
    check("wire-budget: the round-trip keeps the manifest past the cap", linuxRestored !== null && linuxRestored.files.has("package.json"));
    check("wire-form: a legacy plain-object accumulator still decodes", headAccumFromWire(linuxAccum) !== null && headAccumFromWire(linuxAccum)?.scannedCount === 40000);
    check("wire-form: garbage does not decode", headAccumFromWire("not-base64!!!") === null && headAccumFromWire(42) === null && headAccumFromWire(null) === null);
    check("wire-form: an over-long blob does not decode", headAccumFromWire("a".repeat(16_000_001)) === null);

    // --- Deadline granularity: the whole-buffer parse loop checks
    // the deadline after every file, not every 256 ---
    // At 256, a batch of huge files overruns the deadline by tens of
    // seconds before the next check (live DT: one chunk answered at
    // 72 s, past Vercel's 60 s ceiling; at 16 it still overran by
    // 37 s on sixteen multi-megabyte .d.ts files). Twenty 1 MB
    // files, each taking ~67 ms to secret-scan (measured this VM),
    // with a 100 ms deadline: the per-file check fires mid-parse
    // and returns a timeout partial, while a 256-file check would
    // never fire (20 files total) and the scan would run to
    // completion. The fetch patch below serves this tarball for the
    // bigrepo URL.
    const bigTar = buildTarGz(Array.from({ length: 20 }, (_, i) => ({
      path: `big/file-${String(i).padStart(2, "0")}.txt`,
      content: Buffer.from(`Filler line ${i} with ordinary words and no secrets.\n`.repeat(20000)),
    })));
    (globalThis as unknown as { fetch: typeof fetch }).fetch = ((...args: Parameters<typeof fetch>) => {
      const url = String(args[0]);
      if (url.startsWith("https://codeload.github.com/fixture/bigrepo/tar.gz/")) {
        return Promise.resolve(
          new Response(new Uint8Array(bigTar), {
            status: 200,
            headers: { "Content-Type": "application/gzip", "Content-Length": String(bigTar.length) },
          }),
        );
      }
      return realFetch(...args);
    }) as typeof fetch;
    const tBig0 = Date.now();
    let bigPartial: (HeadPartial & { headAccumZ?: string }) | null = null;
    let bigCompleted = false;
    try {
      const bigHead = await scanHead("fixture", "bigrepo", {
        deadlineMs: Date.now() + 100,
        fetchRegistry: stubRegistry,
      });
      bigCompleted = bigHead.filesScanned === 20;
    } catch (err) {
      if (err instanceof HeadTimeoutPartialError) bigPartial = err.head;
      else throw err;
    }
    const tBig = Date.now() - tBig0;
    // Restore the fixture fetch patch for the rest of the suite.
    (globalThis as unknown as { fetch: typeof fetch }).fetch = ((...args: Parameters<typeof fetch>) => {
      const url = String(args[0]);
      if (url.startsWith("https://codeload.github.com/fixture/repo/tar.gz/")) {
        return Promise.resolve(
          new Response(new Uint8Array(tarGz), {
            status: 200,
            headers: { "Content-Type": "application/gzip", "Content-Length": String(tarGz.length) },
          }),
        );
      }
      return realFetch(...args);
    }) as typeof fetch;
    check("deadline-granularity: a huge-file parse stops at the deadline instead of running to completion", bigPartial !== null && !bigCompleted, `partial=${bigPartial !== null} completed=${bigCompleted} scanned=${bigPartial?.filesScanned}`);
    if (bigPartial !== null) {
      check("deadline-granularity: the partial kept files scanned before the deadline", bigPartial.filesScanned >= 1 && bigPartial.filesScanned < 20, `scanned=${bigPartial.filesScanned}`);
    }
    check("deadline-granularity: the attempt ends promptly after the deadline", tBig < 5000, `${tBig}ms`);

    // --- Tampered resume: fails closed with an honest restart note ---
    // Take a real intermediate head + cursor, then lie about the count.
    const tamperedCursorData = { ...decodeCursor(first.cursor, "fixture", "repo"), headScanned: firstScanned + 10 };
    const tampered = await advanceScan({
      owner: "fixture", repo: "repo",
      cursor: encodeCursor(tamperedCursorData),
      head: firstHead,
      deadlineMs: Date.now() + 30_000,
      fetchRegistry: stubRegistry,
    });
    check("tamper: a count mismatch still finishes the head", tampered.status === "partial" && tampered.partial.head !== null && tampered.partial.head.filesScanned === TOTAL_FILES, `status=${tampered.status}`);
    if (tampered.status === "partial") {
      check("tamper: the restart is named in the note", (tampered.partial.note ?? "").includes("restarted from the beginning"), tampered.partial.note ?? "(no note)");
    }
    // And a missing accumulator with a nonzero cursor count restarts too.
    const noAccumCursorData = { ...decodeCursor(first.cursor, "fixture", "repo") };
    const plainHead: HeadPartial = { ...(firstHead as HeadPartial) };
    delete (plainHead as unknown as Record<string, unknown>).headAccumZ;
    delete (plainHead as unknown as Record<string, unknown>).headAccum;
    const noAccum = await advanceScan({
      owner: "fixture", repo: "repo",
      cursor: encodeCursor(noAccumCursorData),
      head: plainHead,
      deadlineMs: Date.now() + 30_000,
      fetchRegistry: stubRegistry,
    });
    if (noAccum.status === "partial") {
      check("tamper: a missing accumulator restarts with the same note", (noAccum.partial.note ?? "").includes("restarted from the beginning"), noAccum.partial.note ?? "(no note)");
    } else {
      check("tamper: a missing accumulator restarts with the same note", false, `status=${noAccum.status}`);
    }

    // --- Live flush: progress lines spread over time, not one end burst ---
    // A slow whole-buffer scan (no deadline) run through the real
    // streamChunk wrapper: the first progress line must arrive well
    // before the result line, and a timer scheduled before the run
    // must fire mid-scan (proving the parse loop yields to the event
    // loop instead of blocking it).
    const tFlush0 = Date.now();
    let timerFiredAt: number | null = null;
    setTimeout(() => {
      timerFiredAt = Date.now() - tFlush0;
    }, 100);
    const lineTimes: number[] = [];
    const arrivalTimes: number[] = [];
    const flushResponse = await streamChunk((onProgress: (p: ScanProgress) => void) =>
      scanHead("fixture", "repo", {
        fetchRegistry: stubRegistry,
        onProgress: (p) => {
          lineTimes.push(Date.now() - tFlush0);
          onProgress(p);
        },
      }),
    );
    if (!flushResponse.body) throw new Error("streamChunk returned no body");
    const flushResult = await readProgressStream(flushResponse.body, () => {
      arrivalTimes.push(Date.now() - tFlush0);
    });
    const tFlush = Date.now() - tFlush0;
    // streamChunk carries run()'s return value as the result line, so
    // here the result IS the HeadPartial, not an AdvanceResult.
    const flushHead = flushResult as HeadPartial | null;
    check("flush: the streamed scan finishes with the full count", flushHead !== undefined && flushHead !== null && flushHead.filesScanned === TOTAL_FILES, `scanned=${flushHead?.filesScanned}`);
    check("flush: progress lines arrived (not a silent run)", arrivalTimes.length >= 2, `${arrivalTimes.length} lines received`);
    if (arrivalTimes.length >= 2) {
      const spread = arrivalTimes[arrivalTimes.length - 1] - arrivalTimes[0];
      check("flush: first line arrives well before the last (spread over time, not one burst)", spread >= 1000, `first=${arrivalTimes[0]}ms last=${arrivalTimes[arrivalTimes.length - 1]}ms spread=${spread}ms total=${tFlush}ms`);
      const monoLines = arrivalTimes.every((t, i) => i === 0 || t >= arrivalTimes[i - 1]);
      check("flush: progress line arrival times are non-decreasing", monoLines);
    }
    check("flush: progress lines were also emitted spread over time", lineTimes.length >= 2 && lineTimes[lineTimes.length - 1] - lineTimes[0] >= 1000, `${lineTimes.length} emissions`);
    check("flush: a timer scheduled before the run fired mid-scan (the loop yields)", timerFiredAt !== null && timerFiredAt < tFlush - 500, `timer fired at ${timerFiredAt}ms, run took ${tFlush}ms`);

    // --- Slow-link dead zone: a timer abort after substantial
    // bytes routes to streaming instead of a 0-file timeout ---
    // Live, Dec 6 2026: codeload sends no Content-Length and the
    // link ran at ~2.2 MB/s, so the whole-buffer attempt never
    // reached the 100 MB switch - the 30 s timer fired first at
    // ~66 MB, every chunk answered a 0-file timeout, and the scan
    // could never start. The fetch patch below drips a ~6.5 MB
    // tarball at ~1.7 MB/s with no Content-Length, and the attempt
    // gets a 2000 ms deadline: the buffer timer fires after ~3.3 MB
    // arrived. The chunk must come back a partial WITH a head and
    // files scanned (streaming picked up in its remaining budget),
    // not the old 0-file timeout shape. The tarball root still says
    // fixture-repo (buildTarGz hardcodes it); the parser strips the
    // first segment blindly, so the files land the same.
    // Xorshift32, top byte per step: the low byte of an LCG repeats
    // with period 256 and gzip crushes it (the first version of
    // this fixture compressed 6 MB to 372 KB and the drip finished
    // before the timer - the test passed for the wrong reason).
    const slowFiller = Buffer.alloc(8_000_000);
    let slowSeed = 123456789;
    for (let i = 0; i < slowFiller.length; i++) {
      slowSeed ^= slowSeed << 13;
      slowSeed ^= slowSeed >>> 17;
      slowSeed ^= slowSeed << 5;
      slowFiller[i] = (slowSeed >>> 24) & 0xff;
    }
    const slowTar = buildTarGz([
      ...FIXTURE_FILES.map((f) => ({ path: f.path, content: Buffer.from(f.content, "utf8") })),
      { path: "filler/big.bin", content: slowFiller },
    ]);
    console.log(`dead-zone fixture: tarball ${slowTar.length} bytes`);
    // The drip MUST honor the fetch AbortSignal: both the
    // whole-buffer timer and the streaming budget end the download
    // by aborting it, and a synthetic fetch that ignores the signal
    // lets the drip run to completion (the first version of this
    // test passed for the wrong reason - the parse-loop deadline,
    // not the abort). When the signal fires, the stream errors
    // with an AbortError, exactly like a real aborted fetch.
    const dripResponse = (buf: Buffer, signal?: AbortSignal) => {
      let timer: ReturnType<typeof setTimeout> | null = null;
      let stopped = false;
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const abort = () => {
            if (stopped) return;
            stopped = true;
            if (timer !== null) clearTimeout(timer);
            const err = new Error("aborted");
            err.name = "AbortError";
            try {
              controller.error(err);
            } catch {
              // Already closed or errored.
            }
          };
          if (signal) {
            if (signal.aborted) {
              abort();
              return;
            }
            signal.addEventListener("abort", abort, { once: true });
          }
          let off = 0;
          const pump = () => {
            if (stopped) return;
            if (off >= buf.length) {
              stopped = true;
              controller.close();
              return;
            }
            const end = Math.min(buf.length, off + 256 * 1024);
            try {
              controller.enqueue(new Uint8Array(buf.subarray(off, end)));
            } catch {
              stopped = true;
              return;
            }
            off = end;
            timer = setTimeout(pump, 150);
          };
          pump();
        },
        cancel() {
          stopped = true;
          if (timer !== null) clearTimeout(timer);
        },
      });
      return new Response(stream, { status: 200, headers: { "Content-Type": "application/gzip" } });
    };
    (globalThis as unknown as { fetch: typeof fetch }).fetch = ((...args: Parameters<typeof fetch>) => {
      const url = String(args[0]);
      if (url.startsWith("https://codeload.github.com/fixture/slowrepo/tar.gz/")) {
        const init = args[1] as { signal?: AbortSignal } | undefined;
        return Promise.resolve(dripResponse(slowTar, init?.signal));
      }
      return realFetch(...args);
    }) as typeof fetch;
    const tSlow0 = Date.now();
    const slow = await advanceScan({
      owner: "fixture", repo: "slowrepo", cursor: null,
      deadlineMs: Date.now() + 2000,
      fetchRegistry: stubRegistry,
    });
    const tSlow = Date.now() - tSlow0;
    // Restore the fixture fetch patch for the rest of the suite.
    (globalThis as unknown as { fetch: typeof fetch }).fetch = ((...args: Parameters<typeof fetch>) => {
      const url = String(args[0]);
      if (url.startsWith("https://codeload.github.com/fixture/repo/tar.gz/")) {
        return Promise.resolve(
          new Response(new Uint8Array(tarGz), {
            status: 200,
            headers: { "Content-Type": "application/gzip", "Content-Length": String(tarGz.length) },
          }),
        );
      }
      return realFetch(...args);
    }) as typeof fetch;
    check("dead-zone: a slow download answers a partial, not a throw", slow.status === "partial", `status=${slow.status}`);
    if (slow.status === "partial") {
      const slowHead = slow.partial.head as (HeadPartial & { headAccumZ?: string }) | null;
      check("dead-zone: the partial carries an intermediate head, not the 0-file timeout shape", slowHead !== null && carriesAccum(slowHead), `head=${slowHead === null ? "null" : "present"} accum=${carriesAccum(slowHead) ? "present" : "absent"}`);
      check("dead-zone: the partial kept files scanned before the abort", (slowHead?.filesScanned ?? 0) > 0, `filesScanned=${slowHead?.filesScanned ?? 0}`);
      check("dead-zone: the cursor carries the resume count", decodeCursor(slow.cursor, "fixture", "slowrepo").headScanned === (slowHead?.filesScanned ?? -1), `headScanned=${decodeCursor(slow.cursor, "fixture", "slowrepo").headScanned}`);
    } else {
      check("dead-zone: the partial carries an intermediate head, not the 0-file timeout shape", false, `status=${slow.status}`);
      check("dead-zone: the partial kept files scanned before the abort", false, `status=${slow.status}`);
      check("dead-zone: the cursor carries the resume count", false, `status=${slow.status}`);
    }
    check("dead-zone: the attempt ends instead of hanging on the drip", tSlow < 8000, `${tSlow}ms`);

    // --- Start route: passes its deadline through and completes ---
    check("deadline-value: HEAD_ATTEMPT_DEADLINE_MS is 40 seconds", HEAD_ATTEMPT_DEADLINE_MS === 40_000, `${HEAD_ATTEMPT_DEADLINE_MS}ms`);
    const tRoute0 = Date.now();
    const routeRes = await startPost(
      new Request("http://127.0.0.1/api/scan/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ owner: "fixture", repo: "repo" }),
      }),
    );
    if (!routeRes.body) throw new Error("start route returned no body");
    const routeResult = await readProgressStream(routeRes.body, () => undefined);
    const tRoute = Date.now() - tRoute0;
    const routePartial = (routeResult as { status?: string; partial?: { head?: HeadPartial }; cursor?: string } | null);
    check("route: the start route answers a partial with the full head", routePartial?.status === "partial" && routePartial?.partial?.head?.filesScanned === TOTAL_FILES, `status=${routePartial?.status} scanned=${routePartial?.partial?.head?.filesScanned} in ${tRoute}ms`);
    if (routePartial?.cursor) {
      check("route: the start route cursor moves to history", decodeCursor(routePartial.cursor, "fixture", "repo").stage === "history");
    } else {
      check("route: the start route cursor moves to history", false, "no cursor");
    }
    check("route: the start attempt finishes well inside its 40 s deadline", tRoute < 40_000, `${tRoute}ms`);

    // --- Self-check: no em dashes anywhere in this file ---
    const ownSource = await readFile(join(process.cwd(), "scripts", "test-phase24-resume.ts"), "utf8");
    check("self-check: no em dashes in this file", !ownSource.includes("\u2014"));
  } finally {
    (globalThis as unknown as { fetch: typeof fetch }).fetch = realFetch;
    setRemoteHeadResolverForTests(null);
  }

  console.log(failures === 0 ? `\nAll ${checks} Phase 24 resume tests passed.` : `\n${failures} of ${checks} test(s) FAILED.`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("Phase 24 resume test crashed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
