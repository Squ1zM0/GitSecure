// Phase 24 zip-range resume + log-parse bound tests.
// Run: npm run test:phase24-zip
//
// Offline only: zipballs and tarballs are built in memory, the Range
// server is local, the git fixtures are local repos over git
// http-backend. Nothing here downloads a big repo, touches the live
// GitHub API, or writes large files anywhere (/tmp is a 512M tmpfs).
//
// Asserts: central-directory parse from a trailing Range fetch against
// a local server; batching + resume-by-offset (a killed mid-HEAD scan
// resumes and completes with no entry scanned twice and none missed);
// a byte-identical HeadPartial between the tarball path and the zip
// path for the same fixture repo; the trigger keeps the tarball path
// for a small repo; the log-parse respects a short deadlineMs on a
// synthetic large log; the walker matches git.log order + changes;
// cursor backward compatibility and strict validation of the new zip
// fields; the wire accumulator is gzip compressed (zipAccumZ), so a
// big-repo intermediate head fits the chunk request body. The file
// checks itself for em dashes at the end.

import { readFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFile, spawn } from "node:child_process";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { deflateRawSync, gzipSync } from "node:zlib";
import fs from "node:fs";
import git from "isomorphic-git";
import { scanHead, scanHeadZipBatch, predictHeadSeconds, headAccumFromWire, headExceedsSafeBudget, ZIP_TRIGGER_BYTES, type HeadZipAccum, type ZipResumeState } from "../src/lib/scan";
import type { HeadPartial } from "../src/lib/types";
import { fetchZipCentralDirectory, probeZipRangeSupport, crc32 } from "../src/lib/zipball";
import { encodeCursor, decodeCursor, initialHistoryCursor, type ScanCursorData } from "../src/lib/cursor";
import { walkLogEntries, getCommitChanges, scanHistoryViaGit, clearHistoryCache, setRemoteHeadResolverForTests, type LogWalkState } from "../src/lib/history";
import type { RegistryFetcher, RegistryResponse } from "../src/lib/phantom-pwned";
import { leaksSecret } from "../src/lib/redact";

let failures = 0;
let checks = 0;
function check(name: string, ok: boolean, extra = "") {
  checks++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
  if (!ok) failures++;
}

function gitCmd(cwd: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile("git", args, { cwd }, (err, stdout) => {
      if (err) reject(new Error(`git ${args.join(" ")} failed: ${err.message}`));
      else resolve(stdout.trim());
    });
  });
}

/** Registry stub: every lookup 404s, so phantom + omni fail open
 *  deterministically and the suite never touches a live registry. */
const stubRegistry: RegistryFetcher = async (): Promise<RegistryResponse> => ({
  status: 404,
  json: async () => ({}),
});

// ---------------------------------------------------------------------------
// Fixture repo (same files, same order, in both archives)
// ---------------------------------------------------------------------------

const FAKE = "FAKE";
const fakeWebhook =
  "https://discord.com/api/webhooks/" + "123456789012345678/" + FAKE.repeat(6) + "123456";
const HEAD_SHA = "a".repeat(40);

const FIXTURE_FILES: { path: string; content: string }[] = [
  { path: "package.json", content: JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { express: "4.18.2", lodash: "4.17.21" } }, null, 2) + "\n" },
  // The fake webhook lives in a retained .ts file, and the same URL
  // string is referenced from a second retained .ts file, so usage
  // annotations cannot diverge between the whole-buffer tarball path
  // (full corpus) and the zip path (retained corpus): every file
  // here is retained in both.
  { path: "src/retained-a.ts", content: `export const HOOK = "${fakeWebhook}";\n` },
  { path: "src/retained-b.ts", content: `export const FALLBACK_URL = "${fakeWebhook}";\nexport const NOTIFY_URL = FALLBACK_URL;\n` },
  { path: "src/index.ts", content: `export const hello = "world";\nconsole.log(hello);\n` },
  { path: ".github/workflows/ci.yml", content: "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm test\n" },
  { path: ".env", content: "NODE_ENV=test\n" },
];
const FIXTURE_PATHS = FIXTURE_FILES.map((f) => f.path);

/** Minimal zip writer: local headers + central directory + EOCD.
 *  One entry stored, the rest deflated, so both methods are covered.
 *  Every name carries the root prefix, as a codeload zipball does. */
function buildZip(entries: { path: string; content: Buffer; method: 0 | 8 }[]): Buffer {
  const root = "fixture-repo-main/";
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(root + entry.path, "utf8");
    const data = entry.method === 8 ? deflateRawSync(entry.content) : entry.content;
    const crc = crc32(entry.content);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(entry.method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(entry.content.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, name, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(entry.method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(entry.content.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const cdStart = offset;
  const cd = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(cdStart, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, cd, eocd]);
}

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

/** Local HTTP server serving one zipball. /range.zip honours Range
 *  requests (206 + Content-Range, including suffix ranges, clamped
 *  to the file); /norange.zip always answers 200 with the full body,
 *  like codeload does today. */
function startRangeServer(zipBuf: Buffer) {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const honor = url.pathname === "/range.zip";
    const range = req.headers.range;
    if (honor && range) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (m) {
        let start: number;
        let end: number;
        if (m[1] === "" && m[2] !== "") {
          const n = parseInt(m[2], 10);
          start = Math.max(0, zipBuf.length - n);
          end = zipBuf.length - 1;
        } else {
          start = parseInt(m[1] || "0", 10);
          end = m[2] !== "" ? Math.min(parseInt(m[2], 10), zipBuf.length - 1) : zipBuf.length - 1;
        }
        if (start > end || start >= zipBuf.length) {
          res.statusCode = 416;
          res.setHeader("Content-Range", `bytes */${zipBuf.length}`);
          res.end();
          return;
        }
        res.statusCode = 206;
        res.setHeader("Content-Range", `bytes ${start}-${end}/${zipBuf.length}`);
        res.setHeader("Content-Length", String(end - start + 1));
        res.setHeader("Accept-Ranges", "bytes");
        res.end(zipBuf.subarray(start, end + 1));
        return;
      }
    }
    res.statusCode = 200;
    res.setHeader("Content-Length", String(zipBuf.length));
    res.setHeader("Accept-Ranges", honor ? "bytes" : "none");
    res.end(zipBuf);
  });
  return server;
}

async function listen(server: ReturnType<typeof createServer>): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as { port: number }).port;
}

async function close(server: ReturnType<typeof createServer>): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function main() {
  const zipBuf = buildZip(
    FIXTURE_FILES.map((f, i) => ({ path: f.path, content: Buffer.from(f.content, "utf8"), method: (i === 5 ? 0 : 8) as 0 | 8 })),
  );
  const tarGz = buildTarGz(FIXTURE_FILES.map((f) => ({ path: f.path, content: Buffer.from(f.content, "utf8") })));
  const rangeServer = startRangeServer(zipBuf);
  const port = await listen(rangeServer);
  const zipUrl = `http://127.0.0.1:${port}/range.zip`;
  const noRangeUrl = `http://127.0.0.1:${port}/norange.zip`;
  const batchTimings: number[] = [];

  try {
    // --- Central directory from a trailing Range fetch ---
    const dir = await fetchZipCentralDirectory(zipUrl);
    check("CD parse: entry count matches the fixture", dir.entries.length === FIXTURE_FILES.length, `${dir.entries.length} entries`);
    check(
      "CD parse: entry paths match the fixture in order (root prefix stripped)",
      dir.entries.map((e) => e.path).join(",") === FIXTURE_PATHS.join(","),
      dir.entries.map((e) => e.path).join(","),
    );
    check("CD parse: first entry starts at offset 0", dir.entries[0]?.localHeaderOffset === 0, `offset=${dir.entries[0]?.localHeaderOffset}`);
    // The end offset is where the central directory starts (the end
    // of the last entry's data), not the archive length: recomputed
    // here from the builder inputs (30-byte local header + name +
    // data per entry).
    const expectedEnd = FIXTURE_FILES.reduce((off, f, i) => {
      const content = Buffer.from(f.content, "utf8");
      const dataLen = i === 5 ? content.length : deflateRawSync(content).length;
      return off + 30 + Buffer.byteLength("fixture-repo-main/" + f.path, "utf8") + dataLen;
    }, 0);
    check("CD parse: end offset is the central-directory start (end of entry data)", dir.endOffset === expectedEnd, `endOffset=${dir.endOffset} expected=${expectedEnd}`);
    check("CD parse: total bytes equal the archive length", dir.totalBytes === zipBuf.length, `totalBytes=${dir.totalBytes} len=${zipBuf.length}`);
    check("CD parse: methods are stored + deflate as built", dir.entries.some((e) => e.method === 0) && dir.entries.some((e) => e.method === 8));

    // --- Range probe: true where Range is honoured, false where ignored ---
    check("probe: Range-supporting server answers true", (await probeZipRangeSupport(zipUrl)) === true);
    check("probe: Range-ignoring server (codeload shape) answers false", (await probeZipRangeSupport(noRangeUrl)) === false);

    // --- Trigger: small repo keeps the tarball path ---
    check("trigger: TechDirect size (1,766,379) predicts under 4s", predictHeadSeconds(1_766_379) > 2 && predictHeadSeconds(1_766_379) < 4, `${predictHeadSeconds(1_766_379).toFixed(2)}s`);
    check("trigger: TechDirect size does not exceed the safe budget", headExceedsSafeBudget(1_766_379) === false);
    check("trigger: linux size (274,863,049) predicts 50-57s", predictHeadSeconds(274_863_049) > 50 && predictHeadSeconds(274_863_049) < 57, `${predictHeadSeconds(274_863_049).toFixed(2)}s`);
    check("trigger: linux size exceeds the safe budget", headExceedsSafeBudget(274_863_049) === true);
    check("trigger: at the 120MB threshold the prediction is still under 25s", headExceedsSafeBudget(ZIP_TRIGGER_BYTES) === false, `${predictHeadSeconds(ZIP_TRIGGER_BYTES).toFixed(2)}s`);
    check("trigger: 121MB crosses the 25s budget", headExceedsSafeBudget(121_000_000) === true, `${predictHeadSeconds(121_000_000).toFixed(2)}s`);

    // --- Batching + resume-by-offset ---
    let zipState: ZipResumeState | null = null;
    let accum: HeadZipAccum | null = null;
    const seenPaths: string[] = [];
    let prevScannedLen = 0;
    let batches = 0;
    let scannedSum = 0;
    let finalBatchScanned = 0;
    let zipHead: HeadPartial | null = null;
    for (;;) {
      const t0 = Date.now();
      const result = await scanHeadZipBatch("fixture", "repo", {
        branch: "main",
        headSha: HEAD_SHA,
        zipState,
        accum,
        fetchRegistry: stubRegistry,
        zipUrlOverride: zipUrl,
        batchBytes: 400,
      });
      batchTimings.push(Date.now() - t0);
      batches++;
      scannedSum += result.scannedThisBatch;
      if (result.done) {
        // The final batch's newly scanned paths are not in its head
        // (no accumulator rides a finished head), so they are counted
        // here and proven by the tarball-equivalence check below.
        finalBatchScanned = result.scannedThisBatch;
        zipHead = result.head;
        check("resume: final batch reports done", true);
        break;
      }
      const acc = headAccumFromWire((result.head as unknown as { zipAccumZ?: unknown; zipAccum?: unknown }).zipAccumZ ?? (result.head as unknown as { zipAccum?: unknown }).zipAccum ?? null);
      check(`resume: batch ${batches} carries an accumulator`, acc !== null);
      if (acc === null) throw new Error("intermediate head without a decodable zipAccumZ");
      const newPaths = acc.scannedPaths.slice(prevScannedLen);
      seenPaths.push(...newPaths);
      prevScannedLen = acc.scannedPaths.length;
      check(`resume: batch ${batches} reports the same totals`, result.head.filesTotal === FIXTURE_FILES.length, `filesTotal=${result.head.filesTotal}`);
      check(`resume: batch ${batches} intermediate head has empty result arrays`, result.head.secrets.length === 0 && result.head.frameworks.length === 0 && result.head.dependencies.length === 0 && result.head.posture.length === 0);
      if (result.nextZipState === null) throw new Error("unfinished batch without a resume state");
      zipState = result.nextZipState;
      accum = acc;
      if (batches > 50) throw new Error("zip batching did not finish in 50 batches");
    }
    check("resume: the scan split into more than one batch", batches > 1, `${batches} batches`);
    check("resume: intermediate batches scanned distinct fixture paths, in order", seenPaths.length === new Set(seenPaths).size && seenPaths.join(",") === FIXTURE_PATHS.slice(0, seenPaths.length).join(","), seenPaths.join(","));
    check("resume: intermediate + final batch counts sum to the fixture size", seenPaths.length + finalBatchScanned === FIXTURE_FILES.length, `${seenPaths.length} + ${finalBatchScanned}`);
    check("resume: per-batch scanned counts sum to the fixture size", scannedSum === FIXTURE_FILES.length, `${scannedSum}`);
    check("resume: final head counts all files", zipHead !== null && zipHead.filesScanned === FIXTURE_FILES.length && zipHead.filesTotal === FIXTURE_FILES.length, `scanned=${zipHead?.filesScanned} total=${zipHead?.filesTotal}`);
    check("resume: final head carries no accumulator", zipHead !== null && (zipHead as unknown as { zipAccum?: unknown; zipAccumZ?: unknown }).zipAccum === undefined && (zipHead as unknown as { zipAccumZ?: unknown }).zipAccumZ === undefined);
    console.log(`zip batch timings (ms): ${batchTimings.join(", ")}`);

    // --- Byte-identical HeadPartial: tarball path vs zip path ---
    // The tarball path runs the real scanHead: the remote-head
    // resolver is overridden for the fixture (test hook) and global
    // fetch is patched to serve the fixture tarball, so the
    // whole-buffer path runs end to end. The zip path above ran
    // scanHeadZipBatch over the same fixture over HTTP.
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
    let tarHead: HeadPartial;
    try {
      tarHead = await scanHead("fixture", "repo", { fetchRegistry: stubRegistry });
    } finally {
      (globalThis as unknown as { fetch: typeof fetch }).fetch = realFetch;
      setRemoteHeadResolverForTests(null);
    }
    check("equivalence: tarball path counts all files", tarHead.filesScanned === FIXTURE_FILES.length && tarHead.filesTotal === FIXTURE_FILES.length, `scanned=${tarHead.filesScanned} total=${tarHead.filesTotal}`);
    check("equivalence: tarball path finds the fake webhook twice (both retained files)", tarHead.secrets.filter((s) => s.type === "discord-webhook").length === 2, `${tarHead.secrets.filter((s) => s.type === "discord-webhook").length} webhook findings`);
    check("equivalence: no full fake secret in either head", !leaksSecret(JSON.stringify(tarHead), fakeWebhook) && zipHead !== null && !leaksSecret(JSON.stringify(zipHead), fakeWebhook));
    const diff = zipHead === null ? "zip head is null" : deepDiff(tarHead, zipHead);
    check("equivalence: zip HeadPartial is deep-equal to the tarball HeadPartial", diff === null, diff ?? "");
    check("equivalence: both heads list the same dependencies", tarHead.dependencies.length === (zipHead?.dependencies.length ?? -1), `tar=${tarHead.dependencies.length} zip=${zipHead?.dependencies.length}`);
    check("equivalence: both heads agree on posture", tarHead.posture.length === (zipHead?.posture.length ?? -1), `tar=${tarHead.posture.length} zip=${zipHead?.posture.length}`);

    // --- Cursor: old cursors decode with defaults, new fields validate ---
    const baseCursor: ScanCursorData = {
      v: 1, owner: "fixture", repo: "repo", branch: "main", headSha: HEAD_SHA,
      stage: "history", historyMethod: "git",
      histScanned: 0, histResumeAfter: null, histPage: 1, histIdx: 0, histPageShas: [],
      histDone: false, histStop: null, histNote: null,
    };
    const decodedOld = decodeCursor(encodeCursor(baseCursor), "fixture", "repo");
    check("cursor: old cursor (no zip fields) decodes with zipMode false", decodedOld.zipMode === false);
    check("cursor: old cursor defaults zip offsets to 0", decodedOld.zipNextOffset === 0 && decodedOld.zipTotalEntries === 0 && decodedOld.zipEndOffset === 0);
    const zipCursor: ScanCursorData = { ...baseCursor, stage: "head", zipMode: true, zipNextOffset: 1234, zipTotalEntries: 97, zipEndOffset: 5678 };
    const decodedZip = decodeCursor(encodeCursor(zipCursor), "fixture", "repo");
    check("cursor: zip cursor round-trips all four fields", decodedZip.zipMode === true && decodedZip.zipNextOffset === 1234 && decodedZip.zipTotalEntries === 97 && decodedZip.zipEndOffset === 5678);
    const historyCursor = initialHistoryCursor(tarHead);
    check("cursor: initialHistoryCursor mints a non-zip history cursor", historyCursor.stage === "history" && historyCursor.zipMode !== true);
    const rawCursor = (c: Record<string, unknown>) => Buffer.from(JSON.stringify(c), "utf8").toString("base64url");
    const expectDecodeThrows = (name: string, mutate: (c: Record<string, unknown>) => void) => {
      const raw = JSON.parse(Buffer.from(encodeCursor(zipCursor), "base64url").toString("utf8")) as Record<string, unknown>;
      mutate(raw);
      let threw = false;
      try {
        decodeCursor(rawCursor(raw), "fixture", "repo");
      } catch {
        threw = true;
      }
      check(`cursor: rejects ${name}`, threw);
    };
    expectDecodeThrows("a negative zip offset", (c) => { c.zipNextOffset = -1; });
    expectDecodeThrows("a non-integer zip offset", (c) => { c.zipNextOffset = 1.5; });
    expectDecodeThrows("zipMode on a history-stage cursor", (c) => { c.stage = "history"; });
    expectDecodeThrows("an end offset before the next offset", (c) => { c.zipEndOffset = 100; });
    expectDecodeThrows("zipMode with a missing offset field", (c) => { delete c.zipNextOffset; });
    expectDecodeThrows("a non-boolean zipMode", (c) => { c.zipMode = "yes"; });

    // --- Walker unit test: order + changes match git.log, incl. a merge ---
    const smallDir = await mkdtemp(join(tmpdir(), "gitsecure-phase24-small-"));
    try {
      await gitCmd(smallDir, ["init", "-b", "main"]);
      await gitCmd(smallDir, ["config", "user.email", "test@example.com"]);
      await gitCmd(smallDir, ["config", "user.name", "GitSecure Test"]);
      const smallHook = "https://discord.com/api/webhooks/" + "111111111111111111/" + FAKE.repeat(6) + "123456";
      await writeFile(join(smallDir, "app.js"), `const HOOK = "${smallHook}";\n`);
      await gitCmd(smallDir, ["add", "."]);
      await gitCmd(smallDir, ["commit", "-m", "plant webhook"]);
      await writeFile(join(smallDir, "app.js"), "module.exports = {};\n");
      await writeFile(join(smallDir, "notes.txt"), "notes\n");
      await gitCmd(smallDir, ["add", "."]);
      await gitCmd(smallDir, ["commit", "-m", "remove webhook"]);
      await gitCmd(smallDir, ["checkout", "-b", "feature"]);
      await writeFile(join(smallDir, "feature.txt"), "feature\n");
      await gitCmd(smallDir, ["add", "."]);
      await gitCmd(smallDir, ["commit", "-m", "feature work"]);
      await gitCmd(smallDir, ["checkout", "main"]);
      await gitCmd(smallDir, ["merge", "--no-ff", "feature", "-m", "merge feature"]);
      await writeFile(join(smallDir, "notes.txt"), "notes v2\n");
      await gitCmd(smallDir, ["add", "."]);
      await gitCmd(smallDir, ["commit", "-m", "notes v2"]);
      const count = await gitCmd(smallDir, ["rev-list", "--count", "HEAD"]);
      check("walker: small fixture really has 5 commits", count === "5", `${count} commits`);

      const reference = await git.log({ fs, dir: smallDir, ref: "main", includeChanges: true });
      const state: LogWalkState = { deadlineHit: false, yielded: 0 };
      const walked: { oid: string; changes: Array<[string | null, string | null, string]> }[] = [];
      for await (const entry of walkLogEntries({ dir: smallDir, ref: "main", cache: {}, state })) {
        const changes = entry.parent.length > 1 ? [] : await getCommitChanges(smallDir, {}, entry.oid, entry.parent[0] ?? null);
        walked.push({ oid: entry.oid, changes });
      }
      check("walker: yields every commit", walked.length === reference.length && state.yielded === reference.length, `${walked.length} walked vs ${reference.length} reference`);
      check("walker: never hits the deadline on a generous budget", state.deadlineHit === false);
      check(
        "walker: oid order matches git.log exactly",
        walked.map((w) => w.oid).join(",") === reference.map((r) => r.oid).join(","),
      );
      const sortChanges = (cs: Array<[string | null, string | null, string]>) =>
        [...cs].sort((a, b) => (a[2] < b[2] ? -1 : a[2] > b[2] ? 1 : 0));
      let changesMatch = true;
      for (let i = 0; i < reference.length; i++) {
        // git.log diffs a merge against its first parent, but the
        // production walk treats merges as no-diff (like `git log
        // -p`), and getCommitChanges is only ever called for
        // non-merges - so the merge side is normalized to [] here.
        const refParentCount = ((reference[i]?.commit as unknown as { parent?: string[] }).parent ?? []).length;
        const refChanges = refParentCount > 1
          ? []
          : ((reference[i]?.commit as unknown as { changes?: Array<[string | null, string | null, string]> }).changes ?? []);
        const ref = sortChanges(refChanges);
        const got = sortChanges(walked[i]?.changes ?? []);
        if (deepDiff(ref, got) !== null) changesMatch = false;
      }
      check("walker: per-commit changes match git.log (incl. merge with no diff, root vs empty tree)", changesMatch);

      // Deadline already past: the walker yields nothing and says so.
      const pastState: LogWalkState = { deadlineHit: false, yielded: 0 };
      let pastYielded = 0;
      for await (const _entry of walkLogEntries({ dir: smallDir, ref: "main", cache: {}, deadlineMs: Date.now() - 1000, state: pastState })) {
        pastYielded++;
      }
      check("walker: a past deadline yields zero commits and flags deadlineHit", pastYielded === 0 && pastState.deadlineHit === true && pastState.yielded === 0);
    } finally {
      await rm(smallDir, { recursive: true, force: true }).catch(() => undefined);
    }

    // --- Log-parse bound: a synthetic large log respects deadlineMs ---
    // 6000 commits over git smart HTTP (same bridge as test-history):
    // the root plants a fake webhook, every later commit rewrites the
    // same one-line file, so the tree stays tiny and the walk cost is
    // the log traversal itself.
    const startGitSmartHttp = (root: string) =>
      createServer((req: IncomingMessage, res: ServerResponse) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1");
        const child = spawn("git", ["http-backend"], {
          env: {
            ...process.env,
            GIT_PROJECT_ROOT: root,
            GIT_HTTP_EXPORT_ALL: "1",
            PATH_INFO: url.pathname,
            QUERY_STRING: url.search.slice(1),
            REQUEST_METHOD: req.method ?? "GET",
            CONTENT_TYPE: (req.headers["content-type"] as string) ?? "",
            CONTENT_LENGTH: (req.headers["content-length"] as string) ?? "",
            REMOTE_ADDR: "127.0.0.1",
          },
        });
        let headerDone = false;
        let headerBuf = Buffer.alloc(0);
        child.stdout.on("data", (chunk: Buffer) => {
          if (headerDone) {
            res.write(chunk);
            return;
          }
          headerBuf = Buffer.concat([headerBuf, chunk]);
          const idx = headerBuf.indexOf("\r\n\r\n");
          if (idx >= 0) {
            for (const line of headerBuf.subarray(0, idx).toString("utf8").split("\r\n")) {
              const m = /^([^:]+):\s*(.*)$/.exec(line);
              if (!m) continue;
              if (m[1].toLowerCase() === "status") res.statusCode = parseInt(m[2], 10);
              else res.setHeader(m[1], m[2]);
            }
            headerDone = true;
            res.write(headerBuf.subarray(idx + 4));
          }
        });
        child.stdout.on("end", () => res.end());
        child.stderr.on("data", () => undefined);
        child.on("error", () => {
          if (!res.headersSent) res.statusCode = 500;
          res.end();
        });
        req.pipe(child.stdin);
      });

    const TOTAL_COMMITS = 6000;
    const bigRoot = await mkdtemp(join(tmpdir(), "gitsecure-phase24-big-"));
    const bigRepo = join(bigRoot, "repo");
    try {
      await gitCmd(bigRoot, ["init", "-b", "main", "repo"]);
      await gitCmd(bigRepo, ["config", "user.email", "test@example.com"]);
      await gitCmd(bigRepo, ["config", "user.name", "GitSecure Test"]);
      const bigHook = "https://discord.com/api/webhooks/" + "222222222222222222/" + FAKE.repeat(6) + "123456";
      const rootContent = `const HOOK = "${bigHook}";\n`;
      const streamLines: string[] = [
        "blob",
        "mark :100000",
        `data ${Buffer.byteLength(rootContent, "utf8")}`,
        rootContent,
        "commit refs/heads/main",
        "mark :1",
        "author GitSecure Test <test@example.com> 1700000000 +0000",
        "committer GitSecure Test <test@example.com> 1700000000 +0000",
        `data ${"plant webhook in root commit".length}`,
        "plant webhook in root commit",
        "M 100644 :100000 app.js",
        "",
      ];
      for (let i = 2; i <= TOTAL_COMMITS; i++) {
        const content = `// change ${i}\n`;
        const msg = `change ${i}`;
        streamLines.push(
          "blob",
          `mark :${100000 + i}`,
          `data ${Buffer.byteLength(content, "utf8")}`,
          content,
          "commit refs/heads/main",
          `mark :${i}`,
          "author GitSecure Test <test@example.com> 1700000000 +0000",
          "committer GitSecure Test <test@example.com> 1700000000 +0000",
          `data ${msg.length}`,
          msg,
          `from :${i - 1}`,
          `M 100644 :${100000 + i} app.js`,
          "",
        );
      }
      await new Promise<void>((resolve, reject) => {
        const child = spawn("git", ["fast-import", "--quiet"], { cwd: bigRepo });
        child.on("error", reject);
        child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`fast-import exited ${code}`))));
        child.stdin.end(streamLines.join("\n"));
      });
      const bigCount = await gitCmd(bigRepo, ["rev-list", "--count", "HEAD"]);
      check("log-parse: fixture really has 6000 commits", bigCount === String(TOTAL_COMMITS), `${bigCount} commits`);
      const bigServer = startGitSmartHttp(bigRoot);
      const bigPort = await listen(bigServer);
      const bigBase = `http://127.0.0.1:${bigPort}/repo`;
      try {
        // Full run, no deadline: the baseline time and count.
        clearHistoryCache();
        const t0 = Date.now();
        const full = await scanHistoryViaGit("bigowner", "bigrepo", "main", { cloneUrlOverride: bigBase });
        const tFull = Date.now() - t0;
        console.log(`log-parse: full 6000-commit run took ${tFull}ms`);
        check("log-parse: full run succeeds", full.ok, full.note ?? "");
        check("log-parse: full run scans all 6000 commits", full.commitsScanned === TOTAL_COMMITS, `${full.commitsScanned} scanned`);
        check("log-parse: full run finds the root webhook once", full.findings.filter((f) => f.type === "discord-webhook").length === 1);

        // Deadline run: deadline at 60% of the full-run time (floor
        // 1500ms, so the clone still fits). It must end the chunk
        // promptly at the deadline and resume cleanly - not run past
        // the budget, and not end history. Corrected during
        // integration: the first pass asserted truncated=true with
        // an incomplete-history note, which flaked (the same
        // deadline expiry produced truncation when the generator or
        // loop-top check saw it, and a plain chunk boundary when
        // the mid-commit budget check saw it) and was wrong for the
        // product - the deadline is a per-invocation ceiling, so
        // expiring it ends the chunk, never the scan; only the
        // emergency memory guard still truncates.
        clearHistoryCache();
        const deadlineAllowance = Math.max(1500, Math.round(tFull * 0.6));
        const deadlineMs = Date.now() + deadlineAllowance;
        const cut = await scanHistoryViaGit("bigowner", "bigrepo", "main", { cloneUrlOverride: bigBase, deadlineMs });
        check("log-parse: deadline run still answers ok", cut.ok, cut.note ?? "");
        check("log-parse: deadline run ends the chunk, not history", cut.complete === false && cut.truncated === false, `truncated=${cut.truncated} complete=${cut.complete}`);
        check("log-parse: deadline run carries no incomplete-history note", cut.note === null, cut.note ?? "(null)");
        check("log-parse: deadline run scanned some but not all commits", cut.commitsScanned > 0 && cut.commitsScanned < TOTAL_COMMITS, `${cut.commitsScanned} scanned`);
        check("log-parse: deadline run ended promptly, sooner than the full run", cut.ms < Math.round(tFull * 0.85), `${cut.ms}ms vs full ${tFull}ms`);
        check("log-parse: deadline run keeps a 40-char resume sha", typeof cut.lastScannedSha === "string" && cut.lastScannedSha.length === 40, cut.lastScannedSha ?? "(null)");
        check("log-parse: deadline run did not reach the root secret", cut.findings.filter((f) => f.type === "discord-webhook").length === 0, `${cut.findings.length} findings`);

        // Resume from the deadline point with no deadline: the
        // tail plus the deadline head must cover every commit
        // exactly once, and the root secret must be found.
        clearHistoryCache();
        const resumed = await scanHistoryViaGit("bigowner", "bigrepo", "main", { cloneUrlOverride: bigBase, resumeAfterSha: cut.lastScannedSha });
        check("log-parse: resumed run succeeds", resumed.ok, resumed.note ?? "");
        check("log-parse: resumed run covers exactly the remaining commits", resumed.commitsScanned === TOTAL_COMMITS - cut.commitsScanned, `${resumed.commitsScanned} + ${cut.commitsScanned} = ${resumed.commitsScanned + cut.commitsScanned}`);
        check("log-parse: resumed run completes cleanly", resumed.complete === true && resumed.truncated === false, `complete=${resumed.complete} truncated=${resumed.truncated}`);
        check("log-parse: resumed run finds the root webhook once", resumed.findings.filter((f) => f.type === "discord-webhook").length === 1);
        check("log-parse: no full fake secret in log-parse findings", !leaksSecret(JSON.stringify([...full.findings, ...cut.findings, ...resumed.findings]), bigHook));
      } finally {
        await close(bigServer);
      }
    } finally {
      await rm(bigRoot, { recursive: true, force: true }).catch(() => undefined);
    }

    // --- Self-check: no em dashes anywhere in this file ---
    const ownSource = await readFile(join(process.cwd(), "scripts", "test-phase24-zip.ts"), "utf8");
    check("self-check: no em dashes in this file", !ownSource.includes("\u2014"));
  } finally {
    await close(rangeServer);
  }

  console.log(failures === 0 ? `\nAll ${checks} Phase 24 tests passed.` : `\n${failures} of ${checks} test(s) FAILED.`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("Phase 24 test crashed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
