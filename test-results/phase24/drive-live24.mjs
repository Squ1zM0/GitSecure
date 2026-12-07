// Recreated after a VM restart wiped /tmp (Dec 6, 2026): drive a live
// scan against the local production server, chunk by chunk, and record
// the Phase 24 resume measurements per chunk. Usage:
//   node drive-scan-phase24.mjs <owner> <repo> <maxChunks>
// Writes /home/hatch/workspace/gitsecure/test-results/phase24/live-drive-<owner>-<repo>.json (and a copy next to this file).
const [owner, repo, maxChunksArg] = process.argv.slice(2);
const maxChunks = Number(maxChunksArg ?? 6);
const BASE = "https://git-secure.com";

function decodeCursor(cursor) {
  try {
    return JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

async function postChunk(path, body) {
  const t0 = Date.now();
  const res = await fetch(`${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const elapsedMs = Date.now() - t0;
  if (res.status !== 200) {
    return { status: res.status, elapsedMs, error: (await res.text()).slice(0, 300) };
  }
  // Read the stream incrementally so the arrival time of each line
  // is measured, not just the time the whole body finished. The
  // split is linear: only bytes that arrived since the last scan
  // are searched for a newline (a result line can be megabytes
  // with no newline at all, and rescanning the whole buffer per
  // read turns that into quadratic time - minutes for a DT-sized
  // intermediate head).
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  let searchFrom = 0;
  const timedLines = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const prevLen = buf.length;
    buf += decoder.decode(value, { stream: true });
    // Bytes before prevLen were already scanned and hold no newline.
    searchFrom = prevLen;
    let idx;
    while ((idx = buf.indexOf("\n", searchFrom)) >= 0) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      searchFrom = 0;
      if (line.trim()) timedLines.push({ atMs: Date.now() - t0, line });
    }
  }
  if (buf.trim()) timedLines.push({ atMs: Date.now() - t0, line: buf });
  const totalMs = Date.now() - t0;
  // The start and head-stage chunk routes answer NDJSON: progress
  // lines, then a final {"type":"result"} line. History and assemble
  // chunks answer plain JSON.
  const progressLines = [];
  let result = null;
  let raw = "";
  for (const { line } of timedLines) {
    raw += line.slice(0, 100);
    try {
      const parsed = JSON.parse(line);
      if (parsed.type === "progress") progressLines.push(parsed.progress);
      else if (parsed.type === "result") result = parsed.result;
      else result = parsed;
    } catch {
      // Not JSON: ignore.
    }
  }
  if (!result && timedLines.length === 1) {
    try { result = JSON.parse(timedLines[0].line); } catch { /* leave null */ }
  }
  const firstProgressAtMs = progressLines.length > 0
    ? timedLines.find(({ line }) => { try { return JSON.parse(line).type === "progress"; } catch { return false; } })?.atMs ?? null
    : null;
  const lastProgressAtMs = progressLines.length > 0
    ? [...timedLines].reverse().find(({ line }) => { try { return JSON.parse(line).type === "progress"; } catch { return false; } })?.atMs ?? null
    : null;
  const resultAtMs = result !== null
    ? timedLines.find(({ line }) => { try { return JSON.parse(line).type === "result"; } catch { return false; } })?.atMs ?? null
    : null;
  return { status: res.status, elapsedMs: totalMs, progressLines, firstProgressAtMs, lastProgressAtMs, resultAtMs, result, raw };
}

const out = { owner, repo, startedAt: new Date().toISOString(), chunks: [] };
let head = null;
let historyFindings = [];
let cursor = null;
let done = false;

for (let i = 1; i <= maxChunks && !done; i++) {
  const isStart = i === 1;
  const res = await postChunk(
    isStart ? "/api/scan/start" : "/api/scan/chunk",
    isStart ? { owner, repo } : { cursor, head, historyFindings },
  );
  const rec = { chunk: i, route: isStart ? "start" : "chunk", httpStatus: res.status, elapsedMs: res.elapsedMs };
  if (res.error) {
    rec.error = res.error;
    out.chunks.push(rec);
    console.log(`chunk ${i}: HTTP ${res.status} ${res.error}`);
    break;
  }
  const lines = res.progressLines ?? [];
  rec.progressLines = lines.length;
  rec.firstProgressMs = res.firstProgressAtMs ?? null;
  rec.lastProgressMs = res.lastProgressAtMs ?? null;
  rec.resultAtMs = res.resultAtMs ?? null;
  rec.firstProgressFiles = lines.length > 0 ? lines[0].filesScanned : null;
  const r = res.result;
  if (!r) {
    rec.error = `no result line; raw=${res.raw ?? ""}`;
    out.chunks.push(rec);
    console.log(`chunk ${i}: no result line`);
    break;
  }
  rec.status = r.status;
  if (r.status === "done") {
    const rep = r.report;
    rec.report = {
      score: rep.score, grade: rep.grade,
      secrets: rep.counts?.secrets ?? rep.secretsFound,
      vulns: rep.counts?.vulnerabilities,
      posture: rep.counts?.postureIssues,
      filesScanned: rep.filesScanned, historyCommits: rep.historyDepth ?? rep.historyCommitsScanned,
    };
    done = true;
    console.log(`chunk ${i}: DONE score=${rec.report.score}/${rec.report.grade} secrets=${rec.report.secrets} vulns=${rec.report.vulns} posture=${rec.report.posture} files=${rec.report.filesScanned} history=${rec.report.historyCommits} (${res.elapsedMs}ms, ${lines.length} progress lines)`);
  } else {
    const decoded = r.cursor ? decodeCursor(r.cursor) : null;
    rec.stage = decoded?.stage ?? null;
    rec.headScanned = decoded?.headScanned ?? null;
    rec.filesScanned = r.progress?.filesScanned ?? null;
    rec.filesTotal = r.progress?.filesTotal ?? null;
    rec.progressStep = r.progress?.step ?? null;
    rec.headHasAccum = !!(r.partial?.head && (r.partial.head.headAccumZ || r.partial.head.headAccum));
    rec.headFiles = r.partial?.head ? r.partial.head.filesScanned : null;
    rec.note = r.note ?? null;
    rec.hist = decoded ? { method: decoded.historyMethod, scanned: decoded.histScanned, page: decoded.histPage, idx: decoded.histIdx, done: decoded.histDone, stop: decoded.histStop, histNote: decoded.histNote, resumeAfter: decoded.histResumeAfter } : null;
    rec.commitsScanned = r.progress?.commitsScanned ?? null;
    rec.progressStepRaw = r.progress?.step ?? null;
    cursor = r.cursor;
    head = r.partial?.head ?? head;
    if (Array.isArray(r.chunkFindings)) historyFindings = [...historyFindings, ...r.chunkFindings];
    console.log(`chunk ${i}: ${r.status} stage=${rec.stage} files=${rec.filesScanned}/${rec.filesTotal} headScanned=${rec.headScanned} headAccum=${rec.headHasAccum} (${res.elapsedMs}ms, ${lines.length} progress lines, first line ${rec.firstProgressMs}ms files=${rec.firstProgressFiles}, last line ${rec.lastProgressMs}ms, result line ${rec.resultAtMs}ms)`);
  }
  out.chunks.push(rec);
}

out.done = done;
out.chunksRun = out.chunks.length;
const fs = await import("node:fs");
const outPath = `/home/hatch/workspace/gitsecure/test-results/phase24/live-drive-${owner}-${repo}.json`;
fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
fs.writeFileSync(new URL(`./drive-${owner}-${repo}.json`, import.meta.url), JSON.stringify(out, null, 2));
console.log(`wrote ${outPath} done=${done}`);
process.exit(done ? 0 : 2);
