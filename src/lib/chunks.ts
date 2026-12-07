// Stateless chunked scans (Phase 9) - the replacement for Phase 8's
// in-memory jobs (src/lib/jobs.ts, deleted this phase).
//
// A scan is a sequence of CHUNKS, each one a single serverless
// invocation that does one bounded piece of work and returns a cursor
// (see cursor.ts) for the next piece:
//
//   head     - the current files (scanHead): secrets, frameworks,
//              dependencies, posture. One invocation.
//   history  - history, newest-first, in commit chunks (git protocol:
//              up to 200 commits or ~30 s per chunk; GitHub API: 10
//              commits per chunk). As many invocations as it takes.
//   assemble - merge HEAD + history, run the OSV flaw check, score.
//              Idempotent: safe to retry with the same inputs.
//
// The server holds no scan job between chunks; in-progress findings live in the short-lived store (see scan-state.ts). The caller holds the
// partial results (the browser: sessionStorage, see resume.ts; an API
// caller: its own memory) and passes the accumulated history findings
// back with the assemble call. A server restart, cold start, redeploy,
// or a poll landing on a different instance changes nothing - the next
// chunk simply continues from the cursor. There is no job to lose, so
// the Phase 8 dead-end cannot happen: the worst case is one chunk
// retried from its cursor.
//
// runScanLoop drives chunks in-process until the scan finishes or a
// wall-clock budget runs out (the fast path the API / report page /
// MCP use: small repos still answer in one request). advanceScan runs
// exactly one chunk (the resumable endpoint POST /api/scan/chunk).

import { decodeCursor, encodeCursor, initialHistoryCursor, type ScanCursorData } from "./cursor";
import { emptyProgress, type ScanProgress } from "./progress";
import { resolveRemoteHead, scanHistoryApiChunk, scanHistoryViaGit, rateLimitNote } from "./history";
import {
  getReportCacheStore,
  reportCacheKey,
  REPORT_CACHE_TTL_SECONDS,
  type ReportCacheStore,
} from "./report-cache";
import {
  checkChunk,
  checkNewScan,
  chunkRateLimitMessage,
  newScanRateLimitMessage,
} from "./scan-rate-limit";
import {
  getScanStateStore,
  scanStateKey,
  SCAN_STATE_TTL_SECONDS,
  type ScanStateStore,
  type StoredScanState,
} from "./scan-state";
import {
  assembleReport,
  dedupeSecrets,
  fetchHeadSha,
  scanHead,
  scanHeadZipBatch,
  scanHistoryPatchFallback,
  ScanError,
  HeadTimeoutPartialError,
  headAccumFromWire,
  headResumeAccumToState,
  TarballShouldUseZipError,
  validateOwnerRepo,
  type HeadZipAccum,
  type ZipResumeState,
} from "./scan";
import { ZipError } from "./zipball";
import type { RegistryFetcher } from "./phantom-pwned";
import type { FullReport, HeadPartial, SecretFinding } from "./types";

/** Fast-path wait: how long one request drives chunks before answering
 *  202 with the cursor (was the job fast-path wait in Phase 8).
 *  Kept for the report page (Worker A, Phase 16). The scan API and
 *  MCP use API_FAST_PATH_WAIT_MS below - same 60 s function ceiling,
 *  tighter budget, see there. */
export const FAST_PATH_WAIT_MS = 50_000;
/** Phase 16 (Worker B - API ceiling-risk audit): the loop budget the
 *  scan API (GET /api/scan/[owner]/[repo]) and MCP pass to
 *  runScanLoop. 40 s, not 50: a chunk that starts just before the
 *  deadline still runs to its own end (its work is deadline-capped
 *  now - see deadlineMs threading below - but its uncapped prefix,
 *  clone + full git.log parse, is not). Measured locally (slow VM,
 *  conservative): the git-history prefix (clone + log parse) is
 *  ~29 s on vinta/awesome-python (11.6 s clone + 17.6 s log parse
 *  for 3,350 commits) and a history chunk totals ~31 s once the
 *  post-walk corpus read is deadline-capped. Worst-case arithmetic
 *  for one invocation, with the start floor in runScanLoop: budget
 *  40 − floor 19 + worst late chunk ~32 = ~53 s, under the ~55 s
 *  headroom below Vercel's 60 s ceiling (cold start ~1–3 s +
 *  response serialisation included). Live evidence the 50 s budget
 *  was too big: the report page took 52.8–63.6 s on
 *  vinta/awesome-python and the stream was cut at 60 s
 *  (test-results/phase16/repro.md). The 202 + cursor contract is
 *  unchanged: a scan that outruns 40 s answers 202 and resumes.
 *  Phase 24: the log parse is no longer uncapped - the git-history
 *  walk is an incremental traversal (history.ts walkLogEntries)
 *  that stops at deadlineMs and ends the chunk (the next chunk
 *  resumes from the last scanned commit), so the worst late chunk
 *  is now the clone (which aborts at the deadline) plus the walk
 *  up to the deadline. The start floor below is kept as margin:
 *  the arithmetic above still bounds the invocation. */
export const API_FAST_PATH_WAIT_MS = 40_000;
/** Phase 24: wall-clock deadline for ONE head attempt on the start
 *  and chunk routes (both pass Date.now() + this as deadlineMs, so
 *  every head attempt ends with a partial + cursor instead of being
 *  killed mid-stream). 40 s: cold start runs 1-3 s, the head attempt
 *  itself is capped at 40 s from the request start (the tarball
 *  download is capped by the time left, the streaming budget is
 *  capped the same way, the parse loop stops at the deadline), and
 *  serialising the intermediate head plus flushing the stream takes
 *  a few seconds - so the attempt lands around 45-50 s wall, under
 *  Vercel's 60 s ceiling with about 10 s of margin (the one
 *  uncapped piece is the synchronous gunzip + tar parse of a
 *  sub-100 MB tarball, seconds, inside that margin). Measured
 *  anchors: torvalds/linux first progress at 31.2 s (the
 *  whole-buffer download to the 100 MB switch) with the full head
 *  at 53.6 s, and the pre-deadline start route totalling 80.3 s -
 *  past the ceiling, so it was killed and retried from scratch.
 *  The deadline bounds the ATTEMPT, never the scan: the scan
 *  continues across chunks from the cursor. */
export const HEAD_ATTEMPT_DEADLINE_MS = 40_000;
/** History commits per chunk on the GitHub API path (10 commits ≈ 11
 *  REST calls - a few chunks fit the unauthenticated quota). */
export const API_HISTORY_CHUNK_COMMITS = 10;
/** History commits per chunk on the git-protocol path. */
export const GIT_HISTORY_CHUNK_COMMITS = 200;
/** Wall-clock budget for one git-protocol history chunk. */
export const GIT_HISTORY_CHUNK_BUDGET_MS = 30_000;

export interface ScanPartial {
  owner: string;
  repo: string;
  branch: string;
  headSha: string;
  /** Null until the HEAD chunk has run. */
  head: HeadPartial | null;
  /** History commits scanned so far, newest-first. */
  historyScanned: number;
  /** True once every history commit has been walked. */
  historyComplete: boolean;
  /** Why history stopped early, if it did. */
  historyStopped: "rate-limit" | "truncated" | null;
  progress: ScanProgress;
  note: string | null;
}

export type AdvanceResult =
  | {
      status: "partial";
      cursor: string;
      partial: ScanPartial;
      /** Findings from THIS chunk only - the caller appends them to
       *  its accumulated history findings. */
      chunkFindings: SecretFinding[];
      progress: ScanProgress;
      note: string | null;
    }
  | { status: "done"; report: FullReport };

export interface AdvanceInput {
  owner: string;
  repo: string;
  /** Null to start a fresh scan; otherwise the cursor to continue from. */
  cursor: string | null;
  /** HEAD partial the caller already holds (browser sessionStorage).
   *  Only needed at assemble time; re-derived server-side when absent. */
  head?: HeadPartial | null;
  /** History findings accumulated so far. Only needed at assemble time. */
  historyFindings?: SecretFinding[];
  /** History chunk size override (tests use 1). */
  chunkCommits?: number;
  /** Test-only: mock GitHub API base for the API history path. */
  apiBase?: string;
  /** Test-only: smart-HTTP URL for the git history path. */
  cloneUrlOverride?: string;
  /** Phase 16 (Worker B): absolute wall-clock deadline (epoch ms)
   *  for this chunk - the loop's deadline, passed by runScanLoop so
   *  a chunk that starts late stops at the deadline instead of
   *  running a full chunk past it. Unset = no deadline (the chunk
   *  endpoint POST /api/scan/chunk and one-shot callers): every
   *  per-chunk budget below falls back to its old fixed value, so
   *  behaviour there is unchanged. */
  deadlineMs?: number;
  /** Phase 24, test-only: registry fetcher for the phantom / omni
   *  post-pass steps (they default to the global fetch; tests pass
   *  a stub so the offline suite stays deterministic). Production
   *  callers never pass this. */
  fetchRegistry?: RegistryFetcher;
  onProgress?: (p: ScanProgress) => void;
}

/** CPU fix - test-only override for the chunk driver, same pattern
 *  as history.ts setRemoteHeadResolverForTests. When set,
 *  runScanLoop drives chunks through this function instead of
 *  advanceScan, so tests can prove the cache / dedup / rate-limit
 *  logic without a live GitHub scan. Production never sets it.
 *  The chunk route calls advanceScan directly and is unaffected. */
let advanceScanOverride: ((input: AdvanceInput) => Promise<AdvanceResult>) | null = null;
export function setAdvanceScanForTests(fn: ((input: AdvanceInput) => Promise<AdvanceResult>) | null): void {
  advanceScanOverride = fn;
}

/** CPU fix - finished-report cache lookup for a fresh scan.
 *  Resolves the live HEAD cheaply (one git info/refs round trip,
 *  no GitHub REST quota - resolveRemoteHead), then loads the
 *  report stored for exactly that HEAD. Returns the report marked
 *  `cached: true`, or null on any miss: no store, no stored
 *  report, HEAD moved, corrupt/mismatched value, or a store
 *  failure. A null never fails the scan - the caller runs a full
 *  scan instead. `cache` is a test-only store override; production
 *  uses getReportCacheStore(). */
export async function lookupCachedReportForScan(
  owner: string,
  repo: string,
  opts: { cache?: ReportCacheStore } = {},
): Promise<FullReport | null> {
  let headSha: string;
  try {
    const tip = await resolveRemoteHead(owner, repo);
    if (!tip.ok) return null;
    headSha = tip.headSha;
  } catch {
    return null;
  }
  const store = opts.cache ?? getReportCacheStore();
  try {
    const cached = await store.load(reportCacheKey(owner, repo, headSha));
    if (!cached) return null;
    return { ...cached, cached: true };
  } catch {
    return null;
  }
}

/** CPU fix - save a finished report to the cache, best-effort.
 *  Never throws: a store failure is swallowed, so a scan whose
 *  cache write fails still returns its report exactly as today.
 *  The `cached` marker is stripped before storing - the stored
 *  document is the plain finished report, and the driver marks
 *  the copy it serves. */
export async function saveFinishedReportToCache(
  owner: string,
  repo: string,
  report: FullReport,
  cache?: ReportCacheStore,
): Promise<void> {
  if (!/^[0-9a-f]{40}$/.test(report.commit)) return;
  const { cached: _ignored, ...plain } = report;
  void _ignored;
  const store = cache ?? getReportCacheStore();
  try {
    await store.save(reportCacheKey(owner, repo, report.commit), plain as FullReport, REPORT_CACHE_TTL_SECONDS);
  } catch {
    // Cache write failed: the report is still returned. The next
    // scan of this HEAD simply runs full again.
  }
}

function headMovedError(): ScanError {
  return new ScanError(
    409,
    "head-moved",
    "The repo changed while the scan was running (new commits landed). Start a fresh scan for the new HEAD - the saved progress belongs to the previous HEAD.",
  );
}

/** Phase 15 (finding 1 - torvalds/linux failed outright): a fetch
 *  timeout inside the HEAD chunk must NOT throw. The tarball download
 *  for a huge repo can stall past its budget after the repo meta is
 *  already known, and throwing there lands the user on a terminal
 *  error page with no resume path - exactly the dead-end Phase 9 was
 *  built to remove. Instead the HEAD chunk returns a partial result
 *  with a cursor still at the "head" stage, so ScanProgress mounts,
 *  the live progress (files scanned before the stall, if any) is
 *  kept, and the next chunk retries the HEAD chunk from its cursor.
 *  The cursor format, chunk API shapes, and scoring are unchanged.
 *  Phase 24: the retry no longer re-runs scanHead from scratch -
 *  a timeout after files were scanned carries the intermediate head
 *  (HeadTimeoutPartialError), so the partial keeps the scanned
 *  state and the next chunk resumes from it (see
 *  tarballResumeFromHead below). Only a timeout before the HEAD
 *  meta is known still throws - nothing was scanned yet, and the
 *  page-level error state offers a "Retry this scan" button for
 *  exactly that case. */
async function headChunkOrTimeoutPartial(
  owner: string,
  repo: string,
  onProgress?: (p: ScanProgress) => void,
  deadlineMs?: number,
  // Phase 24: when true, scanHead may answer TarballShouldUseZipError
  // (the tarball predicts a HEAD step past the safe budget) instead
  // of downloading it. The caller then starts zip batches. False
  // (the zip fallback path) means the trigger routes to the streaming
  // path instead, so a zip batch that cannot run never loops back
  // into itself.
  allowZipBatches: boolean = true,
  // Phase 24 (tarball resume): the accumulated state from a previous
  // timed-out head chunk, validated by the caller against the cursor.
  // Null (or absent) means a fresh scan from the first file.
  // `streaming` is true when that chunk already proved the tarball
  // takes the streaming path (see headResumeWasStreaming below) -
  // the retry then skips the whole-buffer attempt (scanHead's
  // resumeStreaming option).
  resume?: { accum: HeadZipAccum | null; scanned: number; discarded: boolean; streaming: boolean },
  // Phase 24, test-only: registry fetcher for the phantom / omni
  // post-pass steps (see AdvanceInput.fetchRegistry). Production
  // callers never pass this.
  fetchRegistry?: RegistryFetcher,
): Promise<
  | { head: HeadPartial }
  | { partial: AdvanceResult & { status: "partial" } }
  | { useZip: { branch: string; headSha: string; bytes: number; predictedSeconds: number } }
> {
  let lastProgress: ScanProgress = emptyProgress();
  // A holder object, not a bare `let`: TypeScript narrows a `let`
  // assigned only inside a closure to its initializer (`null`), so
  // the timeout branch below would see `never`. A property read is
  // never narrowed that way.
  const headMetaRef: { current: { branch: string; headSha: string; historyMethod: "git" | "api" } | null } = { current: null };
  try {
    const head = await scanHead(owner, repo, {
      deadlineMs,
      allowZipBatches,
      ...(fetchRegistry !== undefined ? { fetchRegistry } : {}),
      ...(resume !== undefined && resume.accum !== null
        ? { resumeAccum: resume.accum, resumeScanned: resume.scanned, resumeStreaming: resume.streaming }
        : {}),
      onProgress: (p) => {
        lastProgress = p;
        onProgress?.(p);
      },
      onHeadMeta: (meta) => {
        headMetaRef.current = meta;
      },
    });
    return { head };
  } catch (err) {
    // Phase 24: the trigger fired and the host proved it honours
    // Range requests (scanHead probes before throwing) - the caller
    // starts zip batches from this meta. The meta is always known
    // here: it fires before the tarball fetch.
    if (err instanceof TarballShouldUseZipError) {
      const meta = headMetaRef.current;
      if (meta === null) throw err;
      return { useZip: { branch: meta.branch, headSha: meta.headSha, bytes: err.bytes, predictedSeconds: err.predictedSeconds } };
    }
    // Phase 24: the timeout after files were scanned carries the
    // intermediate head, so the partial keeps the scanned state
    // and the next chunk resumes from it (see
    // tarballResumeFromHead below). A timeout with zero files
    // scanned has nothing to keep - an empty accumulator is not
    // progress - so it falls through to the old no-progress shape
    // below (head null), exactly as before this phase.
    if (err instanceof HeadTimeoutPartialError && err.head.filesScanned > 0) {
      const head = err.head;
      const scanned = head.filesScanned;
      const restartNote =
        resume !== undefined && resume.discarded
          ? "The saved current-files progress could not be used, so the current-files step restarted from the beginning. "
          : "";
      const note =
        restartNote +
        (scanned > 0
          ? `The current-files step ran out of time after ${scanned.toLocaleString("en-US")} file${scanned === 1 ? "" : "s"} - the scan picks up from there on the next chunk instead of starting over.`
          : "The current-files download timed out, so this chunk stopped before finishing. Nothing was half-reported; the scan picks up from the start of the current-files step.");
      const cursorData: ScanCursorData = {
        v: 1,
        owner,
        repo,
        branch: head.branch,
        headSha: head.headSha,
        stage: "head",
        historyMethod: head.historyMethod,
        histScanned: 0,
        histResumeAfter: null,
        histPage: 1,
        histIdx: 0,
        histPageShas: [],
        histDone: false,
        histStop: null,
        histNote: null,
        headScanned: scanned,
      };
      const partial = partialFrom(cursorData, head, note);
      const result: AdvanceResult & { status: "partial" } = {
        status: "partial",
        cursor: encodeCursor(cursorData),
        partial,
        chunkFindings: [],
        progress: partial.progress,
        note,
      };
      return { partial: result };
    }
    if (!(err instanceof ScanError) || err.kind !== "timeout" || headMetaRef.current === null) throw err;
    const meta = headMetaRef.current;
    const scanned = lastProgress.filesScanned;
    const note =
      scanned > 0
        ? `The current-files download timed out after ${scanned.toLocaleString("en-US")} file${scanned === 1 ? "" : "s"} - this chunk stopped before finishing. Nothing was half-reported; the scan picks up from the start of the current-files step.`
        : "The current-files download timed out, so this chunk stopped before finishing. Nothing was half-reported; the scan picks up from the start of the current-files step.";
    const cursorData: ScanCursorData = {
      v: 1,
      owner,
      repo,
      branch: meta.branch,
      headSha: meta.headSha,
      stage: "head",
      historyMethod: meta.historyMethod,
      histScanned: 0,
      histResumeAfter: null,
      histPage: 1,
      histIdx: 0,
      histPageShas: [],
      histDone: false,
      histStop: null,
      histNote: null,
      headScanned: 0,
    };
    const partial = partialFrom(cursorData, null, note);
    partial.progress = lastProgress;
    const result: AdvanceResult & { status: "partial" } = {
      status: "partial",
      cursor: encodeCursor(cursorData),
      partial,
      chunkFindings: [],
      progress: lastProgress,
      note,
    };
    return { partial: result };
  }
}

function progressFor(partial: ScanPartial): ScanProgress {
  const p: ScanProgress = {
    step: partial.head ? (partial.historyComplete ? "dependencies" : "history") : "files",
    filesScanned: partial.head?.filesScanned ?? 0,
    filesTotal: partial.head?.filesTotal ?? 0,
    commitsScanned: partial.historyScanned,
    depsChecked: 0,
    depsTotal: 0,
    advisoriesDetailed: 0,
    advisoriesTotal: 0,
  };
  return p;
}

function partialFrom(
  cursor: ScanCursorData,
  head: HeadPartial | null,
  note: string | null,
): ScanPartial {
  const partial: ScanPartial = {
    owner: cursor.owner,
    repo: cursor.repo,
    branch: cursor.branch,
    headSha: cursor.headSha,
    head,
    historyScanned: cursor.histScanned,
    historyComplete: cursor.histDone,
    historyStopped: cursor.histStop,
    progress: emptyProgress(),
    note,
  };
  partial.progress = progressFor(partial);
  return partial;
}

/** A HEAD partial is usable for assemble only when it carries the
 *  shape assembleReport reads: the identity fields matching the
 *  cursor, plus the four arrays it spreads and counts. The client
 *  carries the head through sessionStorage and the POST body, so a
 *  stale, partial, or older-build saved head can arrive without
 *  them - and assembleReport then threw a raw TypeError on the first
 *  missing array, which the chunk route answered as a 500 at the
 *  dependencies step (live TechDirect failure, 2026-11-27). A bad
 *  head is never trusted here: it is re-derived server-side with a
 *  fresh scanHead, exactly like an absent head, so the scan finishes
 *  instead of 500ing. */
export function isUsableHead(head: unknown, cursor: ScanCursorData): head is HeadPartial {
  if (typeof head !== "object" || head === null) return false;
  const h = head as Record<string, unknown>;
  if (h.owner !== cursor.owner || h.repo !== cursor.repo || h.branch !== cursor.branch || h.headSha !== cursor.headSha) return false;
  // Phase 24: an intermediate zip head carries `zipAccumZ` and empty
  // result arrays - it is not a finished HEAD partial. Never
  // assemble from it; re-derive server-side like any other unusable
  // head. The same holds for an intermediate tarball head, which
  // carries `headAccumZ` instead. (The `zipAccum` / `headAccum`
  // spellings are the pre-413-fix legacy object form, also
  // rejected here.)
  if (h.zipAccum !== undefined || h.zipAccumZ !== undefined) return false;
  if (h.headAccum !== undefined || h.headAccumZ !== undefined) return false;
  if (!Array.isArray(h.secrets) || !Array.isArray(h.frameworks) || !Array.isArray(h.dependencies) || !Array.isArray(h.posture)) return false;
  if (typeof h.filesScanned !== "number" || !Number.isFinite(h.filesScanned)) return false;
  if (typeof h.filesTotal !== "number" || !Number.isFinite(h.filesTotal)) return false;
  if (typeof h.unpinnedCount !== "number" || !Number.isFinite(h.unpinnedCount)) return false;
  if (typeof h.treeTruncated !== "boolean" || typeof h.tarballFallback !== "boolean" || typeof h.retainedIncomplete !== "boolean") return false;
  if (h.historyMethod !== "git" && h.historyMethod !== "api") return false;
  return true;
}

/** The HEAD chunk finished: the scan moves to history with a fresh
 *  history cursor. Shared by the one-shot and zip-batch HEAD paths. */
function headComplete(head: HeadPartial): AdvanceResult {
  const next = initialHistoryCursor(head);
  const partial = partialFrom(next, head, null);
  return { status: "partial", cursor: encodeCursor(next), partial, chunkFindings: [], progress: partial.progress, note: null };
}

/** A head-stage cursor carrying the zip resume state for the next
 *  batch. The history fields are zeroed: history has not started. */
function zipHeadCursor(
  base: { owner: string; repo: string; branch: string; headSha: string; historyMethod: "git" | "api" },
  zipState: ZipResumeState,
): ScanCursorData {
  return {
    v: 1,
    owner: base.owner,
    repo: base.repo,
    branch: base.branch,
    headSha: base.headSha,
    stage: "head",
    historyMethod: base.historyMethod,
    histScanned: 0,
    histResumeAfter: null,
    histPage: 1,
    histIdx: 0,
    histPageShas: [],
    histDone: false,
    histStop: null,
    histNote: null,
    zipMode: true,
    zipNextOffset: zipState.nextOffset,
    zipTotalEntries: zipState.totalEntries,
    zipEndOffset: zipState.endOffset,
  };
}

/** One zip-batch HEAD chunk (Phase 24, Option B). `zipState` null
 *  starts the scan (central directory fetch); otherwise the batch
 *  resumes from the cursor's offset into the accumulator the caller
 *  carries in `accumHead`. Failure modes, all honest:
 *  - transport ZipError (no 206, short read, aborted fetch): the
 *    chunk returns a partial with the SAME cursor and the caller's
 *    head unchanged, so the next chunk retries the same batch. On
 *    the first batch there is no cursor yet, so the partial is a
 *    plain head-stage cursor and the next chunk retries the HEAD
 *    step from its start.
 *  - parse/unsupported ZipError (corrupt or unsupported archive):
 *    the scan falls back to the one-shot tarball path for this
 *    chunk (allowZipBatches false, so it cannot loop back here).
 *  - a carried accumulator that is missing or malformed: the zip
 *    scan restarts from batch 0 (scanHeadZipBatch decides that),
 *    and the note says the saved progress could not be used. */
async function zipHeadChunk(
  owner: string,
  repo: string,
  input: AdvanceInput,
  branch: string,
  headSha: string,
  zipState: ZipResumeState | null,
  accumHead: HeadPartial | null,
): Promise<AdvanceResult> {
  // Phase 24 follow-up (413 fix): the accumulator rides the wire
  // gzip compressed (`zipAccumZ`); headAccumFromWire also accepts
  // the legacy plain-object `zipAccum` form. A missing or
  // undecodable accumulator restarts the zip scan from batch 0.
  const accum = accumHead !== null ? headAccumFromWire((accumHead as HeadPartial & { zipAccumZ?: unknown; zipAccum?: unknown }).zipAccumZ ?? (accumHead as HeadPartial & { zipAccum?: unknown }).zipAccum ?? null) : null;
  const restarted = zipState !== null && accum === null;
  const noteForRestart = restarted
    ? "The saved current-files progress could not be used, so the current-files step restarted from the beginning."
    : null;
  try {
    const result = await scanHeadZipBatch(owner, repo, {
      branch,
      headSha,
      zipState,
      // Strictly validated inside scanHeadZipBatch
      // (headZipAccumToState): a malformed accumulator restarts the
      // zip scan from batch 0 instead of being trusted.
      accum: accum as HeadZipAccum | null,
      deadlineMs: input.deadlineMs,
      onProgress: input.onProgress,
    });
    if (result.done) {
      if (noteForRestart) {
        // The final batch finished after a restart: the head is
        // complete, but the caller deserves to know the earlier
        // progress was lost.
        const completed = headComplete(result.head);
        if (completed.status === "partial") completed.partial.note = noteForRestart;
        return completed;
      }
      return headComplete(result.head);
    }
    const nextZipState = result.nextZipState;
    if (nextZipState === null) throw new Error("zip batch ended unfinished without a resume state");
    const cursorData = zipHeadCursor({ owner, repo, branch, headSha, historyMethod: "git" }, nextZipState);
    const partial = partialFrom(cursorData, result.head, noteForRestart);
    return { status: "partial", cursor: encodeCursor(cursorData), partial, chunkFindings: [], progress: partial.progress, note: noteForRestart };
  } catch (err) {
    if (err instanceof ZipError && (err.kind === "parse" || err.kind === "unsupported")) {
      // A batch that can never parse must not loop: fall back to
      // the one-shot tarball path for this chunk.
      const outcome = await headChunkOrTimeoutPartial(owner, repo, input.onProgress, input.deadlineMs, false);
      if ("partial" in outcome) return outcome.partial;
      if ("useZip" in outcome) throw new Error("tarball fallback answered useZip with zip batches disabled");
      return headComplete(outcome.head);
    }
    if (err instanceof ZipError) {
      // Transport failure: the same batch, retried by the next
      // chunk. The caller's head is returned unchanged - nothing
      // was half-reported.
      const note = `The current-files batch could not be fetched (${err.message}). Nothing was half-reported; the scan retries the same batch.`;
      if (zipState === null) {
        const cursorData: ScanCursorData = {
          v: 1, owner, repo, branch, headSha, stage: "head", historyMethod: "git",
          histScanned: 0, histResumeAfter: null, histPage: 1, histIdx: 0, histPageShas: [],
          histDone: false, histStop: null, histNote: null,
        };
        const partial = partialFrom(cursorData, accumHead, note);
        return { status: "partial", cursor: encodeCursor(cursorData), partial, chunkFindings: [], progress: partial.progress, note };
      }
      const cursorData = zipHeadCursor({ owner, repo, branch, headSha, historyMethod: "git" }, zipState);
      const partial = partialFrom(cursorData, accumHead, note);
      return { status: "partial", cursor: encodeCursor(cursorData), partial, chunkFindings: [], progress: partial.progress, note };
    }
    throw err;
  }
}

/** Phase 24 (tarball resume): did the previous head chunk already
 *  prove this tarball takes the streaming path? A streaming timeout
 *  never learns the file list - its intermediate head carries
 *  filesTotal 0 - while a whole-buffer timeout always knows it
 *  (the list is materialised before the parse loop runs), and a
 *  download timeout scanned nothing. So filesTotal 0 with files
 *  scanned means streaming; anything else means the whole-buffer
 *  attempt is still worth running on the retry. */
export function headResumeWasStreaming(head: HeadPartial | null): boolean {
  return head !== null && (head.filesTotal ?? 0) === 0 && head.filesScanned > 0;
}

/** Extract a tarball resume from the intermediate head the caller
 *  carries back, validated against the cursor: the accumulator must
 *  decode strictly (same validator as the zip path), its scanned
 *  count must agree with both the head and the cursor, and the head
 *  must belong to the cursor's HEAD. Anything else is discarded and
 *  the scan restarts from scratch - the caller holds untrusted JSON,
 *  so a mismatch fails closed instead of silently skipping files.
 *  `discarded` is true only when a resume looked present but could
 *  not be trusted, so the caller can say the step restarted. */
function tarballResumeFromHead(
  head: HeadPartial | null,
  cursor: ScanCursorData,
): { accum: HeadZipAccum | null; scanned: number; discarded: boolean; streaming: boolean } {
  const noResume = { accum: null as HeadZipAccum | null, scanned: 0, discarded: false, streaming: false };
  if (head === null) return noResume;
  // Phase 24 follow-up (413 fix): the accumulator rides the wire
  // gzip compressed (`headAccumZ`); headAccumFromWire also accepts
  // the legacy plain-object `headAccum` form.
  const accum = headAccumFromWire((head as HeadPartial & { headAccumZ?: unknown; headAccum?: unknown }).headAccumZ ?? (head as HeadPartial & { headAccum?: unknown }).headAccum ?? null);
  if (accum === null) {
    // The cursor says files were already scanned, but the caller
    // carries no accumulator to resume from: restart from scratch.
    return (cursor.headScanned ?? 0) > 0
      ? { accum: null, scanned: 0, discarded: true, streaming: false }
      : noResume;
  }
  const state = headResumeAccumToState(cursor.owner, cursor.repo, cursor.branch, cursor.headSha, accum);
  if (
    state === null ||
    state.scannedCount !== head.filesScanned ||
    state.scannedCount !== (cursor.headScanned ?? 0) ||
    head.headSha !== cursor.headSha ||
    head.branch !== cursor.branch
  ) {
    return { accum: null, scanned: 0, discarded: true, streaming: false };
  }
  return { accum: accum as HeadZipAccum, scanned: state.scannedCount, discarded: false, streaming: headResumeWasStreaming(head) };
}

/** Run exactly one chunk. Throws ScanError (plain English, honest HTTP
 *  status) for bad cursors, missing/private repos, rate limits, and a
 *  HEAD that moved mid-scan - never a crash, never a stack trace. */
export async function advanceScan(input: AdvanceInput): Promise<AdvanceResult> {
  const { owner, repo } = input;
  validateOwnerRepo(owner, repo);

  // --- HEAD chunk (fresh scan, or a cursor that still says "head"). ---
  if (input.cursor === null) {
    const outcome = await headChunkOrTimeoutPartial(owner, repo, input.onProgress, input.deadlineMs, true, undefined, input.fetchRegistry);
    if ("partial" in outcome) return outcome.partial;
    if ("useZip" in outcome) {
      return zipHeadChunk(owner, repo, input, outcome.useZip.branch, outcome.useZip.headSha, null, null);
    }
    return headComplete(outcome.head);
  }

  const cursor = decodeCursor(input.cursor, owner, repo);
  if (cursor.stage === "head") {
    if (cursor.zipMode === true) {
      return zipHeadChunk(
        owner, repo, input, cursor.branch, cursor.headSha,
        { nextOffset: cursor.zipNextOffset ?? 0, totalEntries: cursor.zipTotalEntries ?? 0, endOffset: cursor.zipEndOffset ?? 0 },
        input.head ?? null,
      );
    }
    // Phase 24 (tarball resume): the head-stage tarball branch
    // finally receives the caller's intermediate head - until now
    // only zipHeadChunk got it, so every tarball retry re-ran
    // scanHead from scratch. The resume is validated against the
    // cursor here; a bad one restarts from scratch with a note.
    const resume = tarballResumeFromHead(input.head ?? null, cursor);
    const outcome = await headChunkOrTimeoutPartial(
      owner, repo, input.onProgress, input.deadlineMs, true,
      resume.accum !== null
        ? { accum: resume.accum, scanned: resume.scanned, discarded: resume.discarded, streaming: resume.streaming }
        : { accum: null, scanned: 0, discarded: resume.discarded, streaming: false },
      input.fetchRegistry,
    );
    if ("partial" in outcome) return outcome.partial;
    if ("useZip" in outcome) {
      return zipHeadChunk(owner, repo, input, outcome.useZip.branch, outcome.useZip.headSha, null, null);
    }
    const completed = headComplete(outcome.head);
    if (resume.discarded && completed.status === "partial") {
      completed.partial.note = "The saved current-files progress could not be used, so the current-files step restarted from the beginning.";
    }
    return completed;
  }

  // --- ASSEMBLE chunk: merge HEAD + accumulated history, OSV, score. ---
  if (cursor.stage === "assemble") {
    let head = input.head ?? null;
    if (!isUsableHead(head, cursor)) {
      head = await scanHead(owner, repo, {
        deadlineMs: input.deadlineMs,
        ...(input.fetchRegistry !== undefined ? { fetchRegistry: input.fetchRegistry } : {}),
      });
    }
    if (head.owner !== cursor.owner || head.repo !== cursor.repo || head.branch !== cursor.branch || head.headSha !== cursor.headSha) {
      throw new ScanError(
        400,
        "bad-format",
        "That scan's saved progress doesn't match this repo - it may be from a different scan. Starting a fresh scan instead.",
      );
    }
    // The repo must not have moved since the scan started: a report
    // for a stale HEAD would be wrong, so a moved HEAD restarts.
    const tip = await fetchHeadSha(owner, repo, cursor.branch);
    if (tip !== cursor.headSha) throw headMovedError();
    const findings = dedupeSecrets(
      (Array.isArray(input.historyFindings) ? input.historyFindings : []).filter(
        (f): f is SecretFinding =>
          typeof f === "object" && f !== null &&
          typeof (f as SecretFinding).type === "string" &&
          typeof (f as SecretFinding).file === "string" &&
          typeof (f as SecretFinding).fragment === "string",
      ),
    );
    const remainingAtAssemble = input.deadlineMs != null ? input.deadlineMs - Date.now() : null;
    const report = await assembleReport(
      head,
      {
        findings,
        commitsScanned: cursor.histScanned,
        ok: cursor.histDone && cursor.histStop === null,
        method: cursor.historyMethod,
        note: cursor.histNote,
      },
      {
        onProgress: (p) => input.onProgress?.(p),
        // Phase 16: OSV is the assemble step's only long pole (no
        // budget by default). Cap both OSV phases at the time left
        // to the loop deadline so assemble returns a report - with
        // the honest "not checked" limits lines when the budget
        // binds - instead of the function being killed mid-assemble.
        // No deadline (the chunk endpoint) keeps the unbounded
        // default, so its behaviour is unchanged.
        deadlineMs: input.deadlineMs,
        ...(remainingAtAssemble != null
          ? { osv: { queryBudgetMs: Math.max(0, remainingAtAssemble), detailBudgetMs: Math.max(0, remainingAtAssemble) } }
          : {}),
      },
    );
    return { status: "done", report };
  }

  // --- HISTORY chunk (stage "history"). ---
  const chunkCommits = input.chunkCommits ?? (cursor.historyMethod === "api" ? API_HISTORY_CHUNK_COMMITS : GIT_HISTORY_CHUNK_COMMITS);
  const headForPartial = input.head ?? null;
  let chunkFindings: SecretFinding[] = [];
  let next: ScanCursorData = { ...cursor };
  let note: string | null = cursor.histNote;

  if (cursor.historyMethod === "git") {
    const result = await scanHistoryViaGit(owner, repo, cursor.branch, {
      cloneUrlOverride: input.cloneUrlOverride,
      headSha: cursor.headSha,
      resumeAfterSha: cursor.histResumeAfter,
      maxCommits: chunkCommits,
      // Phase 16: the walk budget is the smaller of the chunk's own
      // 30 s and the time left to the loop deadline - a history chunk
      // that starts with 8 s left stops its walk at 8 s instead of
      // running a full 30 s past the deadline. Phase 24: the log
      // parse is inside that budget too (history.ts walks the log
      // incrementally and stops at deadlineMs, ending the chunk so
      // the next one resumes); only the clone sits outside it, and
      // the clone aborts at the deadline via deadlineMs.
      budgetMs:
        input.deadlineMs != null
          ? Math.min(GIT_HISTORY_CHUNK_BUDGET_MS, Math.max(0, input.deadlineMs - Date.now()))
          : GIT_HISTORY_CHUNK_BUDGET_MS,
      deadlineMs: input.deadlineMs,
      progressBase: cursor.histScanned,
      onProgress: (n) => input.onProgress?.({ ...progressFor(partialFrom(cursor, headForPartial, note)), commitsScanned: n }),
    });
    if (!result.ok) {
      if (result.headMoved) throw headMovedError();
      // The git path failed outright (clone error, network): fall back
      // to the API path for this chunk instead of failing the scan -
      // the cursor records the switch, and the report says which path
      // was used. If the API path also fails, that error stands.
      const apiChunk = await scanHistoryApiChunk(
        owner, repo, cursor.branch,
        { page: cursor.histPage, idx: cursor.histIdx, pageShas: cursor.histPageShas },
        Math.min(chunkCommits, API_HISTORY_CHUNK_COMMITS),
        { apiBase: input.apiBase, expectedHeadSha: cursor.headSha, deadlineMs: input.deadlineMs },
      );
      // Phase 21 (Workstream A): pass the short git-failure phrase
      // through - when the API fallback fails too, apiChunkResult
      // advances the cursor to assemble with a note naming both
      // failures instead of throwing a retryable 502 (see there).
      return apiChunkResult(
        cursor, apiChunk, headForPartial, "git",
        result.packTooLarge ? "the history pack was too large to clone" : "the git clone failed",
      );
    }
    chunkFindings = result.findings;
    // commitsScanned for this chunk is the commits it covered (new
    // walk + any cached suffix). A full cache hit covers commits an
    // earlier chunk may already have counted, so it replaces the
    // total instead of adding to it.
    const histScanned =
      result.commitsFetched === 0 && result.cachedCommits > 0
        ? result.commitsScanned
        : cursor.histScanned + result.commitsScanned;
    const complete = result.complete ?? false;
    const truncated = result.truncated;
    if (truncated) {
      next = {
        ...cursor,
        histScanned,
        histResumeAfter: result.lastScannedSha ?? cursor.histResumeAfter,
        histDone: false,
        histStop: "truncated",
        histNote: result.note,
        stage: "assemble",
      };
      note = result.note;
    } else {
      next = {
        ...cursor,
        histScanned,
        histResumeAfter: result.lastScannedSha ?? cursor.histResumeAfter,
        histDone: complete,
        histStop: null,
        histNote: null,
        stage: complete ? "assemble" : "history",
      };
      note = null;
    }
  } else {
    const apiChunk = await scanHistoryApiChunk(
      owner, repo, cursor.branch,
      { page: cursor.histPage, idx: cursor.histIdx, pageShas: cursor.histPageShas },
      chunkCommits,
      { apiBase: input.apiBase, expectedHeadSha: cursor.headSha, deadlineMs: input.deadlineMs },
    );
    return apiChunkResult(cursor, apiChunk, headForPartial, "api");
  }

  const partial = partialFrom(next, headForPartial, note);
  return { status: "partial", cursor: encodeCursor(next), partial, chunkFindings, progress: partial.progress, note };
}

/** Shared tail of a history chunk that came from the API path: build
 *  the next cursor and the partial. `fallbackFrom` names the method the
 *  scan started with (the report's history line uses the API method
 *  either way - the path that produced the findings is what matters).
 *  `gitFailedNote` is a short phrase naming why the git path gave up
 *  (git-fallback branch only) - it goes into the terminal note when
 *  the API fallback fails too, so the report says both halves.
 *
 *  Phase 21 (Workstream A): a FAILED API chunk no longer throws.
 *  It used to throw ScanError 502 here, which returned no cursor at
 *  all - so the driver retried the byte-identical cursor, hit the
 *  identical failure, and looped forever. The standing repro is a
 *  clone that times out (or a pack past the bound) plus an API that
 *  answers 500: every advanceScan attempt threw the identical 502
 *  with no cursor returned. A failed chunk now advances the cursor
 *  to assemble instead: the scan finishes with an honest history
 *  note, and there is no identical cursor left to retry. A
 *  rate-limit-shaped failure (an unexpected 403/429 from the API -
 *  the primary limit is caught earlier as rateLimited, so what
 *  reaches here is the secondary/abuse limit) stops as
 *  "rate-limit" with the honest unknown-reset wording ("resets
 *  within the hour" - the API chunk does not surface GitHub's
 *  reset header, so no countdown is invented); any other failure
 *  stops as "truncated" with both failure reasons in the note.
 *  headMoved still throws: a moved HEAD is a genuine restart, and
 *  the driver handles 409 by discarding progress and reloading -
 *  that is not a loop. */
function apiChunkResult(
  cursor: ScanCursorData,
  chunk: Awaited<ReturnType<typeof scanHistoryApiChunk>>,
  head: HeadPartial | null,
  _fallbackFrom: "git" | "api",
  gitFailedNote?: string | null,
): AdvanceResult {
  if (chunk.headMoved) throw headMovedError();
  if (chunk.failed) {
    const histScanned = cursor.histScanned + chunk.commitsScanned;
    const apiNote = chunk.note ?? "GitHub API did not answer as expected.";
    // Secondary rate limit (abuse detection): a 403/429 that the API
    // chunk reports as a plain failure, not rateLimited - the primary
    // limit never reaches here (isApiRateLimited catches it first).
    // Matched on the chunk's own note format; a miss degrades to the
    // truncated stop below, which is still non-looping.
    const rateLimitedShape = /unexpected error \((403|429)\)/.test(apiNote);
    const commitsWord = `${histScanned} commit${histScanned === 1 ? "" : "s"}`;
    let histStop: ScanCursorData["histStop"];
    let histNote: string;
    if (rateLimitedShape) {
      histStop = "rate-limit";
      histNote = gitFailedNote
        ? `History stopped here: ${gitFailedNote} and the GitHub API fallback hit the request limit - history stopped after ${commitsWord}. The limit resets within the hour.`
        : `GitHub's request limit was hit - history stopped after ${commitsWord}. The limit resets within the hour.`;
    } else {
      histStop = "truncated";
      histNote = gitFailedNote
        ? `History stopped here: ${gitFailedNote} and the GitHub API fallback failed (${apiNote}). ${histScanned} commit${histScanned === 1 ? "" : "s"} scanned before stopping.`
        : `History stopped here: the GitHub API failed (${apiNote}). ${histScanned} commit${histScanned === 1 ? "" : "s"} scanned before stopping.`;
    }
    const next: ScanCursorData = {
      ...cursor,
      historyMethod: "api",
      histScanned,
      histPage: chunk.nextPage,
      histIdx: chunk.nextIdx,
      histPageShas: chunk.nextPageShas,
      histDone: false,
      histStop,
      histNote,
      stage: "assemble",
    };
    const partial = partialFrom(next, head, histNote);
    return { status: "partial", cursor: encodeCursor(next), partial, chunkFindings: chunk.findings, progress: partial.progress, note: histNote };
  }
  const histScanned = cursor.histScanned + chunk.commitsScanned;
  let histStop: ScanCursorData["histStop"] = null;
  let histNote: string | null = null;
  let stage: ScanCursorData["stage"] = "history";
  if (chunk.rateLimited) {
    histStop = "rate-limit";
    histNote = rateLimitNote(histScanned);
    stage = "assemble"; // history stops here; assemble reports it honestly
  } else if (chunk.done) {
    stage = "assemble";
  }
  if (chunk.skipped > 0) {
    const skipNote = `${chunk.skipped} commit${chunk.skipped === 1 ? "" : "s"} could not be fetched and ${chunk.skipped === 1 ? "was" : "were"} skipped.`;
    histNote = histNote ? `${histNote} ${skipNote}` : skipNote;
  }
  const next: ScanCursorData = {
    ...cursor,
    historyMethod: "api",
    histScanned,
    histPage: chunk.nextPage,
    histIdx: chunk.nextIdx,
    histPageShas: chunk.nextPageShas,
    histDone: chunk.done,
    histStop,
    histNote,
    stage,
  };
  const partial = partialFrom(next, head, histNote);
  return { status: "partial", cursor: encodeCursor(next), partial, chunkFindings: chunk.findings, progress: partial.progress, note: histNote };
}

export interface LoopResult {
  status: "done" | "partial";
  report?: FullReport;
  cursor?: string;
  partial?: ScanPartial;
  head?: HeadPartial | null;
  historyFindings?: SecretFinding[];
  progress?: ScanProgress;
  note?: string | null;
}

/** Phase 17 - the honest limits line. Fires on a finished report
 *  when a scan resumed from a cursor that had already walked
 *  `commits` history commits, but the findings from those commits
 *  could not be recovered - no store provisioned, stored state
 *  expired or corrupt, or a store operation failed - and the caller
 *  passed no historyFindings of its own. The history count in the
 *  report is how far the scan walked, not how many findings
 *  survived; this line says so instead of letting the report
 *  silently claim a clean history. Worded as a possibility ("may
 *  be missing"): when the walked commits held no secrets, nothing
 *  was lost - the line only records that the scan cannot prove it.
 *  The public "never stored" promise (mcp.ts, README, page.tsx,
 *  layout.tsx) was updated when the store was provisioned on 2026-11-27
 *  (see test-results/phase17/copy-after-provisioning.md): in-progress
 *  findings now live in the short-lived store; finished reports were
 *  never stored then. CPU fix: a finished report IS now cached, keyed
 *  by owner/repo/HEAD sha for 7 days (report-cache.ts) - redacted
 *  fragments only, never a full secret - and a moved HEAD always
 *  re-scans. */
export function historyFindingsMissingLine(commits: number): string {
  return `History findings from earlier parts of this scan could not be recovered, so this report may be missing secrets from the first ${commits} commit${commits === 1 ? "" : "s"} checked - the history count above is how far the scan walked, not how many findings survived.`;
}

/** Drive chunks until the scan finishes or the wall-clock budget runs
 *  out. Returns the finished report, or the cursor + partial results
 *  so far (the caller resumes with advanceScan). `cursor` resumes an
 *  in-progress scan; `head` / `historyFindings` are the caller's
 *  accumulated results, passed back at assemble time.
 *
 *  Phase 16 (Worker B): the old loop checked the deadline only
 *  AFTER each chunk returned, so a chunk that started at 49 s of a
 *  50 s budget ran a full chunk past it - a git history chunk alone
 *  measures ~31–40 s on vinta/awesome-python, which is how live
 *  invocations reached 52.8–63.6 s and got cut at Vercel's 60 s
 *  ceiling. Two changes close it: (1) the loop's deadline is passed
 *  into every chunk as deadlineMs, so each chunk's own budgets are
 *  capped at the time left (walk budget, API fetches, tarball
 *  stream, OSV phases, clone abort); (2) the loop does not START
 *  another chunk unless enough budget is left that the chunk can
 *  still land the invocation under ~55 s. A late chunk costs at
 *  most ~32 s (its uncapped prefix - clone + git.log parse, ~29 s
 *  measured worst locally - or its 30 s walk budget, plus ~2 s
 *  unwind), so the start floor is budget − 21 s (55 − 32 − 2 margin)
 *  and the invocation ends by budget − floor + 32 = ~53 s for any
 *  budget; small budgets get no floor (a 10 s loop has nothing to
 *  protect: 10 + 32 = 42 s). At the production 40 s budget the
 *  floor is 19 s - TechDirect reaches assemble with ~22 s left, so
 *  it still answers 200 in one call. The first chunk always runs:
 *  a fresh scan must produce a cursor. */
/** CPU fix - in-flight dedup table: one entry per fresh scan
 *  currently running in this process, keyed by owner/repo. Two
 *  identical fresh scans that arrive while the first is still
 *  running share its promise instead of paying for a second full
 *  scan. The entry is deleted the moment the run settles, and the
 *  finished-report cache is the cross-instance layer (a later
 *  scan on any instance hits the cache instead). Only plain
 *  production-shaped calls dedup: any test-only override
 *  (apiBase / cloneUrlOverride / store / cache) disables it, so
 *  tests stay deterministic. */
const inFlightScans = new Map<string, Promise<LoopResult>>();

/** CPU fix - fresh-scan entry: cache lookup, rate limit, dedup.
 *  Order matters, and it is the whole point of the fix:
 *    1. Dedup - an identical scan already running in this process
 *       is joined, not re-run.
 *    2. Cache - a finished report for the exact live HEAD is
 *       returned immediately (~0 CPU). No rate-limit charge.
 *    3. Rate limit - only a scan that will actually run charges
 *       the caller's hourly budget.
 *  Resumes (a cursor is present) skip the cache and the new-scan
 *  bucket - they continue a scan already paid for - but still
 *  charge the chunk bucket when the caller passes a client IP. */
export async function runScanLoop(
  owner: string,
  repo: string,
  opts: {
    cursor?: string | null;
    head?: HeadPartial | null;
    historyFindings?: SecretFinding[];
    budgetMs?: number;
    chunkCommits?: number;
    apiBase?: string;
    cloneUrlOverride?: string;
    onProgress?: (p: ScanProgress) => void;
    store?: ScanStateStore;
    /** CPU fix: finished-report cache store override (test-only).
     *  Defaults to getReportCacheStore() - NoopReportCacheStore
     *  when no store env vars are set. */
    cache?: ReportCacheStore;
    /** CPU fix: client IP for rate limiting. Absent when the
     *  caller cannot know it (tests, scripts) - no limit is
     *  applied then. Routes and MCP pass it. */
    clientIp?: string;
  } = {},
): Promise<LoopResult> {
  const isFresh =
    !opts.cursor && !opts.head && (!opts.historyFindings || opts.historyFindings.length === 0);
  const canDedup =
    isFresh &&
    opts.apiBase === undefined &&
    opts.cloneUrlOverride === undefined &&
    opts.store === undefined &&
    opts.cache === undefined;
  if (canDedup) {
    const key = `${owner}/${repo}`;
    const existing = inFlightScans.get(key);
    if (existing) return existing;
    const run = runScanLoopInner(owner, repo, opts);
    inFlightScans.set(key, run);
    try {
      return await run;
    } finally {
      if (inFlightScans.get(key) === run) inFlightScans.delete(key);
    }
  }
  return runScanLoopInner(owner, repo, opts);
}

async function runScanLoopInner(
  owner: string,
  repo: string,
  opts: {
    cursor?: string | null;
    head?: HeadPartial | null;
    historyFindings?: SecretFinding[];
    budgetMs?: number;
    chunkCommits?: number;
    apiBase?: string;
    cloneUrlOverride?: string;
    onProgress?: (p: ScanProgress) => void;
    /** Phase 17: the short-lived scan-state store (see
     *  scan-state.ts). Defaults to getScanStateStore() - NoopStore
     *  when no store env vars are set. Test-only override, like
     *  apiBase / cloneUrlOverride. advanceScan is NOT wired: the
     *  POST-chunk caller already carries its own accumulation. */
    store?: ScanStateStore;
    cache?: ReportCacheStore;
    clientIp?: string;
  } = {},
): Promise<LoopResult> {
  validateOwnerRepo(owner, repo);
  const budgetMs = opts.budgetMs ?? FAST_PATH_WAIT_MS;
  const deadline = Date.now() + budgetMs;
  // Phase 16: the start floor - see the doc comment above. A chunk
  // started with less than this left could still cost ~32 s and push
  // the invocation past ~55 s, so with a cursor already in hand the
  // loop answers 202 here instead of starting it.
  const startFloorMs = Math.max(0, budgetMs - 21_000);
  // --- CPU fix: cache, then rate limit, before any scan work. ---
  // A fresh scan first asks the finished-report cache (one cheap
  // tip round trip + one store read). A hit returns immediately -
  // no scan, no rate-limit charge. A miss charges the new-scan
  // budget only when the caller passed a client IP. A resume
  // (cursor present) skips both and charges the chunk budget
  // instead, when an IP is known. A store failure at any point
  // reads as a miss, never as a scan failure.
  const isFreshScan =
    !opts.cursor && !opts.head && (!opts.historyFindings || opts.historyFindings.length === 0);
  if (isFreshScan) {
    const cached = await lookupCachedReportForScan(owner, repo, { cache: opts.cache });
    if (cached) return { status: "done", report: cached };
    if (opts.clientIp) {
      const decision = checkNewScan(opts.clientIp, `${owner}/${repo}`);
      if (!decision.allowed) {
        throw new ScanError(429, "rate-limit", newScanRateLimitMessage(decision.retryAfterSeconds), {
          resetAtMs: Date.now() + decision.retryAfterSeconds * 1000,
        });
      }
    }
  } else if (opts.cursor && opts.clientIp) {
    const decision = checkChunk(opts.clientIp);
    if (!decision.allowed) {
      throw new ScanError(429, "rate-limit", chunkRateLimitMessage(decision.retryAfterSeconds), {
        resetAtMs: Date.now() + decision.retryAfterSeconds * 1000,
      });
    }
  }
  let cursor: string | null = opts.cursor ?? null;
  let head: HeadPartial | null = opts.head ?? null;
  let historyFindings: SecretFinding[] = [...(opts.historyFindings ?? [])];
  let lastPartial: Extract<AdvanceResult, { status: "partial" }> | null = null;
  // --- Phase 17: short-lived scan state (see scan-state.ts). ---
  // The store is touched at invocation boundaries only: one load
  // at entry (when resuming a scan that already walked history),
  // one save per partial return, one delete at assemble. A store
  // failure never fails the scan - it is caught, recorded, and the
  // loop continues with in-process accumulation; the finished
  // report then carries the honest limits line (below).
  const store = opts.store ?? getScanStateStore();
  let stateHeadSha: string | null = null;
  let findingsMayBeMissing = false;
  let missingCommits = 0;
  const markMissing = (commits: number) => {
    findingsMayBeMissing = true;
    missingCommits = Math.max(missingCommits, commits);
  };
  const saveState = async (histScanned: number, findings: SecretFinding[]): Promise<void> => {
    if (!stateHeadSha || histScanned <= 0) return;
    const state: StoredScanState = { v: 1, headSha: stateHeadSha, histScanned, historyFindings: findings };
    try {
      await store.save(scanStateKey(owner, repo, stateHeadSha), state, SCAN_STATE_TTL_SECONDS);
    } catch {
      // Store write failed: the next invocation cannot recover
      // these findings. The scan continues; the finished report
      // says so (markMissing), instead of silently dropping them.
      markMissing(histScanned);
    }
  };
  if (cursor) {
    const entryCursor = decodeCursor(cursor, owner, repo);
    stateHeadSha = entryCursor.headSha;
    if (entryCursor.histScanned > 0) {
      let stored: StoredScanState | null = null;
      try {
        stored = await store.load(scanStateKey(owner, repo, entryCursor.headSha));
      } catch {
        stored = null;
      }
      if (stored && stored.headSha === entryCursor.headSha) {
        // Recovered: seed the in-process accumulation with the
        // stored findings, deduped against anything the caller
        // passed (caller-carried fallback). A stored count ahead of
        // the cursor means a newer invocation already wrote - take
        // the stored array; a stored count behind means stale - the
        // walk re-finds those findings and dedupes them.
        historyFindings = dedupeSecrets([...stored.historyFindings, ...historyFindings]);
      } else if (historyFindings.length === 0) {
        // Nothing to recover from (store unconfigured, state
        // expired/corrupt, head mismatch, or the load failed) and
        // the caller carried nothing either: findings from the
        // first entryCursor.histScanned commits may be gone.
        markMissing(entryCursor.histScanned);
      }
    }
  }
  for (;;) {
    // A chunk started with almost no budget left would still pay its
    // uncapped prefix (clone + log parse) past the deadline. With a
    // cursor already in hand, answer 202 here instead of starting it.
    // EXCEPTION - the assemble stage is exempt from the floor: assemble
    // is bounded and cheap (deadline-capped OSV + scoring, ~seconds),
    // and stopping before it strands the scan across invocations -
    // where GET / MCP callers cannot carry the accumulated history
    // findings back, so the first invocation's history findings would
    // be lost from the finished report. Worst case with the exemption:
    // a history chunk started at ~21 s ends by ~53 s and assemble adds
    // ~4 s, still under the 60 s ceiling.
    let nextStage: string | null = null;
    if (cursor) {
      try {
        nextStage = decodeCursor(cursor, owner, repo).stage;
      } catch {
        nextStage = null;
      }
    }
    if (lastPartial !== null && nextStage !== "assemble" && Date.now() >= deadline - startFloorMs) {
      // Phase 17: invocation boundary - persist the merged
      // accumulation before answering 202 (one write per
      // invocation, not per chunk). Best-effort; a failure is
      // recorded, never thrown.
      await saveState(lastPartial.partial.historyScanned, historyFindings);
      return {
        status: "partial",
        cursor: cursor ?? lastPartial.cursor,
        partial: lastPartial.partial,
        head,
        historyFindings,
        progress: lastPartial.progress,
        note: lastPartial.note,
      };
    }
    const advance = advanceScanOverride ?? advanceScan;
    const result = await advance({
      owner, repo, cursor, head, historyFindings,
      chunkCommits: opts.chunkCommits,
      apiBase: opts.apiBase,
      cloneUrlOverride: opts.cloneUrlOverride,
      deadlineMs: deadline,
      onProgress: opts.onProgress,
    });
    if (result.status === "done") {
      // Phase 17: the scan finished - delete its state (primary
      // cleanup: a finished scan leaves nothing in the store; a
      // failed delete is harmless, the TTL cleans it in 7 days).
      // Then, if earlier findings could not be recovered, say so
      // on the finished report instead of silently misreporting.
      if (stateHeadSha) {
        try {
          await store.del(scanStateKey(owner, repo, stateHeadSha));
        } catch {
          // Harmless: the 7-day TTL is the backstop.
        }
      }
      if (findingsMayBeMissing) {
        result.report.limits.push(historyFindingsMissingLine(missingCommits));
      }
      // CPU fix: a finished scan is worth caching, so the next
      // identical request costs ~0 CPU. Best-effort - a failed
      // save never changes the report being returned.
      await saveFinishedReportToCache(owner, repo, result.report, opts.cache);
      return { status: "done", report: result.report };
    }
    lastPartial = result;
    cursor = result.cursor;
    if (result.partial.head) head = result.partial.head;
    if (result.partial.headSha) stateHeadSha = result.partial.headSha;
    if (result.chunkFindings.length > 0) {
      historyFindings = dedupeSecrets([...historyFindings, ...result.chunkFindings]);
    }
    if (Date.now() >= deadline) {
      // Phase 17: invocation boundary - persist the merged
      // accumulation before answering 202 (one write per
      // invocation, not per chunk). Best-effort; a failure is
      // recorded, never thrown.
      await saveState(result.partial.historyScanned, historyFindings);
      return {
        status: "partial",
        cursor,
        partial: result.partial,
        head,
        historyFindings,
        progress: result.progress,
        note: result.note,
      };
    }
  }
}

/** Patch fallback for a history stage that failed outright (all paths
 *  down): scan API patches of the most recent commits, as scanRepo
 *  does for a whole-scan history failure. Kept in the driver so a
 *  chunked scan degrades exactly like a one-shot scan. */
export async function historyPatchFallbackForCursor(
  cursor: ScanCursorData,
  count = 5,
): Promise<{ findings: SecretFinding[]; commitsScanned: number }> {
  return scanHistoryPatchFallback(cursor.owner, cursor.repo, cursor.branch, count);
}
