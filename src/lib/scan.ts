// GitSecure scanner - public repos only, no auth required (optional
// GITHUB_TOKEN env raises the GitHub API rate limit; it is never logged).
//
// PHASE 8 (2026-11-25): ASYNC SCAN JOBS - no scan dies on a clock
// any more. scanRepo runs to completion in a background job (see
// jobs.ts): the old 55 s race inside the 60 s route limit is gone, so
// a big repo finishes instead of timing out. The API / report page
// wait up to ~50 s for the job (the fast path - TechDirect still
// answers in one request, ~12 s); if the job is still running they
// answer 202 with a job ID and the client polls for live progress.
// OSV detail has no time budget any more either (see osv.ts): every
// advisory gets full detail inside the background job. The tarball
// download guard is a STREAMING buffer switch (the download aborts
// mid-stream past the switch and the streaming reader takes over,
// still scanning every file) - never a scan cap. History caps live in history.ts and are
// owned by the history worker; this file states no history numbers
// any more, and the report's history line carries only the method and
// the exact count scanned. No secret values are stored or logged -
// findings carry redacted fragments only (see secrets.ts / redact.ts).
//
// PHASE 5 (2026-11-25): NO result-count caps anywhere. Every secret
// finding is listed (the old 100 cap is gone), every dependency is
// listed (the old 200 slice is gone), every advisory OSV returns is
// listed (the old 100 cap is gone), and posture / framework findings
// were never capped.
//
// HISTORY DEPTH (Phase 2, API path Phase 6): full history via an ephemeral git clone into
// /tmp, streaming `git log -p --all` newest-first through the same secret
// detectors as the HEAD scan. If git is unavailable in the runtime (Vercel serverless
// ships no git binary) or the clone fails, the scan falls back to the
// API history path (history.ts scanHistoryViaApi: page the commits API,
// fetch each commit's patch, per-commit attribution) - and
// only if that also fails to patches of the 5 most recent commits.
// The report says which path was used and how many commits it scanned.
// A secret deleted long ago in an old commit is now caught.
//
// PHASE 15 (2026-11-26, worker D): ZERO REST CALLS on the happy
// path. The scan's last api.github.com call was the repo-info fetch
// (default branch, size, private flag). All three values now come
// from elsewhere: the default branch and HEAD sha come from one
// git-protocol info/refs request (history.ts resolveRemoteHead -
// github.com, not api.github.com); the repo size is no longer read
// at all, because both gates that needed it are now streaming
// bounds measured while the bytes arrive (the tarball buffer switch
// below, and the history pack bound in history.ts). A missing or
// private repo still fails plainly with the same 404 wording - the
// git protocol answers 401 on info/refs for those, which maps to
// not-found. The REST calls that remain are fallback-only: the
// recursive tree when the tarball is unavailable (per-file fetch
// needs a file list), the API history path when cloning is
// impossible, and the 5-commit patch fallback. None of them runs on
// a happy-path scan (proved by test:zero-rest).
//
// HEAD SCAN (Phase 4): UNLIMITED. The entire HEAD tree is scanned -
// every file, manifests and configs first, then the rest. There is NO
// file-count cap, NO per-file size cap, and NO total-size cap anywhere
// in this code. The only files not
// read are binary / generated / vendored paths (dist, node_modules,
// .next, images, archives - see paths.ts): those are not source files
// to scan, not a cap. The file list comes from the tarball itself
// (its entries ARE the tree - complete by construction, unlike the
// GitHub recursive-tree call, which truncates past ~71k entries);
// the tree API is fetched only as a fallback when the tarball is
// unavailable, so the per-file fallback has a file list. Files are
// read from ONE tarball download (codeload.github.com) instead of
// one HTTPS request per file - measured: 2,802 separate raw fetches
// took ~120 s no matter the concurrency
// (raw.githubusercontent.com answers ~25 requests/s from one
// client), while the 1.7 MB TechDirect tarball downloads in ~1.4 s.
// If the tarball is unavailable, the scan falls back to per-file fetches
// and still scans everything, just slower. External boundaries still
// exist and are reported honestly, never hidden: the GitHub API has
// rate limits, and the tarball download has a streaming buffer switch
// (see TARBALL_BUFFER_SWITCH_BYTES) whose only effect is to change
// transport to the streaming reader. No secret values are stored or
// logged - findings carry redacted fragments only (see secrets.ts / redact.ts).

import { createGunzip, gunzipSync, gzipSync } from "node:zlib";
import { Readable } from "node:stream";
import { checkDependencies } from "./osv";
import { emptyProgress, type ScanProgress } from "./progress";
import { scanHistory, resolveRemoteHead, fetchPrevLockContent, type HistoryScanResult } from "./history";
import { fetchZipCentralDirectory, fetchZipRange, parseZipBatchEntries, probeZipRangeSupport, zipballUrl, ZIP_BATCH_BYTES, ZIP_BATCH_MAX_ENTRIES, type ZipFetchFn } from "./zipball";
import type { RegistryFetcher } from "./phantom-pwned";
import { detectInfraFrameworks, infraFindings, isFirstPartyAction, parseWorkflowActions, parseWorkflowUses } from "./infra";
import { isSkippablePath } from "./paths";
import { computeScore, plainSummary } from "./score";
import { envFileFinding, scanTextForSecrets, type ScannedFile } from "./secrets";
import { scanTextForCodeRisks, scanRepoWebConfig } from "./code-risks";
import { scanTextForCiRisks } from "./ci-risks";
import { scanTextForIacRisks, scanTextForK8sRisks } from "./iac-risks";
import { scanSupplyRisks, lockfileHasInstallScript } from "./supply-risks";
import { scanPhantomPwned, PHANTOM_MIN_AGE_DAYS } from "./phantom-pwned";
import { scanOmniAudit } from "./omni-audit";
import { scanRepoHygiene } from "./hygiene";
import { scanTextForWorkflowRisks } from "./workflow-risks";
import { fingerprintFrameworks, parseCargoLock, parseCargoToml, parseComposerJson, parseComposerLock, parseCsproj, parseGemfile, parseGemfileLock, parseGoMod, parseGradle, parsePackagesConfig, parsePackageJson, parsePackageLock, parsePoetryLock, parsePomXml, parsePubspecLock, parsePubspecYaml, parsePyprojectToml, parseRequirements, parseYamlLock, viteFindings } from "./frameworks";
import { collectPublicKeyIdentities, ensureTriage, triageFindings } from "./triage";
import { computeUsageForFindings } from "./usage";
import { applyAllowlist, emptyAllowlistState, parseAllowlistToState } from "./allowlist";
import { ALLOWLIST_FILENAME, allowlistLimitsLine, applyPathEntries, applyTipCommitSuppression, toAllowlistReport } from "./allowlist-report";
import { parseResetAtMs } from "./rate-limit";
import type { Dependency, Framework, FullReport, HeadPartial, PostureIssue, SecretFinding, Vulnerability } from "./types";

export const HISTORY_DEPTH = "Full history, newest first.";
// NOTE (Phase 8): history is scanned by scanHistory() in history.ts -
// git protocol first (no REST quota, cached on repeats), then the
// git-binary clone, then the GitHub API as a last resort. This file
// states no history numbers: the report's history line is built from
// the live result (method + exact commits scanned) in buildLimits()
// below. The git path reports live progress via onProgress; the clone
// and API paths report on return, which is honest about what is known
// when.

const GH_API = "https://api.github.com";
const HISTORY_COMMITS = 5;

/** Error kind a scan can fail with, mapped to an honest HTTP status.
 *  The report page and the scan API both render from `kind` + `message`,
 *  so a failed scan says plainly what happened instead of a bare 404. */
export type ScanErrorKind = "not-found" | "private" | "rate-limit" | "timeout" | "bad-format" | "upstream" | "head-moved";
export class ScanError extends Error {
  readonly status: number;
  readonly kind: ScanErrorKind;
  /** Phase 15 (rate-limit recovery): when GitHub's response said when
   *  its request limit resets, the epoch-ms reset time - so the error
   *  page can say honestly how long to wait instead of stranding the
   *  user. Absent when GitHub did not say (copy falls back to
   *  "resets within the hour"). */
  readonly resetAtMs?: number;
  constructor(status: number, kind: ScanErrorKind, message: string, opts?: { resetAtMs?: number }) {
    super(message);
    this.status = status;
    this.kind = kind;
    if (opts?.resetAtMs !== undefined) this.resetAtMs = opts.resetAtMs;
  }
}

/** Owner/repo names on GitHub: letters, numbers, dots, hyphens,
 *  underscores. Anything else is a typo or a pasted URL that was not
 *  cleaned up - fail fast with a 400 instead of burning a scan on it. */
const NAME_RE = /^[A-Za-z0-9_.-]+$/;
export function validateOwnerRepo(owner: string, repo: string): void {
  for (const [label, value] of [["owner", owner], ["repo", repo]] as const) {
    if (!value || value === "." || value === ".." || !NAME_RE.test(value)) {
      throw new ScanError(
        400,
        "bad-format",
        `That doesn't look like a valid ${label} name. Owner and repo names can only use letters, numbers, dots, hyphens and underscores - check for typos or extra characters.`,
      );
    }
  }
}

/** Phase 8: the 55 s scan timeout is GONE. A scan is no longer raced
 *  against a clock - it runs to completion in a background job (see
 *  jobs.ts) and the caller polls for progress. scanRepo itself has no
 *  deadline. Individual GitHub fetches still have their own short
 *  abort timeouts (12 s in ghJson, 10 s per raw file, 30 s for the
 *  tarball download) - a hung upstream request fails that fetch, not
 *  the scan, and the report says which files could not be fetched. */

function ghHeaders(): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "User-Agent": "GitSecure/0.1" };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return headers;
}

async function ghJson<T>(url: string): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(url, { headers: ghHeaders(), signal: controller.signal, cache: "no-store" });
    if (res.status === 404) throw new ScanError(404, "not-found", "Repository not found (or it is private). GitSecure scans public repos only.");
    if (res.status === 429 || (res.status === 403 && res.headers.get("x-ratelimit-remaining") === "0")) {
      // Phase 15 (rate-limit recovery): GitHub's response carries the
      // reset time - keep it on the error so the page can say honestly
      // how long to wait, instead of stranding the user with no sense
      // of the wait. No token, per Freddy's standing ruling.
      throw new ScanError(429, "rate-limit", "GitHub's request limit was hit, so this scan couldn't run right now. Please try again in a few minutes.", { resetAtMs: parseResetAtMs(res.headers) ?? undefined });
    }
    if (res.status === 403) throw new ScanError(502, "upstream", "GitHub refused the request (403). The repo may be blocked or temporarily unavailable - try again later.");
    if (!res.ok) throw new ScanError(502, "upstream", `GitHub answered with an unexpected error (${res.status}). Try again in a bit.`);
    return (await res.json()) as T;
  } catch (err) {
    if (err instanceof ScanError) throw err;
    if (err instanceof Error && err.name === "AbortError") {
      throw new ScanError(504, "timeout", "GitHub took too long to answer. Try again.");
    }
    throw new ScanError(502, "upstream", "GitHub couldn't be reached. Try again in a bit.");
  } finally {
    clearTimeout(timer);
  }
}

async function fetchRaw(owner: string, repo: string, branch: string, path: string, timeoutMs: number = 10_000): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`, { signal: controller.signal, cache: "no-store" });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function isSkippable(path: string): boolean {
  return isSkippablePath(path);
}

/** Priority: manifests, configs, workflows and source first - so the file
 *  cap still covers the files that matter on a big repo like TechDirect. */
function priority(path: string): number {
  const base = path.split("/").pop() ?? "";
  if (["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.toml", "Cargo.lock", "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile", "go.mod", "go.sum", "Gemfile", "Gemfile.lock", "composer.json", "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "packages.config", "pubspec.yaml", "pubspec.lock"].includes(base) || base.endsWith(".csproj")) return 0;
  if (path.startsWith(".github/")) return 1;
  if (/\.(env|config\.(js|ts|mjs))$/.test(path) || base === ".gitignore" || base === "SECURITY.md") return 2;
  if (/\.(ts|tsx|js|jsx|py|rs|json|yaml|yml|toml|sh)$/.test(path)) return 3;
  if (/\.(md|txt)$/.test(path)) return 4;
  return 5;
}

export interface ScanOptions {
  historyCommits?: number;
  /** Called with honest live progress as each phase lands. */
  onProgress?: (p: ScanProgress) => void;
  /** Phase 15 (finding 1): called the moment the repo's branch, HEAD
   *  sha, and history path are known - before any file is fetched -
   *  so the chunk driver can still build a resume cursor if the
   *  current-files download later times out. Nothing scanned yet
   *  means nothing to resume from, so a timeout before this fires
   *  still throws. */
  onHeadMeta?: (meta: { branch: string; headSha: string; historyMethod: "git" | "api" }) => void;
  /** OSV budgets for this scan. Default (Phase 8): no budget - every
   *  pinned dep is queried and every advisory gets full detail. */
  osv?: { queryBudgetMs?: number | null; detailBudgetMs?: number | null };
  /** Phase 16 (Worker B): absolute wall-clock deadline (epoch ms)
   *  for this scan step, passed by the chunked driver (runScanLoop)
   *  so a step started late still ends by the loop deadline.
   *  Sub-steps cap their own timeouts at the time left (repo-meta
   *  fetch, tarball download/stream, per-file fetches, OSV phases).
   *  Unset = the old fixed timeouts, so one-shot callers (scanRepo,
   *  the chunk endpoint) behave exactly as before. */
  deadlineMs?: number;
  /** Phase 24: when true, the tarball fetch may throw
   *  TarballShouldUseZipError instead of downloading a tarball that
   *  predicts a HEAD step past the safe budget (see
   *  ZIP_TRIGGER_BYTES) - but only after the zip Range probe proves
   *  the host honours Range requests. The chunk driver sets this;
   *  one-shot callers leave it unset and take the streaming path
   *  for big repos, exactly as before. */
  allowZipBatches?: boolean;
  /** Phase 24, test-only: registry fetcher for the phantom / omni
   *  post-pass steps (they default to the global fetch; tests pass
   *  a stub so the offline suite stays deterministic). Production
   *  callers never pass this. */
  fetchRegistry?: RegistryFetcher;
  /** Phase 24 (tarball resume): the accumulated HEAD state from a
   *  previous timed-out head chunk (the intermediate head's
   *  `headAccumZ` field, decoded by the chunk driver), plus the
   *  file count it covers. The retry
   *  re-downloads the tarball but skips the already-scanned entries
   *  and accumulates into the restored state. Both must agree
   *  (the accumulator's scannedCount equals resumeScanned) and the
   *  pinned HEAD sha must match, or the resume is discarded and the
   *  scan restarts from scratch. */
  resumeAccum?: HeadZipAccum | null;
  resumeScanned?: number;
  /** Phase 24 (tarball resume): true when the previous head chunk
   *  already proved this tarball takes the streaming path (its
   *  intermediate head never learned the file list, so filesTotal is
   *  0 - see headResumeWasStreaming in chunks.ts). The retry then
   *  skips the whole-buffer attempt entirely: it would only download
   *  the first 100 MB into a buffer that is thrown away before the
   *  streaming reader re-downloads from byte 0, and on a big repo
   *  that wasted download eats the whole attempt budget (linux
   *  stalled at 31,841 files across 6 chunks this way). Unset or
   *  false keeps the exact current behaviour. */
  resumeStreaming?: boolean;
}

/** Fetch the whole HEAD tree from ONE tarball download
 *  (codeload.github.com/{owner}/{repo}/tar.gz/refs/heads/{branch}).
 *  Returns a Map of repo-relative path -> text content for every
 *  non-skipped file. The tarball is a snapshot of the branch HEAD,
 *  so the file set and contents match the per-file raw fetches -
 *  this only changes how the bytes arrive, not what is scanned. Entries are never written to disk, only held in memory
 *  for the scan. A path-traversal entry (../ or absolute) is ignored.
 *  Throws on any failure so the caller can fall back to per-file
 *  fetching - a failed tarball must never silently shrink the scan.
 *  Phase 8: the download is read chunk by chunk and aborted
 *  mid-stream instead of buffering an unbounded response first.
 *  Phase 15 (worker D): the abort point is a BUFFER SWITCH, not a
 *  scan cap - past TARBALL_BUFFER_SWITCH_BYTES the download stops
 *  and the caller runs the streaming reader instead, which scans the
 *  same files with bounded memory. The switch replaces the old 1 GB
 *  repo-size gate (which needed the REST repo-info call): codeload
 *  sends no Content-Length, so the compressed size can only be
 *  measured while the bytes arrive. 100 MB compressed is ~300–500 MB
 *  decompressed for source-heavy repos (gzip runs ~3–5x), which
 *  fits a 1 GB function with headroom for the rest of the scan.
 *  What remains a physical bound (not a cap) is memory for the
 *  decompressed tar itself - gunzip materialises it whole, so a
 *  repo whose decompressed tree cannot fit in memory takes the
 *  streaming path instead. */
export class TarballTooLargeForBufferError extends Error {
  readonly bytes: number;
  constructor(bytes: number, threshold: number = TARBALL_BUFFER_SWITCH_BYTES) {
    super(`tarball download passed ${threshold} bytes (${bytes} bytes read) - switching to the streaming reader`);
    this.name = "TarballTooLargeForBufferError";
    this.bytes = bytes;
  }
}
/** Compressed tarball bytes at which the whole-buffer path gives up
 *  and the streaming reader takes over. NOT a scan cap: the streaming
 *  path scans every file, just with bounded memory. */
export const TARBALL_BUFFER_SWITCH_BYTES = 100_000_000;
/** Bytes read before a download-timer abort counts as "flowing, not
 *  stalled": past this, the tarball is big enough that the streaming
 *  reader is the right transport, and the abort routes there instead
 *  of answering a 0-file timeout (see fetchHeadFilesViaTarball). */
export const DOWNLOAD_ABORT_STREAM_BYTES = 1_000_000;

/** Phase 24 (Option B trigger, measured 2026-12-06, this VM).
 *  Predicted HEAD-step seconds from the compressed tarball size,
 *  from two live points, for example Squ1zM0/TechDirect (1.77 MB
 *  tarball, whole scanHead 2.9 s) and torvalds/linux (274.9 MB
 *  tarball, whole scanHead 53.6 s, live, git-secure.com). Linear
 *  fit: ~2.6 s fixed
 *  (remote-HEAD resolve + setup) plus ~0.19 s per MB (download +
 *  gunzip + tar parse + secret scan). The 25 s budget below is the
 *  safe head-chunk budget inside the 40 s loop budget: a HEAD step
 *  predicted past it is at risk of the 60 s function ceiling on a
 *  slower day, so the trigger fires there. The trigger is a
 *  prediction, not a cap: the streaming path still scans every
 *  file, and a repo under the trigger keeps the exact current
 *  behaviour (whole-buffer tarball, zero REST on the happy path).
 *  Content-Length is the predictor - read from the response headers
 *  as soon as they arrive, before any body byte is read. It is
 *  present only sometimes: codeload sends it when the archive is
 *  served from cache and omits it (chunked encoding) when the
 *  archive is generated on the fly - measured both ways on both
 *  formats in the same hour. When it is absent there is nothing to
 *  predict from, so the fallback is the existing behaviour: stream
 *  the download and let the buffer switch above decide. */
export const ZIP_TRIGGER_BYTES = 120_000_000;
export function predictHeadSeconds(compressedBytes: number): number {
  return 2.6 + (compressedBytes / 1_000_000) * 0.186;
}
/** True when the tarball size predicts a HEAD step past the safe
 *  25 s budget. Pure function of the size, so tests can prove the
 *  small-repo behaviour (TechDirect 1.77 MB predicts ~2.9 s, far
 *  under) and the huge-repo trigger (linux 274.9 MB predicts
 *  ~53.7 s, matching the measured 53.6 s). */
export function headExceedsSafeBudget(compressedBytes: number): boolean {
  return predictHeadSeconds(compressedBytes) > 25;
}

/** Thrown (Phase 24) when the tarball's Content-Length predicts a
 *  HEAD step past the safe budget. The chunk driver turns it into
 *  zip batches; one-shot callers treat it like the buffer-switch
 *  error and stream instead. Carries the size and the prediction so
 *  the caller can say plainly why the transport changed. */
export class TarballShouldUseZipError extends Error {
  readonly bytes: number;
  readonly predictedSeconds: number;
  constructor(bytes: number) {
    super(`tarball Content-Length ${bytes} bytes predicts a ${predictHeadSeconds(bytes).toFixed(1)} s HEAD step, past the 25 s safe budget`);
    this.name = "TarballShouldUseZipError";
    this.bytes = bytes;
    this.predictedSeconds = predictHeadSeconds(bytes);
  }
}

/** Parse a decompressed tar buffer into repo-relative path ->
 *  text content for every non-skipped file. Minimal tar reader:
 *  512-byte headers, octal size at 124..136, typeflag at 156
 *  ('0'/NUL = file, '5' = dir, 'L' = GNU long name, 'x'/'g' =
 *  extended headers to skip). ustar prefix at 345..500. The
 *  tarball root is "{owner}-{repo}-{sha}/" - the first segment is
 *  stripped. A path-traversal entry (../ or absolute) is ignored.
 *  Exported so the Phase 24 suite can prove the zip path scans the
 *  same files as the tarball path for the same fixture repo. */
export function parseTarballEntries(tar: Buffer, onFiles?: (fetched: number) => void): Map<string, string> {
  const files = new Map<string, string>();
  let offset = 0;
  let longName: string | null = null;
  const readString = (b: Buffer, start: number, len: number) => b.toString("utf8", start, start + len).split("\0")[0];
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break; // end-of-archive marker
    const size = parseInt(readString(header, 124, 12).trim() || "0", 8);
    const typeflag = String.fromCharCode(header[156]);
    const nameField = readString(header, 0, 100);
    const prefix = readString(header, 345, 155);
    const name = longName ?? (prefix ? `${prefix}/${nameField}` : nameField);
    longName = null;
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tar.length) throw new Error("truncated tarball");
    if (typeflag === "L") {
      longName = tar.toString("utf8", dataStart, dataEnd).split("\0")[0];
    } else if (typeflag === "0" || typeflag === "\0") {
      // Tarball root is "{owner}-{repo}-{sha}/" - strip the first segment.
      const slash = name.indexOf("/");
      const rel = slash >= 0 ? name.slice(slash + 1) : name;
      if (rel && !rel.startsWith("../") && !rel.startsWith("/") && !isSkippable(rel)) {
        files.set(rel, tar.toString("utf8", dataStart, dataEnd));
        onFiles?.(files.size);
      }
    }
    // else: directory ('5'), symlink ('2'), extended header ('x'/'g') - skip.
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return files;
}

async function fetchHeadFilesViaTarball(
  owner: string,
  repo: string,
  branch: string,
  onFiles?: (fetched: number) => void,
  // Phase 16: abort timeout for the download. Default 30 s; the
  // chunked driver passes the time left to its loop deadline so a
  // HEAD chunk started late still ends by that deadline.
  timeoutMs: number = 30_000,
  // Phase 24 (resume): byte count at which the download gives up and
  // the caller runs the streaming reader instead. Default is the
  // 100 MB switch. A resume whose previous chunk already proved the
  // streaming path passes 0, so the switch trips on the first chunk
  // read and the retry never pays to download a buffer it throws
  // away (see resumeStreaming in ScanOptions).
  switchBytes: number = TARBALL_BUFFER_SWITCH_BYTES,
): Promise<Map<string, string>> {
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/refs/heads/${encodeURIComponent(branch)}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let gz: Buffer;
  // Hoisted so the catch below can tell a flowing download (route to
  // streaming) from a stalled one (timeout).
  let total = 0;
  try {
    const res = await fetch(url, { signal: controller.signal, cache: "no-store" });
    if (!res.ok) throw new Error(`tarball fetch ${res.status}`);
    if (!res.body) throw new Error("tarball has no body");
    // Phase 24 (trigger): the Content-Length, when codeload sends
    // one, is read from the headers as soon as they arrive - before
    // a single body byte is read. Past the trigger it predicts a
    // HEAD step the chunk cannot finish inside its budget, so the
    // download is aborted here, not after megabytes. When it is
    // absent (chunked encoding) there is nothing to predict from
    // and the download proceeds exactly as before.
    const contentLength = res.headers.get("content-length");
    const clBytes = contentLength != null ? Number.parseInt(contentLength, 10) : Number.NaN;
    if (Number.isFinite(clBytes) && clBytes > ZIP_TRIGGER_BYTES) {
      controller.abort();
      throw new TarballShouldUseZipError(clBytes);
    }
    // Stream the download: abort as soon as the switch trips, instead
    // of buffering an unbounded response and checking afterwards.
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > switchBytes) {
        controller.abort();
        throw new TarballTooLargeForBufferError(total, switchBytes);
      }
      chunks.push(value);
    }
    gz = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  } catch (err) {
    // Phase 15 (worker D): a download ABORT (stall / 30 s timer) is a
    // timeout, not a missing tarball - it becomes the ScanError 504
    // the chunk driver turns into a resumable partial cursor, exactly
    // like the streaming path. Any other failure (404, 500, parse
    // error) still falls through to the per-file fallback in the
    // caller. The buffer-switch error above is not an abort: it is
    // thrown by this code, not by the aborted stream, so it is
    // unaffected (its name is TarballTooLargeForBufferError).
    // Phase 24 (slow-link dead zone, measured 2026-12-06): a timer
    // abort AFTER substantial bytes arrived is not a stall - the
    // download was flowing, the tarball is just big and the link is
    // slow (codeload sends no Content-Length, so the trigger cannot
    // predict it, and at ~2 MB/s the 100 MB switch needs ~46 s,
    // past the 30 s timer). That used to answer a 0-file timeout
    // partial every chunk forever: the retry re-ran the same buffer
    // attempt and never reached the streaming path. Routing it to
    // the streaming reader instead lets the chunk scan what arrives
    // in its remaining budget and return a resumable partial, so
    // the next chunk goes streaming-first and the scan converges.
    // A stall that delivered ~nothing keeps the timeout: there is
    // nothing to stream yet. One-shot callers (no deadline) pay
    // the same price as before - the streaming attempt runs its
    // 50 s budget before the timeout surfaces - but they fail the
    // same way; only the chunk driver turns the partial into
    // progress.
    if (err instanceof Error && err.name === "AbortError") {
      if (total > DOWNLOAD_ABORT_STREAM_BYTES) {
        throw new TarballTooLargeForBufferError(total, DOWNLOAD_ABORT_STREAM_BYTES);
      }
      throw new ScanError(504, "timeout", "GitHub took too long to answer. Try again.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
  const tar = gunzipSync(gz);
  return parseTarballEntries(tar, onFiles);
}

/** Per-file fallback: fetch each file from raw.githubusercontent.com
 *  with a worker pool. Used only when the tarball download fails.
 *  There is NO file-count or size cap here - every file in `chosen`
 *  is fetched. The pool size is only about parallelism, not about
 *  stopping early. Measured: raw fetching is ~25 files/s from one
 *  client no matter the pool size, so a 2,802-file repo takes ~120 s
 *  this way - which is why the tarball is the primary path. Progress
 *  is reported to the caller's progress callback as files land. */
const HEAD_FETCH_CONCURRENCY = 10;
async function fetchHeadFiles(
  owner: string,
  repo: string,
  branch: string,
  chosen: { path: string; size?: number }[],
  onFiles?: (fetched: number) => void,
  // Phase 16: wall-clock budget for the whole per-file fallback
  // (the tarball-unavailable path). Unset = no budget, as before.
  // A chunk that runs out of time throws the timeout ScanError the
  // chunk driver turns into a resumable partial cursor.
  opts?: { budgetMs?: number },
): Promise<Map<string, string>> {
  const files = new Map<string, string>();
  let next = 0;
  const started = Date.now();
  const budgetMs = opts?.budgetMs ?? null;
  const workers = Array.from({ length: HEAD_FETCH_CONCURRENCY }, async () => {
    while (next < chosen.length) {
      if (budgetMs != null && Date.now() - started > budgetMs) {
        throw new ScanError(
          504,
          "timeout",
          "The current-files download took too long, so this chunk stopped before finishing. Nothing was half-reported - run the scan again and it picks up from the start of the current-files step.",
        );
      }
      const entry = chosen[next++];
      // Phase 16: a fetch started just before the budget ends must
      // not run its full 10 s past the deadline - cap it at the time
      // left. Without a caller budget this is the old 10 s default.
      const fetchTimeout = budgetMs != null ? Math.min(10_000, Math.max(500, started + budgetMs - Date.now())) : 10_000;
      const content = await fetchRaw(owner, repo, branch, entry.path, fetchTimeout);
      if (content == null) continue;
      files.set(entry.path, content);
      onFiles?.(files.size);
    }
  });
  await Promise.all(workers);
  return files;
}

/** Dedupe secret findings (same type/file/line/fragment/commit).
 *  Phase 5: NO cap - every finding is kept, however many there are.
 *  Exported so tests can prove a 150-finding set comes back whole. */
export function dedupeSecrets(secrets: SecretFinding[]): SecretFinding[] {
  const seen = new Set<string>();
  return secrets.filter((s) => {
    const key = `${s.type}:${s.file}:${s.line}:${s.fragment}:${s.commit}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Build the report's "About this scan" lines (Phase 8 rewrite).
 *  There is no list of caps any more. A complete scan says so once,
 *  with the exact counts - files, history commits, dependencies
 *  checked, advisories with full detail - and nothing else. A scan
 *  that could not cover everything says exactly what it could not
 *  cover, with the exact numbers, one line per fact. The last line is
 *  always the standing facts (public repos only; secrets never
 *  stored/logged/shown in full), which are facts, not caps. Pure
 *  function of its inputs so tests can prove the copy. */
export interface BuildLimitsInput {
  filesScanned: number;
  filesTotal: number;
  historyOk: boolean;
  /** "clone" (git binary), "git" (git-protocol path, no binary, no
   *  REST quota - added by the history worker in Phase 8), or "api". */
  historyMethod: "clone" | "api" | "git";
  historyCommitsScanned: number;
  historyMs: number;
  historyNote: string | null;
  depsChecked: number;
  depsQueryable: number;
  depsTotal: number;
  advisoriesTotal: number;
  detailCapped: number;
  treeTruncated: boolean;
  tarballFallback: boolean;
  /** Phase 11: true when at least one history finding carries usage
   *  computed from the HEAD files only (historyOnly). */
  historyUsageFromHead?: boolean;
}
export function buildLimits(input: BuildLimitsInput): string[] {
  const limits: string[] = [];
  if (input.filesScanned >= input.filesTotal) {
    limits.push(`Scanned all ${input.filesTotal} files in the tree (binary, dist, node_modules and .next skipped - generated/vendored paths, not source files).`);
  } else {
    limits.push(`Fetched ${input.filesScanned} of ${input.filesTotal} files in the tree - ${input.filesTotal - input.filesScanned} could not be fetched from GitHub, so they were not scanned.`);
  }
  if (input.historyOk) {
    const methodLabel =
      input.historyMethod === "api"
        ? "GitHub API - no git binary in this runtime"
        : input.historyMethod === "git"
          ? "git protocol - no git binary, no REST quota"
          : "ephemeral git clone";
    limits.push(`History checked: ${input.historyCommitsScanned} commit${input.historyCommitsScanned === 1 ? "" : "s"}, newest first (${methodLabel}).`);
  } else {
    limits.push(`History scan took ${(input.historyMs / 1000).toFixed(1)}s (clone and API history paths both unavailable; last-resort fallback scanned ${input.historyCommitsScanned} most recent commits).`);
  }
  if (input.historyNote) limits.push(input.historyNote);
  // Phase 8: the OSV query and detail phases have no time budget, so a
  // complete scan checks every pinned dep and details every advisory.
  // These lines only appear when a caller passed an explicit budget (or
  // OSV was unreachable mid-scan) and something was left uncovered.
  if (input.depsChecked < input.depsQueryable) {
    limits.push(`Dependency flaw check: ${input.depsChecked} of ${input.depsQueryable} pinned dependencies were checked against the flaw database (OSV.dev) - the rest were not checked for flaws in this scan. All ${input.depsTotal} dependencies are still listed in this report.`);
  }
  if (input.detailCapped > 0) {
    limits.push(`Full advisory detail (a plain summary, a severity score, and the version that fixes it) fetched for ${input.advisoriesTotal - input.detailCapped} of ${input.advisoriesTotal} listed advisories; ${input.detailCapped} listed with advisory ID only.`);
  }
  if (input.treeTruncated) limits.push("GitHub returned a truncated file tree - some files were not scanned. The tree was too large for GitHub to return in one response.");
  if (input.tarballFallback) limits.push("Tarball download was unavailable, so files were fetched one by one instead - same files, just slower.");
  if (input.historyUsageFromHead) limits.push("For secrets found in history, usage (whether anything still references the key) was checked against the current files only - the old commit's files are gone, so a reference that existed then but not now is not counted.");
  limits.push("Public repos only. No secret is ever stored after the scan finishes, logged, or shown in full.");
  return limits;
}


/** Fetch the branch HEAD sha (one commits-list call, newest commit
 *  only). Phase 15 (worker D): the happy-path scan no longer calls
 *  this - scanHead resolves the HEAD sha over the git protocol
 *  instead (history.ts resolveRemoteHead). This stays for the
 *  chunked driver's resume re-validation (chunks.ts), where the
 *  branch is already known and the pinned HEAD sha is re-checked.
 *  Throws ScanError 404 when the repo has no commits at all -
 *  an empty repo has no HEAD to scan. */
export async function fetchHeadSha(owner: string, repo: string, branch: string): Promise<string> {
  const commits = await ghJson<{ sha: string }[]>(
    `${GH_API}/repos/${owner}/${repo}/commits?per_page=1&sha=${encodeURIComponent(branch)}`,
  );
  const sha = commits[0]?.sha;
  if (!sha) throw new ScanError(404, "not-found", "Repository not found (or it is private). GitSecure scans public repos only.");
  return sha;
}

// ---------------------------------------------------------------------------
// Streaming HEAD tarball (Phase 9).
//
// The whole-buffer tarball path above (fetchHeadFilesViaTarball) works
// for repos up to ~1 GB, but a repo like torvalds/linux (~4 GB) would
// OOM-crash a 1 GB serverless function when its ~1.4 GB decompressed
// tree is materialised whole. The streaming path below processes the
// tarball as it downloads: entries are gunzipped incrementally, each
// file is secret-scanned the moment its bytes arrive, and only the
// files the later steps actually READ (manifests, configs, workflows,
// infra files - see retainHeadFile) are kept in memory. Peak memory
// is roughly the largest single file plus the gunzip window, not the
// whole tree. A chunked scan of a giant repo therefore survives the
// HEAD step instead of dying in it.
// ---------------------------------------------------------------------------

/** Retained manifest/config bytes cap in streaming mode - a bound on
 *  memory, not on coverage: files past it are still secret-scanned,
 *  just not kept for framework/infra reading (and the report says so). */
export const RETAINED_HEAD_BYTES_BUDGET = 100_000_000;

/** Which files the post-HEAD steps actually read content from, so the
 *  streaming path knows what to keep. Everything else is secret-scanned
 *  on the fly and dropped. The list is the exact union of what the
 *  downstream readers touch: manifests (priority 0), workflows and
 *  configs (priority 1–2), Docker / compose / Terraform / K8s files
 *  (infra.ts reads those by name), and .env / .ts / .js files (the
 *  VITE_ scan in frameworks.ts reads those). */
export function retainHeadFile(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  if (priority(path) <= 2) return true;
  if (base === "Dockerfile" || base.startsWith("Dockerfile.")) return true;
  if (["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "vercel.json"].includes(base)) return true;
  if (path.endsWith("supabase/config.toml")) return true;
  if (/\.tf$/.test(path) || /\.ya?ml$/.test(path)) return true;
  if (/\.(ts|tsx|js|jsx)$/.test(path)) return true;
  // Phase 19: exposed-file checks in buildPosture need these paths
  // retained (they are priority 5 otherwise, so streaming mode would
  // never see them). Content is budget-gated like any other retained
  // file; only the path is read by the checks.
  if (/\.(pem|key|sql|bak|orig|swp|sqlite|db)$/.test(path) || /\.tfstate(\.|$)/.test(path) || path.includes("/.terraform/") || path.startsWith(".terraform/")) return true;
  // Phase 22: the supply-chain checks need .gitmodules (submodules),
  // and the hygiene / web-config checks need their config files:
  // hosting headers and server configs, pre-commit secret scanning
  // configs, and the sensitive files the .gitignore-gaps check looks
  // for. Only the path is read by most of them; content is
  // budget-gated like any other retained file.
  if (base === ".gitmodules") return true;
  if ([".gitleaks.toml", ".secrets.baseline", ".secretsentinelignore", ".pre-commit-config.yaml", "_headers", "netlify.toml", "nginx.conf", ".htaccess", "httpd.conf", "apache2.conf"].includes(base)) return true;
  if (/secretlint/.test(base) && /\.(json|js|yml|yaml)$/.test(base)) return true;
  if (/\.conf$/.test(path) && /nginx/i.test(path)) return true;
  if (base === "id_rsa" || /\.(p12)$/.test(path) || /^credentials.*\.json$/.test(base) || /^\.env(\..+)?$/.test(base)) return true;
  return false;
}

interface TarEntry {
  rel: string;
  size: number;
  typeflag: string;
}

/** One all-zero 512-byte block, for the end-of-archive check - memcmp
 *  instead of a per-byte JS callback over every header (torvalds/linux
 *  has ~97k headers; `header.every` cost seconds there). */
const ZERO_BLOCK = Buffer.alloc(512);

/** Parse one 512-byte tar header. Returns null on the end-of-archive
 *  marker (all-zero block). */
function parseTarHeader(header: Buffer, longName: string | null): TarEntry | null {
  if (header.equals(ZERO_BLOCK)) return null;
  const readString = (b: Buffer, start: number, len: number) => b.toString("utf8", start, start + len).split("\0")[0];
  const size = parseInt(readString(header, 124, 12).trim() || "0", 8);
  const typeflag = String.fromCharCode(header[156]);
  const nameField = readString(header, 0, 100);
  const prefix = readString(header, 345, 155);
  const name = longName ?? (prefix ? `${prefix}/${nameField}` : nameField);
  const slash = name.indexOf("/");
  const rel = slash >= 0 ? name.slice(slash + 1) : name;
  return { rel, size, typeflag };
}

/** Thrown (Phase 24) when a tarball resume skips an entry whose path
 *  does not match the path the previous chunk recorded at that
 *  position - the tarball's entry order changed for the same HEAD
 *  sha, so the skip is untrustworthy and the scan restarts from
 *  scratch instead of silently skipping the wrong files. */
export class TarballResumeMismatchError extends Error {
  readonly index: number;
  readonly expected: string;
  readonly actual: string;
  constructor(index: number, expected: string, actual: string) {
    super(`tarball resume order mismatch at entry ${index}: expected ${expected}, got ${actual}`);
    this.name = "TarballResumeMismatchError";
    this.index = index;
    this.expected = expected;
    this.actual = actual;
  }
}

/** Stream the HEAD tarball and call onEntry(path, content) for every
 *  non-skipped file, in tarball order, as its bytes arrive. Nothing is
 *  held after onEntry returns. Throws on any transport/parse failure
 *  (the caller falls back to per-file fetches) or ScanError 504 when
 *  the chunk's time budget runs out mid-download - the HEAD chunk is
 *  then retried cleanly from its cursor, never half-reported.
 *  Phase 24 (tarball resume): `skipEntries` skips that many leading
 *  non-skipped entries cheaply - their bytes are still downloaded
 *  and gunzipped (unavoidable without Range support) but never
 *  assembled into a string or secret-scanned, and they do not count
 *  in `scanned` or onCount. `skipPaths` names the paths those
 *  entries must have, in order; a mismatch throws
 *  TarballResumeMismatchError before any file is scanned. */
export async function streamHeadFilesViaTarball(
  owner: string,
  repo: string,
  branch: string,
  onEntry: (path: string, content: string) => void,
  opts?: { onCount?: (scanned: number) => void; budgetMs?: number; skipEntries?: number; skipPaths?: string[] },
): Promise<{ scanned: number }> {
  const started = Date.now();
  const budgetMs = opts?.budgetMs ?? 50_000;
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/refs/heads/${encodeURIComponent(branch)}`;
  const controller = new AbortController();
  // Phase 16: the abort timer also covers a stalled mid-body stream
  // (it used to be cleared once headers arrived, so a stall after
  // that hung forever - the per-chunk budget check below only runs
  // when a chunk arrives). Capped at the caller's budget when one is
  // passed, so a chunk started late in a loop still ends by the loop
  // deadline instead of at 55 s. Cleared in the outer finally, once
  // the stream is done.
  const timer = setTimeout(() => controller.abort(), Math.min(55_000, budgetMs));
  let res: Response;
  try {
    res = await fetch(url, { signal: controller.signal, cache: "no-store" });
    if (!res.ok) throw new Error(`tarball fetch ${res.status}`);
    if (!res.body) throw new Error("tarball has no body");
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }
  const input = Readable.fromWeb(res.body as unknown as Parameters<typeof Readable.fromWeb>[0]);
  // Large zlib chunks: the default 16 KB chunkSize made the async
  // iterator turn ~1.7 GB of Linux into ~260k tiny chunks, each paying
  // iterator + Buffer.concat overhead. 1 MB chunks cut that to ~1.7k
  // without holding more than one chunk at a time.
  const gunzip = createGunzip({ chunkSize: 1024 * 1024 });
  // Phase 15 (finding 1): a body-stream error mid-download (a reset
  // codeload connection, an abort) is an unhandled 'error' event on
  // `input` unless someone listens - pipe() does not forward it, so
  // the chunk crashes instead of failing cleanly. Forward it into
  // gunzip, whose async iterator the try/catch below already watches:
  // an AbortError there becomes the ScanError 504 timeout the chunk
  // driver turns into a partial cursor.
  input.on("error", (err) => gunzip.destroy(err));
  input.pipe(gunzip);
  let pending = Buffer.alloc(0);
  let longName: string | null = null;
  let cur: { rel: string; size: number; received: number; chunks: Buffer[]; discard: boolean; skipData: boolean } | null = null;
  let padRemaining = 0;
  let scanned = 0;
  let done = false;
  // Phase 24 (tarball resume): entries skipped so far, and how many
  // remain to skip. Skipped entries never reach onEntry and never
  // count in `scanned`.
  let skipRemaining = opts?.skipEntries ?? 0;
  let skipIndex = 0;
  const skipPaths = opts?.skipPaths;
  try {
    for await (const chunk of gunzip) {
      pending = Buffer.concat([pending, chunk as Buffer]);
      for (;;) {
        if (done) break;
        if (padRemaining > 0) {
          const take = Math.min(padRemaining, pending.length);
          pending = pending.subarray(take);
          padRemaining -= take;
          if (padRemaining > 0) break;
          continue;
        }
        if (cur) {
          const need = cur.size - cur.received;
          const take = Math.min(need, pending.length);
          if (take > 0) {
            // Phase 24: a skipped entry's bytes are counted but never
            // kept - no buffers held, no string built, no scan.
            if (!cur.skipData) cur.chunks.push(pending.subarray(0, take));
            cur.received += take;
            pending = pending.subarray(take);
          }
          if (cur.received < cur.size) break; // wait for more bytes
          // File complete: hand it over, then skip its padding.
          if (!cur.discard) {
            if (skipRemaining > 0) {
              if (skipPaths !== undefined && cur.rel !== skipPaths[skipIndex]) {
                throw new TarballResumeMismatchError(skipIndex, skipPaths[skipIndex], cur.rel);
              }
              skipRemaining--;
              skipIndex++;
            } else {
              const content = Buffer.concat(cur.chunks).toString("utf8");
              onEntry(cur.rel, content);
              scanned++;
              opts?.onCount?.(scanned);
            }
          } else if (cur.rel === "__GS_LONGNAME__") {
            const content = Buffer.concat(cur.chunks).toString("utf8");
            longName = content.split("\0")[0];
          }
          padRemaining = (512 - (cur.size % 512)) % 512;
          cur = null;
          continue;
        }
        // Header mode.
        if (pending.length < 512) break;
        const header = pending.subarray(0, 512);
        pending = pending.subarray(512);
        const entry = parseTarHeader(header, longName);
        longName = null;
        if (entry === null) {
          done = true; // end-of-archive marker
          break;
        }
        if (entry.typeflag === "L") {
          cur = { rel: "__GS_LONGNAME__", size: entry.size, received: 0, chunks: [], discard: true, skipData: false };
          continue;
        }
        if (entry.typeflag !== "0" && entry.typeflag !== "\0") {
          // Directory, symlink, extended header - skip its data.
          cur = { rel: "", size: entry.size, received: 0, chunks: [], discard: true, skipData: false };
          continue;
        }
        const rel = entry.rel;
        const discard = !rel || rel.startsWith("../") || rel.startsWith("/") || isSkippable(rel);
        // Phase 24: an entry inside the skip range never has its
        // bytes kept - the skip decision is made at header time, so
        // the download loop drops its chunks as they arrive.
        cur = { rel, size: entry.size, received: 0, chunks: [], discard, skipData: !discard && skipRemaining > 0 };
      }
      if (done) break;
      if (Date.now() - started > budgetMs) {
        controller.abort();
        throw new ScanError(
          504,
          "timeout",
          "The current-files download took too long, so this chunk stopped before finishing. Nothing was half-reported - run the scan again and it picks up from the start of the current-files step.",
        );
      }
    }
  } catch (err) {
    if (err instanceof ScanError) throw err;
    if (err instanceof Error && (err.name === "AbortError" || /aborted/i.test(err.message))) {
      throw new ScanError(
        504,
        "timeout",
        "The current-files download took too long, so this chunk stopped before finishing. Nothing was half-reported - run the scan again and it picks up from the start of the current-files step.",
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
    input.destroy();
    gunzip.destroy();
  }
  return { scanned };
}

/** Per-file fallback for streaming mode: same onEntry contract as the
 *  streaming tarball path, but files are fetched one by one (pool of
 *  10) and handed over the moment they land, so memory stays bounded.
 *  Used only when the tarball download fails. */
export async function streamHeadFilesPerFile(
  owner: string,
  repo: string,
  branch: string,
  chosen: { path: string; size?: number }[],
  onEntry: (path: string, content: string) => void,
  opts?: { onCount?: (scanned: number) => void; budgetMs?: number },
): Promise<{ scanned: number }> {
  const started = Date.now();
  const budgetMs = opts?.budgetMs ?? 50_000;
  let scanned = 0;
  let next = 0;
  const workers = Array.from({ length: HEAD_FETCH_CONCURRENCY }, async () => {
    while (next < chosen.length) {
      if (Date.now() - started > budgetMs) {
        throw new ScanError(
          504,
          "timeout",
          "The current-files download took too long, so this chunk stopped before finishing. Nothing was half-reported - run the scan again and it picks up from the start of the current-files step.",
        );
      }
      const entry = chosen[next++];
      // Phase 16: a fetch started just before the budget ends must
      // not run its full 10 s past the deadline - cap it at the time
      // left. Without a caller budget this is the old 10 s default.
      const fetchTimeout = Math.min(10_000, Math.max(500, started + budgetMs - Date.now()));
      const content = await fetchRaw(owner, repo, branch, entry.path, fetchTimeout);
      if (content == null) continue;
      onEntry(entry.path, content);
      scanned++;
      opts?.onCount?.(scanned);
    }
  });
  await Promise.all(workers);
  return { scanned };
}

/** Security posture from the retained HEAD files (no OSV input - the
 *  OSV-unavailable item is appended by assembleReport, which is the
 *  only place that knows whether OSV answered). Pure function of the
 *  files map, so the HEAD chunk and the assembler share it exactly. */
export function buildPosture(files: Map<string, string>): PostureIssue[] {
  const posture: PostureIssue[] = [];
  const paths = new Set(files.keys());
  // No SECURITY.md is flagged by scanRepoHygiene below (it reuses
  // the no-security-md id); the old inline check here is removed so
  // the finding is produced in exactly one place.
  if (![...paths].some((p) => p.includes("dependabot"))) posture.push({ id: "no-dependabot", title: "No Dependabot config", severity: "low", detail: "No .github/dependabot.yml was found, so dependency updates are not automated.", fix: "Add .github/dependabot.yml to get automated security update pull requests." });
  const gitignore = files.get(".gitignore") ?? [...files.entries()].find(([p]) => p.endsWith("/.gitignore"))?.[1];
  if (!gitignore) {
    posture.push({ id: "no-gitignore", title: "No .gitignore", severity: "medium", detail: "There is no .gitignore, so secrets and build output can be committed by accident.", fix: "Add a .gitignore covering .env, node_modules, *.pem and build output." });
  } else {
    const missing = [".env", "node_modules", "*.pem"].filter((pat) => !gitignore.includes(pat));
    if (missing.length > 0) posture.push({ id: "gitignore-gaps", title: ".gitignore gaps", severity: "medium", detail: `.gitignore does not cover: ${missing.join(", ")}.`, fix: `Add ${missing.join(", ")} to .gitignore.` });
  }
  if ([...paths].some((p) => /(^|\/)\.env(\.|$)/.test(p) && !p.endsWith(".env.example"))) {
    posture.push({ id: "env-committed", title: ".env file committed", severity: "high", detail: "An environment file is committed to the repo.", fix: "Remove it from the repo and git history, add .env to .gitignore, and rotate every credential in it." });
  }
  // GitHub Actions dangers.
  for (const [path, content] of files) {
    if (!path.startsWith(".github/workflows/")) continue;
    const usesList = parseWorkflowUses(content);
    // Third-party actions named by parseWorkflowUses; an action written
    // as a bare `uses:` line under `- name:` is not in that list, so
    // the first-party rule itself is the fallback for those.
    const thirdPartyNames = new Set(usesList.filter((a) => !a.firstParty).map((a) => a.name));
    const isThirdParty = (name: string) => thirdPartyNames.has(name) || !isFirstPartyAction(name);
    const hasCheckout = /uses:\s*["']?[^\s"'#]*checkout/i.test(content);
    if (/pull_request_target/.test(content) && hasCheckout) posture.push({ id: "actions-pr-target", title: "Workflow uses pull_request_target", severity: "high", detail: `${path} runs on pull_request_target and checks out code, so code from a fork pull request runs with repo secrets.`, fix: "Avoid pull_request_target unless you need it, and never check out PR code in that workflow.", category: "actions", file: path });
    if (/permissions:\s*write-all/.test(content)) posture.push({ id: "actions-write-all", title: "Workflow grants write-all permissions", severity: "medium", detail: `${path} grants write-all permissions to the workflow token.`, fix: "Grant only the permissions each job needs." });
    if (/echo\s+.*\$\{\{\s*secrets\./.test(content)) posture.push({ id: "actions-secret-echo", title: "Workflow may print a secret", severity: "high", detail: `${path} echoes a secret value, which can leak it into workflow logs.`, fix: "Never echo secrets. Mask them and pass them only to the step that needs them." });
    if (/(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash)\b/.test(content)) posture.push({ id: "actions-curl-pipe-shell", title: "Workflow pipes a download straight into a shell", severity: "high", detail: `${path} downloads a script and pipes it straight into sh or bash, so whatever the server returns runs with the workflow's permissions - a compromised or hijacked download owns the runner.`, fix: "Download the script to a file, verify its checksum or signature, then run the file - never pipe a download into a shell." });
    // Phase 19: per-step checks. A step is a `- ` line and the lines
    // indented under it; `run:` and `with:` blocks live inside it.
    // A `${{ }}` inside a run: block is script injection (high); a
    // secret in a third-party action's with: block is medium.
    const lines = content.split("\n");
    let stepIndent: number | null = null;
    let stepAction: string | null = null;
    let withIndent: number | null = null;
    let runIndent: number | null = null;
    let runHitLine = 0;
    let withHitLine = 0;
    const flushStep = () => {
      if (runHitLine > 0) {
        posture.push({ id: "actions-script-injection", title: "Script injection in workflow run block", severity: "high", detail: `${path} interpolates a GitHub expression (\${{ ... }}) inside a run: block. An attacker who controls the interpolated value can inject shell commands that run with the workflow's permissions.`, fix: "Pass the value through an environment variable (env:) instead of interpolating it into the run: script.", category: "actions", file: path, line: runHitLine });
      }
      if (withHitLine > 0 && stepAction && isThirdParty(stepAction)) {
        posture.push({ id: "actions-secret-third-party", title: "Secret passed to a third-party action", severity: "medium", detail: `${path} passes a secret to ${stepAction} in a with: block. A third-party action runs code you do not control, so it can read the secret and send it elsewhere.`, fix: "Pass the secret only to a first-party step, or call the tool directly in a run: step instead of handing the secret to a third-party action.", category: "actions", file: path, line: withHitLine });
      }
      runHitLine = 0;
      withHitLine = 0;
    };
    lines.forEach((raw, idx) => {
      const lineNo = idx + 1;
      const line = raw.replace(/\r$/, "");
      if (/^\s*(#.*)?$/.test(line)) return; // blank or comment: ends nothing
      const indent = line.match(/^ */)?.[0].length ?? 0;
      const stepMatch = /^ *- +(.*)$/.exec(line);
      if (stepMatch && (stepIndent === null || indent <= stepIndent)) {
        if (stepIndent !== null) flushStep();
        stepIndent = indent;
        stepAction = null;
        withIndent = null;
        runIndent = null;
        const uses = /^uses:\s*["']?([^\s"'#]+)/.exec(stepMatch[1]);
        if (uses) stepAction = uses[1];
        // A run: written on the dash line itself (`- run: echo ...`).
        const dashRun = /^run:\s*(.*)$/.exec(stepMatch[1]);
        if (dashRun) {
          runIndent = indent;
          if (/\$\{\{/.test(dashRun[1])) runHitLine = lineNo;
        }
        return;
      }
      if (stepIndent === null) return;
      if (indent <= stepIndent) {
        flushStep();
        stepIndent = null;
        stepAction = null;
        withIndent = null;
        runIndent = null;
        return;
      }
      if (runIndent !== null && indent <= runIndent) runIndent = null;
      if (withIndent !== null && indent <= withIndent) withIndent = null;
      if (!stepAction) {
        const uses = /^\s*uses:\s*["']?([^\s"'#]+)/.exec(line);
        if (uses) stepAction = uses[1];
      }
      if (/^\s*with:\s*(#.*)?$/.test(line)) {
        withIndent = indent;
        return;
      }
      if (withIndent !== null && indent > withIndent && withHitLine === 0 && /\$\{\{\s*secrets\./.test(line)) {
        withHitLine = lineNo;
      }
      const runMatch = /^(\s*)run:\s*(.*)$/.exec(line);
      if (runMatch) {
        runIndent = runMatch[1].length;
        if (runHitLine === 0 && /\$\{\{/.test(runMatch[2])) runHitLine = lineNo;
        return;
      }
      if (runIndent !== null && indent > runIndent && runHitLine === 0 && /\$\{\{/.test(line)) {
        runHitLine = lineNo;
      }
    });
    if (stepIndent !== null) flushStep();
    // Phase 20: deeper Actions risks, file level.
    if (/actions\/download-artifact/.test(content) && /pull_request/.test(content)) posture.push({ id: "actions-artifact-poisoning", title: "Workflow downloads an artifact on pull requests", severity: "medium", detail: `${path} downloads an artifact in a workflow that runs on pull requests, so code built from a fork can run in a later step.`, fix: "Do not execute code from a downloaded artifact in a pull request workflow, or verify its contents first.", category: "actions", file: path });
    if (/actions\/cache/.test(content) && /key\s*:.*github\.(event\.pull_request|head_ref)/.test(content)) posture.push({ id: "actions-cache-poisoning", title: "Cache key can be poisoned from a pull request", severity: "high", detail: `${path} builds a cache key from a pull request value, so a fork author can poison the cache that later runs restore.`, fix: "Do not put pull request controlled values in a cache key, or scope the cache to the base branch.", category: "actions", file: path });
    // Reusable workflow calls are job level `uses:` lines, not
    // step level `- uses:` lines, so parseWorkflowUses does not see
    // them; scan the lines directly. A branch or tag ref can change
    // under the caller; only a full SHA is pinned.
    for (const line of content.split("\n")) {
      const m = /^\s*uses:\s*["']?([^\s"']+)/.exec(line);
      if (!m || !m[1].includes(".github/workflows/")) continue;
      const spec = m[1];
      const at = spec.lastIndexOf("@");
      const ref = at >= 0 ? spec.slice(at + 1) : null;
      if (!ref || !/^[0-9a-f]{40}$/.test(ref)) posture.push({ id: "actions-reusable-unpinned", title: "Reusable workflow pinned to a branch", severity: "medium", detail: `${path} calls the reusable workflow ${spec} at ${ref ?? "no ref"}, which can change under the caller.`, fix: "Pin the reusable workflow to a full commit SHA.", category: "actions", file: path });
    }
    if (/runs-on\s*:\s*\[?[^\]\n]*self-hosted/.test(content)) posture.push({ id: "actions-self-hosted", title: "Workflow runs on a self-hosted runner", severity: "medium", detail: `${path} runs on a self-hosted runner, which keeps state between runs and can carry a compromise from one run to the next.`, fix: "Use GitHub hosted runners for pull request workflows, or isolate self-hosted runners per repo and wipe them between runs.", category: "actions", file: path });
  }
  // Phase 19: exposed files. .env is already flagged above and is
  // never re-flagged here.
  const terraformDirs = new Set<string>();
  for (const path of files.keys()) {
    const base = path.split("/").pop() ?? "";
    const tfIdx = path.indexOf(".terraform/");
    if (tfIdx >= 0 && (tfIdx === 0 || path[tfIdx - 1] === "/")) {
      const dir = path.slice(0, tfIdx + ".terraform".length);
      if (!terraformDirs.has(dir)) {
        terraformDirs.add(dir);
        posture.push({ id: "exposed-terraform-dir", title: "Terraform working directory committed", severity: "medium", detail: `${dir} is a .terraform working directory committed to the repo. It holds provider binaries and cached state that do not belong in version control.`, fix: "Remove .terraform from the repo and git history, and add .terraform/ to .gitignore.", category: "exposed-file", file: dir });
      }
      continue;
    }
    if (/\.pem$/i.test(base) || /\.key$/i.test(base)) {
      posture.push({ id: "exposed-private-key", title: "Private key file committed", severity: "high", detail: `${path} is a private key file committed to the repo. Anyone with repo access can use the key.`, fix: "Remove the file from the repo and git history, add *.pem and *.key to .gitignore, and rotate the key.", category: "exposed-file", file: path });
    } else if (/\.sql$/i.test(base)) {
      posture.push({ id: "exposed-sql-dump", title: "SQL database dump committed", severity: "high", detail: `${path} is a SQL file committed to the repo. Database dumps can hold user data and credentials.`, fix: "Remove the file from the repo and git history, and keep database dumps out of version control.", category: "exposed-file", file: path });
    } else if (/\.(bak|orig|swp)$/i.test(base)) {
      posture.push({ id: "exposed-backup-file", title: "Backup file committed", severity: "medium", detail: `${path} is a backup file committed to the repo. Backup copies can hold old secrets and data the repo no longer needs.`, fix: "Remove the file from the repo and add *.bak, *.orig, and *.swp to .gitignore.", category: "exposed-file", file: path });
    } else if (/\.tfstate(\.backup)?$/i.test(base)) {
      posture.push({ id: "exposed-tfstate", title: "Terraform state file committed", severity: "medium", detail: `${path} is a Terraform state file committed to the repo. State can hold secrets and infrastructure details.`, fix: "Remove the file from the repo and git history, store state in a remote backend, and add *.tfstate to .gitignore.", category: "exposed-file", file: path });
    } else if (/\.(sqlite|db)$/i.test(base)) {
      posture.push({ id: "exposed-database-file", title: "Database file committed", severity: "medium", detail: `${path} is a database file committed to the repo. It can hold user data and credentials.`, fix: "Remove the file from the repo and git history, and add *.sqlite and *.db to .gitignore.", category: "exposed-file", file: path });
    }
  }
  // Phase 19: install scripts. A non-empty postinstall, preinstall,
  // or prepare script runs arbitrary code on install.
  for (const [path, content] of files) {
    const base = path.split("/").pop() ?? "";
    if (base !== "package.json") continue;
    let parsed: { scripts?: Record<string, unknown> };
    try {
      parsed = JSON.parse(content) as { scripts?: Record<string, unknown> };
    } catch {
      continue;
    }
    const scripts = parsed.scripts;
    if (!scripts || typeof scripts !== "object") continue;
    for (const name of ["postinstall", "preinstall", "prepare"]) {
      const cmd = scripts[name];
      if (typeof cmd !== "string" || cmd.trim() === "") continue;
      const lineIdx = content.split("\n").findIndex((l) => l.includes(`"${name}"`));
      posture.push({
        id: `install-script-${name}`,
        title: `Install script ${name} runs on install`,
        severity: "medium",
        detail: `${path} defines a ${name} script that runs "${cmd}" on install. Anyone installing this package runs that command with their own permissions.`,
        fix: `Remove the ${name} script, or move the work it does into an explicit step users run on purpose.`,
        category: "install-script",
        file: path,
        ...(lineIdx >= 0 ? { line: lineIdx + 1 } : {}),
      });
    }
  }
  for (const v of viteFindings(files)) {
    posture.push({ id: `vite-${v.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`, title: v.title, severity: v.severity, detail: v.detail, fix: v.title.includes("VITE_") ? "Move real secrets out of VITE_ variables - use server-side secrets instead." : "Restrict the dev server to localhost and review the plugins you install." });
  }
  // Phase 6, Tier 3 infra findings (Docker / K8s / Terraform / Actions).
  // Each detail ends with "Fix: …" - split it out into the fix field.
  for (const v of infraFindings(files)) {
    const fixIdx = v.detail.indexOf("Fix: ");
    posture.push({
      id: `infra-${v.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
      title: v.title,
      severity: v.severity,
      detail: fixIdx >= 0 ? v.detail.slice(0, fixIdx).trim() : v.detail,
      fix: fixIdx >= 0 ? v.detail.slice(fixIdx + 5).trim() : v.detail,
      ...(v.file ? { file: v.file } : {}),
      ...(v.category ? { category: v.category } : {}),
    });
  }
  // Phase 22: IaC (Terraform) and Kubernetes findings, one per file.
  // The old infra.ts k8sFindings is removed; scanTextForK8sRisks
  // supersedes it with per-line attribution and more rules.
  for (const [path, content] of files) {
    for (const v of scanTextForIacRisks({ path, content })) posture.push(v);
    for (const v of scanTextForK8sRisks({ path, content })) posture.push(v);
  }
  // Phase 22: repo hygiene (.gitignore gaps, SECURITY.md, pre-commit
  // secret scanning) and web config (CSP, HSTS, and the per-config
  // checks in scanRepoWebConfig). Both are repo-level, run once here.
  posture.push(...scanRepoHygiene(files));
  posture.push(...scanRepoWebConfig(files));
  return posture;
}

// ---------------------------------------------------------------------------
// Shared HEAD-scan machinery (Phase 24).
//
// scanHead (one-shot: whole-buffer tarball, streaming tarball, or
// per-file fallback) and scanHeadZipBatch (zip batches, one chunk per
// batch) are two transports over the same scan: every file is
// secret-scanned the moment its content arrives, only retainable
// files are kept, and the post-pass (usage, triage, frameworks,
// dependencies, phantom, omni, supply, allowlist) runs ONCE over the
// accumulated state. The state below is that accumulated state, the
// per-entry function is the scan every transport calls, and
// finishHeadScan is the post-pass both call - so a repo scanned
// through zip batches finishes with the identical HeadPartial as
// the one-shot path for the same repo (same secrets, frameworks,
// dependencies, posture sets), up to the pre-existing streaming-mode
// caveat: the usage search runs over the retained files plus the
// files that produced findings, not the whole tree, so a reference
// that lives only in a non-retained file without findings is
// invisible to usage in streaming and zip mode alike (the
// whole-buffer tarball path sees it).
// ---------------------------------------------------------------------------

/** Accumulated HEAD-scan state: everything the post-pass reads.
 *  Plain JSON-able except for the Maps/Sets, which the zip
 *  accumulator serialises as arrays (see HeadZipAccum). */
export interface HeadScanState {
  owner: string;
  repo: string;
  branch: string;
  headSha: string;
  /** Retained file contents (manifests, configs, workflows, infra
   *  - see retainHeadFile), the only contents the post-pass reads. */
  files: Map<string, string>;
  retainedBytes: number;
  retainedIncomplete: boolean;
  scannedCount: number;
  /** Scanned paths, in arrival order. */
  scannedPaths: string[];
  headSecrets: SecretFinding[];
  headCodeRisks: PostureIssue[];
  headCiRisks: PostureIssue[];
  headWorkflowRisks: PostureIssue[];
  /** Contents of files that produced findings (up to 1 MB each),
   *  for triage content signals and allowlist digest recovery. */
  findingContents: Map<string, string>;
  repoPublicKeyIdentities: Set<string>;
  allowlistContent: string | null;
  treeTruncated: boolean;
  tarballFallback: boolean;
  /** True when the transport does not hold the whole tree (streaming
   *  tarball, zip batches): the retained-bytes budget then applies
   *  to non-essential files, and the usage corpus is the retained
   *  files plus the finding files. */
  streaming: boolean;
  /** Whole-buffer tarball path only: the full file set, so the usage
   *  search can run over every scanned file. Null everywhere else. */
  headCorpus: Map<string, string> | null;
  /** The file list the report counts as filesTotal. Null means
   *  "derive it from scannedPaths at post-pass time" (zip batches:
   *  every entry is eventually scanned, so the scanned set IS the
   *  file list). Set by the tarball paths, where the per-file
   *  fallback's tree list can be longer than the fetched set (files
   *  that could not be fetched still count in filesTotal, and the
   *  limits line says so). */
  chosen: { path: string; size?: number }[] | null;
}

export function createHeadScanState(owner: string, repo: string, branch: string, headSha: string, streaming: boolean): HeadScanState {
  return {
    owner, repo, branch, headSha,
    files: new Map(),
    retainedBytes: 0,
    retainedIncomplete: false,
    scannedCount: 0,
    scannedPaths: [],
    headSecrets: [],
    headCodeRisks: [],
    headCiRisks: [],
    headWorkflowRisks: [],
    findingContents: new Map(),
    repoPublicKeyIdentities: new Set(),
    allowlistContent: null,
    treeTruncated: false,
    tarballFallback: false,
    streaming,
    headCorpus: null,
    chosen: null,
  };
}

/** Scan one HEAD file the moment its content arrives: secrets,
 *  code risks, CI risks, workflow risks, public-key identities,
 *  the allowlist file, and retention for the post-pass. Pure
 *  function of the state (no progress, no I/O), so every transport
 *  calls the same code for every file. */
export function scanHeadEntry(state: HeadScanState, path: string, content: string): void {
  state.scannedCount++;
  state.scannedPaths.push(path);
  // Phase 22b: the allowlist file itself, at the repo root only.
  if (path === ALLOWLIST_FILENAME) state.allowlistContent = content;
  // Phase 10: repo-wide public-key identities (Layer 2 counterpart
  // check) are collected from every file as it arrives, and the
  // content of every file that produced a finding is kept (up to
  // 1 MB per file - see below) so triage can run after the loop
  // with the complete repo context. Only files with findings are
  // retained here - bounded by the finding count, not the tree size.
  if (content.includes("BEGIN PUBLIC KEY") || content.includes("BEGIN CERTIFICATE")) {
    for (const id of collectPublicKeyIdentities(content)) state.repoPublicKeyIdentities.add(id);
  }
  const beforeFindings = state.headSecrets.length;
  if (/(^|\/)\.env(\.|$)/.test(path) && !path.endsWith(".env.example")) {
    state.headSecrets.push(envFileFinding(path, "HEAD"));
  }
  state.headSecrets.push(...scanTextForSecrets({ path, content, commit: "HEAD" }));
  state.headCodeRisks.push(...scanTextForCodeRisks({ path, content }));
  state.headCiRisks.push(...scanTextForCiRisks({ path, content }));
  state.headWorkflowRisks.push(...scanTextForWorkflowRisks({ path, content }));
  // Keep the content only for files under 1 MB: triage needs the
  // file text for its content/crypto signals, and a multi-MB file
  // with one finding must not defeat the streaming path's bounded
  // memory. A finding in a larger file still gets its path,
  // filename, and detector signals - only the content signals are
  // unavailable for it.
  if (state.headSecrets.length > beforeFindings && Buffer.byteLength(content, "utf8") <= 1_000_000) state.findingContents.set(path, content);
  if (retainHeadFile(path)) {
    // Manifests / configs / workflows (priority <= 2) are the files
    // the dependency and posture steps MUST have - they are small
    // and always retained, so a flood of big .ts/.js files early in
    // the tarball cannot crowd them out of the budget. Everything
    // else is kept only while the retained-bytes budget lasts; when
    // it runs out the report says framework detection may be
    // incomplete (secrets were still checked in every file).
    const mustKeep = priority(path) <= 2;
    if (!mustKeep && state.streaming && state.retainedBytes + Buffer.byteLength(content, "utf8") > RETAINED_HEAD_BYTES_BUDGET) {
      state.retainedIncomplete = true;
    } else {
      state.files.set(path, content);
      state.retainedBytes += Buffer.byteLength(content, "utf8");
    }
  }
}

/** The HEAD post-pass, run ONCE over the accumulated state: usage,
 *  triage, allowlist, frameworks + dependencies, phantom + omni,
 *  supply, and the assembled posture. The file list is the state's
 *  chosen list when the transport set one, else the scanned paths
 *  in priority order (identical either way - the sort is total, so
 *  the derivation order cannot change the result). */
export async function finishHeadScan(state: HeadScanState, options: ScanOptions = {}): Promise<HeadPartial> {
  const { owner, repo, branch, headSha, files, findingContents, repoPublicKeyIdentities } = state;
  let headSecrets = state.headSecrets;
  const chosen = (state.chosen ?? state.scannedPaths.map((path) => ({ path }))).sort(
    (a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path),
  );
  // Phase 10 triage (HEAD): annotate every HEAD secret finding with
  // the layered triage verdict. Runs after the whole tree is scanned
  // so the public-counterpart and usage signals see the complete repo.
  // Phase 11 usage (HEAD) runs first - it needs the whole tree -
  // then triage consumes it as a post-verdict signal. The search
  // corpus is the full file set when the whole-buffer tarball path
  // ran (its Map is still in memory); in streaming mode it is the
  // retained files plus the files that produced findings - the same
  // retained subset Phase 10 searched, so a reference in a file
  // outside that subset cannot be seen there. Triage never removes
  // a finding - headSecrets keeps its length - and the score still
  // uses the detector severity (see triage.ts).
  const usageCorpus = state.headCorpus ?? new Map<string, string>([...files, ...findingContents]);
  computeUsageForFindings(headSecrets, usageCorpus, (f) => {
    const content = findingContents.get(f.file) ?? files.get(f.file);
    return {
      content,
      lineText: content !== undefined ? (content.split("\n")[f.line - 1] ?? null) : null,
    };
  });
  triageFindings(headSecrets, (f) => ({
    content: findingContents.get(f.file),
    repoPublicKeyIdentities,
    usage: f.usage,
  }));

  // Phase 22b allowlist (HEAD): apply AFTER secrets and triage, so
  // triage keeps working underneath - a kept finding still carries
  // its triage verdict and score weight, and a suppressed finding is
  // removed before the score is computed. Digest and pattern entries
  // recover the raw matched value from the finding's file content
  // (kept above for files with findings); rule+path entries need only
  // the finding's type and file. The parsed state and the HEAD counts
  // ride the HEAD partial to assembleReport, which applies the path
  // entries to history findings and merges the counts.
  const allowlistState = parseAllowlistToState(state.allowlistContent);
  if (allowlistState.present) {
    const applied = applyAllowlist(headSecrets, allowlistState, (f) => findingContents.get(f.file));
    headSecrets = applied.kept;
    applied.countsByEntry.forEach((n, i) => {
      allowlistState.entries[i].suppressed += n;
    });
    allowlistState.headSuppressed = applied.headSuppressed;
  }

  // Frameworks + dependencies (Tier 1 + Tier 2) - priority order, so
  // the OSV query covers the same manifests run to run.
  const deps: Dependency[] = [];
  for (const entry of chosen) {
    const content = files.get(entry.path);
    if (content === undefined) continue;
    const path = entry.path;
    const base = path.split("/").pop() ?? "";
    if (base === "package.json") deps.push(...parsePackageJson(content, path));
    else if (base === "package-lock.json") deps.push(...parsePackageLock(content, path));
    else if (base === "pnpm-lock.yaml" || base === "yarn.lock") deps.push(...parseYamlLock(content, path, "npm"));
    else if (base === "requirements.txt" || base === "Pipfile") deps.push(...parseRequirements(content, path));
    else if (base === "pyproject.toml") deps.push(...parsePyprojectToml(content, path));
    else if (base === "poetry.lock") deps.push(...parsePoetryLock(content, path));
    else if (base === "pubspec.yaml") deps.push(...parsePubspecYaml(content, path));
    else if (base === "pubspec.lock") deps.push(...parsePubspecLock(content, path));
    else if (base === "Cargo.toml") deps.push(...parseCargoToml(content, path));
    else if (base === "Cargo.lock") deps.push(...parseCargoLock(content, path));
    else if (base === "go.mod") deps.push(...parseGoMod(content, path));
    else if (base === "Gemfile") deps.push(...parseGemfile(content, path));
    else if (base === "Gemfile.lock") deps.push(...parseGemfileLock(content, path));
    else if (base === "composer.json") deps.push(...parseComposerJson(content, path));
    else if (base === "composer.lock") deps.push(...parseComposerLock(content, path));
    else if (base === "pom.xml") deps.push(...parsePomXml(content, path));
    else if (base === "build.gradle" || base === "build.gradle.kts") deps.push(...parseGradle(content, path));
    else if (base.endsWith(".csproj")) deps.push(...parseCsproj(content, path));
    else if (base === "packages.config") deps.push(...parsePackagesConfig(content, path));
    else if (path.startsWith(".github/workflows/") && (base.endsWith(".yml") || base.endsWith(".yaml"))) deps.push(...parseWorkflowActions(content, path));
  }
  // Dedupe dependencies by name+ecosystem (a package can appear in both a
  // manifest and a lockfile): keep the pinned version when one exists.
  const depByKey = new Map<string, Dependency>();
  for (const d of deps) {
    const key = `${d.ecosystem}:${d.name}`;
    const existing = depByKey.get(key);
    if (!existing) depByKey.set(key, d);
    else {
      const existingPinned = existing.version && !/[\^~><*]/.test(existing.version);
      const newPinned = d.version && !/[\^~><*]/.test(d.version);
      if (!existingPinned && newPinned) depByKey.set(key, { ...d, direct: existing.direct || d.direct });
      else if (d.direct) depByKey.set(key, { ...existing, direct: true });
    }
  }
  const dedupedDeps = [...depByKey.values()];

  const frameworks: Framework[] = fingerprintFrameworks(dedupedDeps, files);
  // Phase 6, Tier 3: infra frameworks (Docker, Kubernetes, Terraform,
  // GitHub Actions, CI/infra configs). One entry per framework name,
  // preferring a known version - same rule as fingerprintFrameworks'
  // internal dedupe (e.g. a Vercel preset naming a framework the
  // manifests already pin).
  for (const f of detectInfraFrameworks(files)) {
    const existing = frameworks.find((x) => x.name === f.name);
    if (!existing) frameworks.push(f);
    else if (!existing.version && f.version) Object.assign(existing, f);
  }
  frameworks.sort((a, b) => a.name.localeCompare(b.name));
  const unpinnedCount = dedupedDeps.filter((d) => d.direct && (!d.version || d.version === "*" || d.version.toLowerCase() === "latest")).length;

  // Phase 22b: phantom deps (registry existence + first-release age)
  // and pwned deps (curated compromised-release campaigns) run once
  // on the same deduped dependency list, next to scanSupplyRisks.
  // The phantom phase is network-bound and fail-open: when the
  // registries cannot be reached at all, its findings stay empty
  // and an info issue says the check was unavailable, mirroring
  // osv-unavailable in assembleReport. A name cap or partial lookup
  // failures get the same honest treatment, never silent guesses.
  const phantomPwned = await scanPhantomPwned(files, dedupedDeps, { deadlineMs: options.deadlineMs ?? null, minAgeDays: PHANTOM_MIN_AGE_DAYS, ...(options.fetchRegistry ? { fetchRegistry: options.fetchRegistry } : {}) });
  const phantomPwnedNotes: PostureIssue[] = [];
  if (phantomPwned.phantomUnavailable) {
    phantomPwnedNotes.push({
      id: "phantom-unavailable",
      title: "Phantom dependency check unavailable",
      severity: "info",
      detail: "The package registries (registry.npmjs.org, pypi.org) could not be reached, so dependency names could not be checked for nonexistence or newness in this scan.",
      fix: "Re-run the scan later.",
      category: "supply",
    });
  } else {
    if (phantomPwned.phantomCapped) {
      phantomPwnedNotes.push({
        id: "phantom-capped",
        title: `Phantom check covered ${phantomPwned.phantomChecked} of ${phantomPwned.phantomTotal} dependency names`,
        severity: "info",
        detail: `Only the first ${phantomPwned.phantomChecked} of ${phantomPwned.phantomTotal} dependency names were checked against the registries in this scan, so names past that bound were not checked for nonexistence or newness.`,
        fix: "No action needed unless a specific unchecked name is a concern.",
        category: "supply",
      });
    }
    if (phantomPwned.phantomLookupErrors > 0) {
      phantomPwnedNotes.push({
        id: "phantom-partial",
        title: `Phantom check could not look up ${phantomPwned.phantomLookupErrors} ${phantomPwned.phantomLookupErrors === 1 ? "name" : "names"}`,
        severity: "info",
        detail: `${phantomPwned.phantomLookupErrors} ${phantomPwned.phantomLookupErrors === 1 ? "dependency name" : "dependency names"} could not be looked up on the registries, so they were treated as clean rather than flagged. The rest were checked normally.`,
        fix: "Re-run the scan later to check the names that failed.",
        category: "supply",
      });
    }
  }

  // Phase 23: omni-audit dependency-confusion half: live registry
  // confirmation for deps fetched outside the public registry, plus
  // the .npmrc / pip.conf audit. Same fail-open bounds as the
  // phantom phase; the notes mirror phantom-unavailable /
  // phantom-capped / phantom-partial.
  const omniAudit = await scanOmniAudit(files, dedupedDeps, { deadlineMs: options.deadlineMs ?? null, ...(options.fetchRegistry ? { fetchRegistry: options.fetchRegistry } : {}) });
  const omniAuditNotes: PostureIssue[] = [];
  if (omniAudit.confusionUnavailable) {
    omniAuditNotes.push({
      id: "confusion-unavailable",
      title: "Dependency confusion check unavailable",
      severity: "info",
      detail: "The package registries (registry.npmjs.org, pypi.org) could not be reached, so dependencies fetched outside the registry could not be checked for a public name collision in this scan.",
      fix: "Re-run the scan later.",
      category: "supply",
    });
  } else {
    if (omniAudit.confusionCapped) {
      omniAuditNotes.push({
        id: "confusion-capped",
        title: `Confusion check covered ${omniAudit.confusionChecked} of ${omniAudit.confusionTotal} dependency names`,
        severity: "info",
        detail: `Only the first ${omniAudit.confusionChecked} of ${omniAudit.confusionTotal} dependency names were checked against the registries in this scan, so names past that bound were not checked for a public collision.`,
        fix: "No action needed unless a specific unchecked name is a concern.",
        category: "supply",
      });
    }
    if (omniAudit.confusionLookupErrors > 0) {
      omniAuditNotes.push({
        id: "confusion-partial",
        title: `Confusion check could not look up ${omniAudit.confusionLookupErrors} ${omniAudit.confusionLookupErrors === 1 ? "name" : "names"}`,
        severity: "info",
        detail: `${omniAudit.confusionLookupErrors} ${omniAudit.confusionLookupErrors === 1 ? "dependency name" : "dependency names"} could not be looked up on the registries, so they were treated as clean rather than flagged. The rest were checked normally.`,
        fix: "Re-run the scan later to check the names that failed.",
        category: "supply",
      });
    }
  }

  // Phase 22b (previous lockfile): the depdrift install-script rule
  // only fires for packages that are new relative to the previous
  // lockfile, so the fetch runs only when a retained HEAD lockfile
  // actually has an install-script entry; every other scan pays
  // nothing for it. Git first (a depth-2 shallow clone over the git
  // protocol, no REST quota), API fallback when the git path cannot
  // answer (see fetchPrevLockContent in history.ts). Any failure
  // returns null and the rule stays dormant, exactly as before this
  // plumbing: the fetch can never fail the scan.
  let prevLockContent: string | null = null;
  if (lockfileHasInstallScript(files)) {
    prevLockContent = await fetchPrevLockContent(owner, repo, branch, headSha, { deadlineMs: options.deadlineMs });
  }

  return {
    owner,
    repo,
    branch,
    headSha,
    filesScanned: state.scannedCount,
    filesTotal: chosen.length,
    treeTruncated: state.treeTruncated,
    tarballFallback: state.tarballFallback,
    secrets: headSecrets,
    frameworks,
    dependencies: dedupedDeps,
    // Phase 22: workflow risks ride the same per-file pass as the
    // code and CI risks, and supply-chain risks (typosquatting,
    // lockfile drift, git deps, submodules) run once on the retained
    // files with the deduped dependency list. The install-script rule
    // takes the previous lockfile fetched above (Phase 22b, previous
    // lockfile): null when no HEAD lockfile has an install-script
    // entry or the fetch failed, in which case the rule stays
    // dormant rather than noisy, and the known-empty lockfile when
    // HEAD is the root commit or the parent has no lockfile, in
    // which case every install-script package in HEAD is new.
    // Phase 22b appends the phantom and pwned findings (computed
    // above) plus their honest-coverage info notes. Phase 23
    // appends the omni-audit live-confusion and registry-config
    // findings plus their coverage notes.
    posture: [...buildPosture(files), ...state.headCodeRisks, ...state.headCiRisks, ...state.headWorkflowRisks, ...scanSupplyRisks(files, dedupedDeps, prevLockContent), ...phantomPwned.issues, ...phantomPwnedNotes, ...omniAudit.issues, ...omniAuditNotes],
    unpinnedCount,
    // Phase 15 (worker D): optimistic "git" - the git history path
    // is bounded while it runs, and the chunked driver flips the
    // cursor to "api" if it fails. No repo size is carried any more:
    // nothing in the scan reads it, because both gates that needed
    // it are streaming bounds now.
    historyMethod: "git",
    retainedIncomplete: state.retainedIncomplete,
    // Phase 22b allowlist: the parsed file plus the HEAD suppression
    // counts, so assembleReport can finish the job on history findings.
    allowlist: allowlistState,
  };
}

// ---------------------------------------------------------------------------
// Zip-batch HEAD scan (Phase 24, Option B).
//
// One chunk of a zip-batched HEAD stage: fetch one contiguous batch
// of zipball entries with a Range request, scan them into the
// accumulated state, and return the merged intermediate head (which
// carries the accumulator for the next chunk) plus the cursor for
// the next batch. The FINAL batch runs finishHeadScan once over the
// accumulated state and returns the clean HeadPartial - identical
// to the one-shot path for the same repo (see the shared-machinery
// note above). The cursor never carries findings or file contents:
// the accumulator rides inside the intermediate head, exactly like
// history findings ride with the caller today.
// ---------------------------------------------------------------------------

/** Accumulated zip-batch HEAD state, as plain JSON: everything an
 *  intermediate head must carry so the next batch can continue the
 *  scan and the final batch can run the post-pass. Carried inside
 *  the intermediate head object (extra `zipAccumZ` field, gzip
 *  compressed - see headAccumToWire), never in the cursor. */
export interface HeadZipAccum {
  files: Array<[string, string]>;
  findingContents: Array<[string, string]>;
  publicKeyIds: string[];
  allowlistContent: string | null;
  scannedCount: number;
  scannedPaths: string[];
  retainedBytes: number;
  retainedIncomplete: boolean;
  headSecrets: SecretFinding[];
  headCodeRisks: PostureIssue[];
  headCiRisks: PostureIssue[];
  headWorkflowRisks: PostureIssue[];
}

export function headScanStateToZipAccum(state: HeadScanState): HeadZipAccum {
  return {
    files: [...state.files],
    findingContents: [...state.findingContents],
    publicKeyIds: [...state.repoPublicKeyIdentities],
    allowlistContent: state.allowlistContent,
    scannedCount: state.scannedCount,
    scannedPaths: [...state.scannedPaths],
    retainedBytes: state.retainedBytes,
    retainedIncomplete: state.retainedIncomplete,
    // Copies, not aliases: a resumed scan pushes new findings onto
    // the restored state's arrays, and aliasing would mutate the
    // head it resumed from - the next drive from that same head
    // would then double-count every finding (caught live in the
    // suite when the first attempt scanned 1 file and the streaming
    // drive re-scanned both secret files).
    headSecrets: [...state.headSecrets],
    headCodeRisks: [...state.headCodeRisks],
    headCiRisks: [...state.headCiRisks],
    headWorkflowRisks: [...state.headWorkflowRisks],
  };
}

/** Strict shape check for a carried accumulator (object form).
 *  Wrong types, negative counts, or a scannedPaths/scannedCount
 *  mismatch all fail closed, like decodeCursor. Shared by
 *  headZipAccumToState (in-process object) and headAccumFromWire
 *  (wire string or legacy object), so both forms are held to the
 *  same bar. */
export function isValidHeadZipAccum(value: unknown): value is HeadZipAccum {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const a = value as Record<string, unknown>;
  const isPairArray = (v: unknown): v is Array<[string, string]> =>
    Array.isArray(v) && v.every((p) => Array.isArray(p) && p.length === 2 && typeof p[0] === "string" && typeof p[1] === "string");
  const isFindingArray = (v: unknown): v is SecretFinding[] =>
    Array.isArray(v) && v.every((f) => typeof f === "object" && f !== null && typeof (f as SecretFinding).type === "string" && typeof (f as SecretFinding).file === "string");
  const isPostureArray = (v: unknown): v is PostureIssue[] =>
    Array.isArray(v) && v.every((f) => typeof f === "object" && f !== null && typeof (f as PostureIssue).id === "string");
  if (!isPairArray(a.files) || !isPairArray(a.findingContents)) return false;
  if (!Array.isArray(a.publicKeyIds) || a.publicKeyIds.some((s) => typeof s !== "string")) return false;
  if (a.allowlistContent !== null && typeof a.allowlistContent !== "string") return false;
  if (typeof a.scannedCount !== "number" || !Number.isInteger(a.scannedCount) || a.scannedCount < 0) return false;
  if (!Array.isArray(a.scannedPaths) || a.scannedPaths.some((s) => typeof s !== "string")) return false;
  if ((a.scannedPaths as string[]).length !== a.scannedCount) return false;
  if (typeof a.retainedBytes !== "number" || !Number.isFinite(a.retainedBytes) || a.retainedBytes < 0) return false;
  if (typeof a.retainedIncomplete !== "boolean") return false;
  if (!isFindingArray(a.headSecrets) || !isPostureArray(a.headCodeRisks) || !isPostureArray(a.headCiRisks) || !isPostureArray(a.headWorkflowRisks)) return false;
  return true;
}

/** Rebuild scan state from a carried accumulator. Returns null
 *  when the accumulator is missing or malformed - the caller then
 *  restarts the zip scan from batch 0 rather than trusting a
 *  half-written state. Strict, like decodeCursor (see
 *  isValidHeadZipAccum). */
export function headZipAccumToState(owner: string, repo: string, branch: string, headSha: string, accum: unknown): HeadScanState | null {
  if (!isValidHeadZipAccum(accum)) return null;
  const a = accum;
  const state = createHeadScanState(owner, repo, branch, headSha, true);
  state.files = new Map(a.files);
  state.findingContents = new Map(a.findingContents);
  state.repoPublicKeyIdentities = new Set(a.publicKeyIds);
  state.allowlistContent = a.allowlistContent;
  state.scannedCount = a.scannedCount;
  state.scannedPaths = [...a.scannedPaths];
  state.retainedBytes = a.retainedBytes;
  state.retainedIncomplete = a.retainedIncomplete;
  // Copies, not aliases (see headScanStateToZipAccum): the restored
  // state accumulates into these arrays, and aliasing would mutate
  // the accumulator it was restored from.
  state.headSecrets = [...a.headSecrets];
  state.headCodeRisks = [...a.headCodeRisks];
  state.headCiRisks = [...a.headCiRisks];
  state.headWorkflowRisks = [...a.headWorkflowRisks];
  return state;
}

/** Phase 24 (tarball resume): the same accumulated state shape as
 *  HeadZipAccum, carried in the intermediate head's `headAccumZ`
 *  field instead of `zipAccumZ`. The tarball retry re-downloads the
 *  archive (codeload ignores Range requests, so the zip transport
 *  cannot run live) but skips the entries the accumulator already
 *  covers, so both transports share one resume state shape and one
 *  strict validator. */
export type HeadResumeAccum = HeadZipAccum;
export const headScanStateToResumeAccum = headScanStateToZipAccum;
export const headResumeAccumToState = headZipAccumToState;

/** Phase 24 follow-up (413 fix): the wire form of an accumulator.
 *  A linux-scale intermediate head serialises to about 7 MB as
 *  plain JSON (5 MB of retained contents under the wire cap plus
 *  about 1.6 MB of scanned paths at 33,450 files), and the client
 *  posts that head back to start the next chunk - past Vercel's
 *  4.5 MB serverless request limit, so chunk 2 answered 413
 *  FUNCTION_PAYLOAD_TOO_LARGE live while the 6.9 MB chunk-1
 *  RESPONSE arrived fine (responses are not subject to that
 *  request cap). The accumulator therefore rides the wire gzip
 *  compressed and base64url encoded, in the intermediate head's
 *  `headAccumZ` (tarball) or `zipAccumZ` (zip) field: the same
 *  linux head compresses to about 1.4 MB, and a DefinitelyTyped
 *  scale head to about 1.7 MB, both well under the limit with
 *  margin. The logical content is unchanged - same fields, same
 *  strict validation on decode - so a resumed scan finishes with
 *  the identical report as before; only the encoding shrank.
 *  The client never parses the blob: it holds the head opaquely
 *  and posts it back, exactly as before. */
export function headAccumToWire(accum: HeadZipAccum): string {
  return Buffer.from(gzipSync(JSON.stringify(accum))).toString("base64url");
}

/** Bounds for a wire accumulator, so a hostile or corrupt blob
 *  cannot force an unbounded allocation on decode: the largest
 *  legitimate wire form is about 2.5 MB of base64url (a
 *  DefinitelyTyped-scale head), so 16M input chars and 32 MB of
 *  decompressed JSON are generous ceilings with no effect on real
 *  scans. */
export const HEAD_ACCUM_WIRE_MAX_CHARS = 16_000_000;
export const HEAD_ACCUM_WIRE_MAX_BYTES = 32_000_000;

/** Decode a wire accumulator. Accepts the current string form
 *  (base64url gzip JSON, strictly validated after decode) and the
 *  legacy plain-object form (a client mid-scan when the fix
 *  deployed still posts the old field, and in-process callers
 *  pass objects) - both held to isValidHeadZipAccum. Anything
 *  else, and any decode failure, returns null: the caller
 *  discards the resume and restarts from scratch, never trusting
 *  a half-written state. */
export function headAccumFromWire(value: unknown): HeadZipAccum | null {
  if (typeof value === "string") {
    if (value.length > HEAD_ACCUM_WIRE_MAX_CHARS) return null;
    try {
      const raw = gunzipSync(Buffer.from(value, "base64url"), { maxOutputLength: HEAD_ACCUM_WIRE_MAX_BYTES });
      const parsed: unknown = JSON.parse(raw.toString("utf8"));
      return isValidHeadZipAccum(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }
  if (typeof value === "object" && value !== null) {
    return isValidHeadZipAccum(value) ? (value as HeadZipAccum) : null;
  }
  return null;
}

/** The HEAD post-pass inputs, as an intermediate head: the files
 *  scanned so far, the total when the transport knows it (0 while
 *  the streaming path has not finished - the total is unknown until
 *  the last entry arrives), empty result arrays (the post-pass runs
 *  once at the end, never per chunk), and the accumulator the next
 *  chunk resumes from. The cursor carries only the resume count;
 *  findings and file contents ride here, never in the cursor. */
/** Phase 24 (tarball resume, DT): bytes of retained file contents
 *  the intermediate head may carry on the wire. The accumulator
 *  reuses the zip shape, whose `files` holds full retained contents
 *  - and on the whole-buffer path retention is uncapped (the 100 MB
 *  streaming budget only gates streaming mode), so a content-heavy
 *  repo like DefinitelyTyped (nearly every file is a retained .d.ts)
 *  grows the timeout partial to hundreds of megabytes: the chunk
 *  then spends minutes stringifying, sending, and parsing one result
 *  line instead of answering by its deadline. The cap keeps the
 *  result line to single-digit megabytes (paths are NOT capped - the
 *  counter and the skip verification need every one). Manifests,
 *  configs, and workflows (priority 0-2) are always kept - they are
 *  small and the post-pass must have them - and the cap only drops
 *  bulky .ts/.js bodies past the budget, in scan order. Anything
 *  dropped sets retainedIncomplete, so the report discloses that
 *  framework detection may be incomplete (secrets were still
 *  checked in every file). Repos whose retained set fits the budget
 *  - including linux - are unaffected. */
export const HEAD_ACCUM_FILES_WIRE_BYTES = 5_000_000;

export function intermediateHeadFromState(state: HeadScanState, filesTotal: number): HeadPartial & { headAccumZ: string } {
  const accum = headScanStateToZipAccum(state);
  // Bound the retained contents on the wire (see
  // HEAD_ACCUM_FILES_WIRE_BYTES): the live state keeps accumulating
  // uncapped in memory, but the carried copy is truncated, so a
  // timeout chunk answers instead of drowning in its own result.
  let cappedBytes = 0;
  let truncated = false;
  const cappedFiles: Array<[string, string]> = [];
  for (const [path, content] of accum.files) {
    const bytes = Buffer.byteLength(content, "utf8");
    if (priority(path) <= 2 || cappedBytes + bytes <= HEAD_ACCUM_FILES_WIRE_BYTES) {
      cappedFiles.push([path, content]);
      cappedBytes += bytes;
    } else {
      truncated = true;
    }
  }
  if (truncated) {
    accum.files = cappedFiles;
    accum.retainedBytes = cappedBytes;
    accum.retainedIncomplete = true;
  }
  return {
    owner: state.owner,
    repo: state.repo,
    branch: state.branch,
    headSha: state.headSha,
    filesScanned: state.scannedCount,
    filesTotal,
    treeTruncated: state.treeTruncated,
    tarballFallback: state.tarballFallback,
    secrets: [],
    frameworks: [],
    dependencies: [],
    posture: [],
    unpinnedCount: 0,
    historyMethod: "git",
    retainedIncomplete: state.retainedIncomplete || truncated,
    allowlist: emptyAllowlistState(),
    headAccumZ: headAccumToWire(accum),
  };
}

/** Thrown (Phase 24) when a HEAD chunk runs out of time after files
 *  were scanned: unlike the plain ScanError 504, it carries the
 *  intermediate head, so the chunk driver returns the partial with
 *  its cursor instead of discarding everything scanned. It is a
 *  ScanError (504, timeout) so any caller that does not know about
 *  resume - the assemble re-derive, the one-shot scan - answers
 *  exactly as before. */
export class HeadTimeoutPartialError extends ScanError {
  readonly head: HeadPartial & { headAccumZ: string };
  constructor(head: HeadPartial & { headAccumZ: string }) {
    super(
      504,
      "timeout",
      "The current-files step ran out of time, so this chunk stopped with the files scanned so far kept. The next chunk resumes from there instead of starting over.",
    );
    this.name = "HeadTimeoutPartialError";
    this.head = head;
  }
}

/** Resume state for the zip batches: the next byte offset to fetch
 *  from, the total scannable entries (filesTotal), and the offset
 *  where entry data ends (central directory start). All three ride
 *  the cursor (see cursor.ts); the entries themselves are never
 *  carried, each batch re-reads its byte range. */
export interface ZipResumeState {
  nextOffset: number;
  totalEntries: number;
  endOffset: number;
}

export interface ZipHeadBatchOptions extends ScanOptions {
  branch: string;
  headSha: string;
  /** Null on the first batch (the central directory is fetched,
   *  and the totals are computed from it). */
  zipState: ZipResumeState | null;
  /** Null on the first batch (fresh state). */
  accum: HeadZipAccum | null;
  /** Test override for the batch byte size (default
   *  ZIP_BATCH_BYTES). Small values force multi-batch resumes. */
  batchBytes?: number;
  /** Test-only: zipball URL override (a local Range server). */
  zipUrlOverride?: string;
  /** Test-only: fetch implementation override. */
  fetchImpl?: ZipFetchFn;
}

export interface ZipHeadBatchResult {
  /** True once the final batch ran the post-pass. */
  done: boolean;
  /** Intermediate heads carry `zipAccumZ` and empty result arrays;
   *  the final head is the clean HeadPartial. */
  head: HeadPartial & { zipAccumZ?: string };
  /** Null once done; otherwise the resume state for the next batch. */
  nextZipState: ZipResumeState | null;
  scannedThisBatch: number;
}

/** Run one zip-batch HEAD chunk. Throws ScanError 504 when the
 *  chunk's deadline passes mid-batch (the caller returns a partial
 *  with the advanced cursor - progress kept, never a silent
 *  partial report) and ZipError on transport/parse/unsupported
 *  failures (transport = resumable, parse/unsupported = fall back
 *  to the tarball path). */
export async function scanHeadZipBatch(owner: string, repo: string, opts: ZipHeadBatchOptions): Promise<ZipHeadBatchResult> {
  validateOwnerRepo(owner, repo);
  const zipUrl = opts.zipUrlOverride ?? zipballUrl(owner, repo, opts.branch);
  const fetchImpl = opts.fetchImpl;
  const batchBytes = opts.batchBytes ?? ZIP_BATCH_BYTES;
  const deadlineMs = opts.deadlineMs ?? null;
  let state = opts.accum !== null ? headZipAccumToState(owner, repo, opts.branch, opts.headSha, opts.accum) : createHeadScanState(owner, repo, opts.branch, opts.headSha, true);
  let zipState = opts.zipState;
  if (state === null) {
    // The carried accumulator was malformed: restart the zip scan
    // from batch 0 rather than trusting a half-written state.
    state = createHeadScanState(owner, repo, opts.branch, opts.headSha, true);
    zipState = null;
  }
  if (opts.accum === null && zipState !== null) {
    // The caller lost the accumulated state (or never carried it):
    // a fresh state starting mid-archive would silently drop every
    // entry before the resume offset, so restart from batch 0.
    zipState = null;
  }
  // The fetch phase (central directory + batch range) is bounded by
  // the chunk deadline: past it the requests abort and the batch
  // fails as a transport error, so the chunk returns a resumable
  // partial instead of running past the ceiling. The timer is
  // cleared once the range arrives; the parse loop and the post-pass
  // check the deadline themselves.
  const fetchController = deadlineMs !== null ? new AbortController() : null;
  const fetchTimer =
    fetchController !== null && deadlineMs !== null
      ? setTimeout(() => fetchController.abort(), Math.max(0, deadlineMs - Date.now()))
      : undefined;
  let startOffset = 0;
  let endExclusive = 0;
  let buf: Buffer;
  try {
    if (zipState === null) {
      // First batch: the central directory (one trailing Range
      // request) lists every entry with its byte offset, so the file
      // list and the totals come from it - no tree API call, no
      // re-download. Entries the scanner skips (directories are
      // already dropped by the directory parse; skippable paths and
      // traversal attempts are dropped here) do not count in
      // filesTotal, matching the tarball path's count.
      const dir = await fetchZipCentralDirectory(zipUrl, fetchImpl, fetchController?.signal);
      const scannable = dir.entries.filter((e) => !isSkippable(e.path) && !e.path.startsWith("../") && !e.path.startsWith("/"));
      zipState = { nextOffset: 0, totalEntries: scannable.length, endOffset: dir.endOffset };
    }
    startOffset = zipState.nextOffset;
    endExclusive = Math.min(startOffset + batchBytes, zipState.endOffset);
    buf = await fetchZipRange(zipUrl, startOffset, endExclusive, fetchImpl, fetchController?.signal);
  } finally {
    clearTimeout(fetchTimer);
  }
  const scannedBefore = state.scannedCount;
  let nextOffset = startOffset;
  let entriesThisBatch = 0;
  // Entries are pulled one at a time (manual iteration, not for/of)
  // so the deadline and entry-count stops keep the exact resume
  // offset, and so a batch that yields nothing still advances past
  // the bytes the parser consumed.
  const gen = parseZipBatchEntries(buf, startOffset, isSkippablePath);
  let stoppedEarly = false;
  let consumedThrough = startOffset;
  for (;;) {
    const step = gen.next();
    if (step.done) {
      consumedThrough = step.value;
      break;
    }
    const entry = step.value;
    if (deadlineMs !== null && Date.now() > deadlineMs) {
      // Out of time mid-batch: stop here, keep everything scanned
      // so far, and resume from the last scanned entry's end - the
      // un-scanned entry is retried by the next batch, so progress
      // is kept and nothing is half-reported.
      stoppedEarly = true;
      break;
    }
    scanHeadEntry(state, entry.path, entry.content);
    nextOffset = entry.nextOffset;
    entriesThisBatch++;
    emitZipBatchProgress(opts, state.scannedCount, zipState.totalEntries);
    if (entriesThisBatch >= ZIP_BATCH_MAX_ENTRIES) {
      stoppedEarly = true;
      break;
    }
  }
  if (!stoppedEarly) nextOffset = consumedThrough;
  if (nextOffset >= zipState.endOffset) {
    const head = await finishHeadScan(state, opts);
    return { done: true, head, nextZipState: null, scannedThisBatch: state.scannedCount - scannedBefore };
  }
  const next: ZipResumeState = { nextOffset, totalEntries: zipState.totalEntries, endOffset: zipState.endOffset };
  const intermediate: HeadPartial & { zipAccumZ?: string } = {
    owner,
    repo,
    branch: opts.branch,
    headSha: opts.headSha,
    filesScanned: state.scannedCount,
    filesTotal: zipState.totalEntries,
    treeTruncated: false,
    tarballFallback: false,
    secrets: [],
    frameworks: [],
    dependencies: [],
    posture: [],
    unpinnedCount: 0,
    historyMethod: "git",
    retainedIncomplete: state.retainedIncomplete,
    allowlist: emptyAllowlistState(),
    zipAccumZ: headAccumToWire(headScanStateToZipAccum(state)),
  };
  return { done: false, head: intermediate, nextZipState: next, scannedThisBatch: state.scannedCount - scannedBefore };
}

function emitZipBatchProgress(opts: ZipHeadBatchOptions, scanned: number, total: number): void {
  if (!opts.onProgress) return;
  opts.onProgress({ ...emptyProgress(), step: "files", filesScanned: scanned, filesTotal: total });
}

/** HEAD chunk (Phase 9): everything the scan learns from the current
 *  files, in one invocation - the pinned HEAD sha, the file list
 *  (from the tarball itself - its entries ARE the tree, complete by
 *  construction, unlike the recursive-tree API, which truncates
 *  past ~71k entries, so for a repo like torvalds/linux the tarball
 *  is the only complete list), HEAD secrets, frameworks,
 *  dependencies, and posture.
 *  This is the first chunk of every scan and the only chunk that
 *  touches the file list: later chunks (history, assemble) never
 *  re-fetch it. The caller keeps the returned partial and passes it
 *  back at assemble time; the server never stores it.
 *
 *  Phase 15 (worker D): ZERO api.github.com calls on the happy
 *  path. The branch and HEAD sha come from one git-protocol
 *  info/refs request (resolveRemoteHead), and the file list comes
 *  from the tarball itself - the recursive-tree API is fetched only
 *  when the tarball is unavailable and the per-file fallback needs
 *  a file list. Two transports, chosen by the download itself: the
 *  whole-buffer tarball path for tarballs up to
 *  TARBALL_BUFFER_SWITCH_BYTES (TechDirect's 1.7 MB tarball scans
 *  this way, with the full file set kept for the usage search);
 *  past that the streaming reader takes over (see
 *  streamHeadFilesViaTarball) so the HEAD step cannot OOM the
 *  function. Either way every non-skipped file is checked for
 *  secrets - the transport only changes how the bytes arrive. */
export async function scanHead(
  owner: string,
  repo: string,
  options: ScanOptions = {},
): Promise<HeadPartial> {
  validateOwnerRepo(owner, repo);
  const progress: ScanProgress = emptyProgress();
  const emit = () => options.onProgress?.({ ...progress });
  // Phase 16: time left to the loop deadline, recomputed at each
  // sub-step so every timeout below is capped at what remains.
  const remainingMs = () => (options.deadlineMs != null ? options.deadlineMs - Date.now() : null);
  // Phase 15 (worker D): branch + HEAD sha over the git protocol -
  // no REST repo-info call, no commits-list call. A missing or
  // private repo answers 401 on info/refs, which resolveRemoteHead
  // reports as not-found (same plain-English 404 as before); any
  // other failure is an upstream 502. Nothing here guesses a branch.
  const resolveRemaining = remainingMs();
  const remoteHead = await resolveRemoteHead(
    owner, repo,
    resolveRemaining != null ? { timeoutMs: Math.min(12_000, Math.max(1_000, resolveRemaining)) } : {},
  );
  if (!remoteHead.ok) {
    if (remoteHead.reason === "not-found") {
      throw new ScanError(404, "not-found", "Repository not found (or it is private). GitSecure scans public repos only.");
    }
    if (remoteHead.reason === "timeout") {
      throw new ScanError(504, "timeout", "GitHub took too long to answer. Try again.");
    }
    throw new ScanError(502, "upstream", "GitHub couldn't be reached. Try again in a bit.");
  }
  const branch = remoteHead.branch;
  const headSha = remoteHead.headSha;
  // Phase 15 (finding 1): the HEAD meta is known from here on, so a
  // later fetch timeout can still return a resume cursor. The history
  // method is optimistic "git": the git path is now bounded while it
  // runs (history.ts PACK_MAX_BYTES), and the chunked driver flips
  // the cursor to "api" if the git path fails - there is no size
  // pre-check any more, because the size used to come from the REST
  // repo-info call this scan no longer makes.
  options.onHeadMeta?.({ branch, headSha, historyMethod: "git" });
  // Whether the HEAD step is streaming the tarball (set below when
  // the whole-buffer download trips its switch). The file list comes
  // from the tarball either way; the tree API is fetched only if a
  // tarball transport fails and the per-file fallback needs a list.
  let streaming = false;
  let chosen: { path: string; size?: number }[] = [];

  // The accumulated HEAD state (see the shared-machinery note
  // above): every file is scanned into it the moment its content
  // arrives, and the post-pass runs once over it at the end.
  // Phase 24 (tarball resume): restore the accumulated state from a
  // previous timed-out head chunk when it is intact - same shape and
  // strict validator as the zip accumulator, the pinned HEAD sha
  // matches the sha just resolved, and the count the caller carries
  // agrees with the accumulator. Anything else restarts from
  // scratch: a half-written or mismatched resume is never trusted.
  let state = createHeadScanState(owner, repo, branch, headSha, false);
  let resumeSkip = 0;
  let resumePaths: string[] = [];
  if (options.resumeAccum != null && options.resumeScanned !== undefined) {
    const restored = headZipAccumToState(owner, repo, branch, headSha, options.resumeAccum);
    if (restored !== null && restored.scannedCount === options.resumeScanned) {
      state = restored;
      // The restored state was built streaming (the zip validator
      // marks it so); the whole-buffer path below clears the flag
      // when it takes over, so retention runs ungated there exactly
      // as in a one-shot whole-buffer scan.
      state.streaming = false;
      resumeSkip = restored.scannedCount;
      resumePaths = restored.scannedPaths;
    }
  }
  // Cumulative base for this attempt: 0 on a fresh scan, the
  // restored count on a resume. The local path sets below are
  // seeded from it so the streaming fallback never re-fetches a
  // file an earlier chunk already delivered, and the final file
  // list covers every scanned file, not just this attempt's.
  let resumeBase = state.scannedCount;
  const streamedPaths: string[] = [...state.scannedPaths];
  const scannedPaths = new Set<string>(state.scannedPaths);
  // Phase 24: a timeout anywhere past this point keeps the scanned
  // state instead of discarding it - the chunk driver returns it as
  // an intermediate head and the next chunk resumes from it. The
  // total is whatever file list is known at that moment (the whole
  // tree once downloaded, 0 while the streaming path is still
  // running - the total is unknown until the last entry arrives).
  const toTimeoutPartial = (): HeadTimeoutPartialError =>
    new HeadTimeoutPartialError(intermediateHeadFromState(state, chosen.length));
  const finishOrPartial = async (): Promise<HeadPartial> => {
    try {
      return await finishHeadScan(state, options);
    } catch (err) {
      if (err instanceof ScanError && err.kind === "timeout") throw toTimeoutPartial();
      throw err;
    }
  };
  // Streaming mode: the tarball's own file list, in arrival order.
  const onEntry = (path: string, content: string) => {
    scannedPaths.add(path);
    if (streaming) streamedPaths.push(path);
    scanHeadEntry(state, path, content);
    progress.filesScanned = state.scannedCount;
    emit();
  };
  // Progress counts are cumulative across resume chunks, never
  // reset: on a fresh scan the fetch counter reports download
  // progress as today, and on a resume it holds at the restored
  // count (the state count, which onEntry keeps current) until new
  // files are scanned. The streaming transports call onCount right
  // after onEntry, so the state count is current there too.
  const onCount = (n: number) => {
    progress.filesScanned = resumeBase > 0 ? state.scannedCount : n;
    emit();
  };
  // The restored count is real progress already made - show it on
  // the first progress line instead of 0 while the tarball
  // re-downloads.
  if (resumeBase > 0) {
    progress.filesScanned = resumeBase;
    emit();
  }
  // Phase 16: the whole-buffer paths parse + secret-scan the entire
  // tree in memory after the download - CPU proportional to tree
  // size, with no timeout of its own. If the loop deadline passes
  // mid-parse, stop with the timeout the chunk driver turns into a
  // resumable partial cursor, instead of running on past Vercel's
  // 60 s ceiling and returning nothing. Checked after EVERY file:
  // at 256 the check itself was cheap but a batch of huge files
  // could overrun the deadline by tens of seconds before the next
  // check, and at 16 a batch of pathological files still overran
  // by 37 s (DefinitelyTyped: one chunk answered at 81 s, past the
  // ceiling, on sixteen multi-megabyte .d.ts files). Date.now is
  // near-free, so per-file costs nothing and bounds the overrun to
  // a single file's synchronous scan - which no per-file check can
  // interrupt, so one gigantic file can still overrun on its own.
  // Phase 24: the loop also yields to the event loop every 128
  // files, so the stream pump can flush the progress lines queued
  // so far - without this the whole parse loop runs as one
  // synchronous block and every line arrives in a single burst at
  // the end (DefinitelyTyped: 573 lines in one burst at 204 s).
  const HEAD_TIMEOUT_MESSAGE =
    "The current-files download took too long, so this chunk stopped before finishing. Nothing was half-reported - run the scan again and it picks up from the start of the current-files step.";
  let parseCount = 0;
  const checkParseDeadlineAndYield = async () => {
    parseCount++;
    if (parseCount % 128 === 0) await new Promise((resolve) => setImmediate(resolve));
    if (options.deadlineMs != null && Date.now() > options.deadlineMs) {
      throw new ScanError(504, "timeout", HEAD_TIMEOUT_MESSAGE);
    }
  };

  // Phase 11: the whole-buffer tarball path returns the full file
  // set as a Map - kept so the usage search below can run over every
  // scanned file. Streaming mode never holds the full set, so it
  // stays null and usage searches the retained files instead.
  // Phase 15 (worker D): tarball first - the file list comes from
  // its entries, so the happy path makes no tree call at all. The
  // recursive-tree API is a fallback only: it supplies the file list
  // when a tarball transport fails and the per-file fallback needs
  // one. (That is the one remaining REST call in the HEAD step, and
  // it runs only on failure.)
  const fetchTree = async () => {
    try {
      const tree = await ghJson<{ tree: { path: string; type: string; size?: number }[]; truncated?: boolean }>(
        `${GH_API}/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      );
      state.treeTruncated = tree.truncated ?? false;
      return tree.tree;
    } catch (err) {
      // Phase 24: a tree fetch that times out keeps the scanned
      // state like any other head timeout, instead of discarding it.
      if (err instanceof ScanError && err.kind === "timeout") throw toTimeoutPartial();
      throw err;
    }
  };
  try {
    const tarballRemaining = remainingMs();
    // Phase 24 (resume): a retry of a streaming head chunk skips
    // the whole-buffer attempt - the switch threshold is 0, so the
    // download trips to the streaming reader on the first chunk
    // read instead of paying to download a 100 MB buffer that is
    // then thrown away. The streaming reader below skips the
    // already-scanned entries as they arrive.
    const skipBufferPhase = (options.resumeStreaming ?? false) && resumeSkip > 0;
    const full = await fetchHeadFilesViaTarball(
      owner, repo, branch, onCount,
      tarballRemaining != null ? Math.min(30_000, Math.max(500, tarballRemaining)) : 30_000,
      skipBufferPhase ? 0 : TARBALL_BUFFER_SWITCH_BYTES,
    );
    state.headCorpus = full;
    // The tarball is the complete file list - UNLIMITED, no slice,
    // no count cap.
    chosen = [...full.keys()]
      .map((path) => ({ path }))
      .sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
    progress.filesTotal = chosen.length;
    emit();
    // Phase 24 (tarball resume): the retry re-downloads the tarball
    // but skips the entries the previous chunk already scanned -
    // same tarball order (Map insertion order), so the first N keys
    // must match the recorded paths. A mismatch means the tarball
    // changed under the same HEAD sha: discard the resume and scan
    // from scratch rather than silently skipping the wrong files.
    if (resumeSkip > 0) {
      const keys = [...full.keys()];
      const mismatch = resumePaths.length !== resumeSkip || keys.slice(0, resumeSkip).some((k, i) => k !== resumePaths[i]);
      if (mismatch) {
        state = createHeadScanState(owner, repo, branch, headSha, false);
        state.headCorpus = full;
        resumeSkip = 0;
        resumePaths = [];
        resumeBase = 0;
        scannedPaths.clear();
        streamedPaths.length = 0;
        progress.filesScanned = 0;
      }
    }
    let skipped = 0;
    for (const [path, content] of full) {
      if (skipped < resumeSkip) {
        skipped++;
        continue;
      }
      onEntry(path, content);
      await checkParseDeadlineAndYield();
    }
  } catch (err) {
    // Phase 15 (worker D): a tarball TIMEOUT is not a missing
    // tarball - it propagates as the ScanError 504 the chunk driver
    // turns into a resumable partial cursor, exactly like the
    // streaming path. Only a genuinely unavailable tarball falls
    // through to the per-file fallback below.
    // Phase 24: the timeout now carries the scanned state with it
    // (HeadTimeoutPartialError), so the chunk returns the partial
    // instead of discarding everything scanned.
    if (err instanceof ScanError && err.kind === "timeout") throw toTimeoutPartial();
    // Phase 24: the trigger fired - the tarball predicts a HEAD
    // step past the safe budget. The chunk driver (allowZipBatches)
    // starts zip batches, but only when the host proves it honours
    // Range requests: the probe costs one headers-only request and
    // aborts before any body byte is read, so against codeload
    // (which answers 200 to Range) it fails closed to the streaming
    // path below, exactly as a one-shot caller behaves.
    if (err instanceof TarballShouldUseZipError) {
      if (options.allowZipBatches && (await probeZipRangeSupport(zipballUrl(owner, repo, branch)))) throw err;
    } else if (!(err instanceof TarballTooLargeForBufferError)) {
      // Tarball unavailable: the tree API (REST fallback) supplies
      // the file list and files are fetched one by one - same files,
      // just slower.
      state.tarballFallback = true;
      const allFiles = (await fetchTree()).filter((t) => t.type === "blob" && !isSkippable(t.path));
      chosen = [...allFiles].sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
      // UNLIMITED: the whole non-skipped tree, no slice, no count cap.
      progress.filesTotal = chosen.length;
      emit();
      try {
        const perFileRemaining = remainingMs();
        // Phase 24 (tarball resume): the per-file fallback has no
        // tarball order to skip by, so already-scanned files are
        // filtered out by path before fetching - nothing is fetched
        // or scanned twice. The usage corpus then falls back to the
        // retained files plus the finding files, exactly as in the
        // streaming and zip paths (the whole-buffer path is the only
        // one that holds the full corpus).
        const toFetch = resumeSkip > 0 ? chosen.filter((c) => !scannedPaths.has(c.path)) : chosen;
        const full = await fetchHeadFiles(
          owner, repo, branch, toFetch, onCount,
          perFileRemaining != null ? { budgetMs: Math.max(500, perFileRemaining) } : undefined,
        );
        if (resumeSkip === 0) state.headCorpus = full;
        for (const [path, content] of full) {
          onEntry(path, content);
          await checkParseDeadlineAndYield();
        }
      } catch (perFileErr) {
        // Phase 24: a per-file fetch or parse timeout keeps the
        // scanned state like any other head timeout.
        if (perFileErr instanceof ScanError && perFileErr.kind === "timeout") throw toTimeoutPartial();
        throw perFileErr;
      }
      progress.filesScanned = state.scannedCount;
      progress.step = "history";
      emit();
      state.chosen = chosen;
      return finishOrPartial();
    }
    // Past the buffer switch (or the trigger, with Range
    // unsupported): stream the same tarball instead of buffering
    // it - same files, bounded memory.
    streaming = true;
    state.streaming = true;
    try {
      const streamRemaining = remainingMs();
      await streamHeadFilesViaTarball(owner, repo, branch, onEntry, {
        onCount,
        budgetMs: streamRemaining != null ? Math.max(500, streamRemaining) : 50_000,
        // Phase 24 (tarball resume): skip the entries the previous
        // chunk already scanned (header parsing only - no string
        // built, no secret scan) and verify their paths against the
        // recorded order as they pass.
        ...(resumeSkip > 0 ? { skipEntries: resumeSkip, skipPaths: resumePaths } : {}),
      });
    } catch (streamErr) {
      if (streamErr instanceof TarballResumeMismatchError && resumeSkip > 0) {
        // The tarball's entry order changed for the same HEAD sha,
        // so the skip is untrustworthy: restart the whole HEAD scan
        // from scratch, once, with no resume state. The retry cannot
        // hit this branch again (its resumeSkip is 0).
        return scanHead(owner, repo, { ...options, resumeAccum: null, resumeScanned: undefined });
      }
      // Phase 24: a stream timeout keeps the scanned state like any
      // other head timeout, instead of discarding it.
      if (streamErr instanceof ScanError && streamErr.kind === "timeout") throw toTimeoutPartial();
      state.tarballFallback = true;
      // Per-file fallback needs a file list: fetch the tree now,
      // and skip the files the tarball already delivered so
      // nothing is scanned twice.
      const remaining = (await fetchTree())
        .filter((t) => t.type === "blob" && !isSkippable(t.path) && !scannedPaths.has(t.path))
        .sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
      const perFileRemaining = remainingMs();
      try {
        await streamHeadFilesPerFile(owner, repo, branch, remaining, onEntry, {
          onCount,
          budgetMs: perFileRemaining != null ? Math.max(500, perFileRemaining) : 50_000,
        });
      } catch (perFileErr) {
        if (perFileErr instanceof ScanError && perFileErr.kind === "timeout") throw toTimeoutPartial();
        throw perFileErr;
      }
    }
    // The tarball is the complete file list in streaming mode - the
    // tree is never consulted, so it cannot truncate the count.
    chosen = streamedPaths
      .map((path) => ({ path }))
      .sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
    progress.filesTotal = chosen.length;
  }
  progress.filesScanned = state.scannedCount;
  progress.step = "history";
  emit();
  state.chosen = chosen;
  return finishOrPartial();
}


export interface AssembleHistoryInput {
  findings: SecretFinding[];
  commitsScanned: number;
  ok: boolean;
  method: "clone" | "api" | "git";
  /** Final limits note for the history step (rate-limit stop, guard
   *  trip, size-gate reason, or the patch-fallback sentence). */
  note: string | null;
  /** Milliseconds the history step took (only shown when it failed). */
  historyMs?: number;
}

/** Assemble (Phase 9): the last chunk. Merges the HEAD partial with
 *  the accumulated history findings, runs the dependency flaw check,
 *  and produces the finished FullReport. Idempotent: calling it twice
 *  with the same inputs produces the same report, so a client whose
 *  assemble call is interrupted simply calls it again with the same
 *  cursor and accumulated findings. */
export async function assembleReport(
  head: HeadPartial,
  history: AssembleHistoryInput,
  options: ScanOptions = {},
): Promise<FullReport> {
  const progress: ScanProgress = emptyProgress();
  progress.step = "dependencies";
  progress.filesScanned = head.filesScanned;
  progress.filesTotal = head.filesTotal;
  progress.commitsScanned = history.commitsScanned;
  const emit = () => options.onProgress?.({ ...progress });

  let dedupedSecrets = dedupeSecrets([...head.secrets, ...history.findings]);
  // Phase 10: every finding in the finished report carries a triage
  // annotation - history findings triaged at creation already have
  // one; anything that arrived without one (an older client/cursor)
  // gets a path+detector-only annotation here, never a missing one.
  ensureTriage(dedupedSecrets);
  // Phase 22b allowlist (history): HEAD findings were already
  // suppressed in scanHead, so what is left to suppress here are
  // history findings. Digest and pattern entries cannot match them -
  // the raw value is only available while the file content is in
  // hand, and the history walk is done - so only rule+path entries
  // apply, plus the tip-commit extension (a digest/pattern-suppressed
  // value re-appearing as a finding from the HEAD commit itself).
  // Suppression happens BEFORE computeScore below, so a suppressed
  // finding deducts nothing. A HEAD partial from an older client has
  // no allowlist state; that reads as "no allowlist file".
  const allowlistState = head.allowlist ?? emptyAllowlistState();
  let allowlistReport = toAllowlistReport(allowlistState);
  if (allowlistState.present) {
    const pathApplied = applyPathEntries(dedupedSecrets, allowlistState.entries);
    const tipApplied = applyTipCommitSuppression(pathApplied.kept, head.headSha, allowlistState.headSuppressed ?? []);
    dedupedSecrets = tipApplied.kept;
    const merged = allowlistState.entries.map((e) => ({ ...e }));
    pathApplied.countsByEntry.forEach((n, i) => {
      merged[i].suppressed += n;
    });
    tipApplied.countsByEntry.forEach((n, i) => {
      merged[i].suppressed += n;
    });
    allowlistReport = toAllowlistReport({ ...allowlistState, entries: merged });
  }
  const { vulnerabilities, unavailable: osvUnavailable, detailCapped, depsChecked, depsQueryable } = await checkDependencies(head.dependencies, {
    queryBudgetMs: options.osv?.queryBudgetMs ?? null,
    detailBudgetMs: options.osv?.detailBudgetMs ?? null,
    // Phase 16: the loop deadline, so an in-flight OSV query does
    // not run its full 15 s past it (see osv.ts).
    deadlineMs: options.deadlineMs,
    onProgress: (p) => {
      progress.depsChecked = p.depsChecked;
      progress.depsTotal = p.depsTotal;
      progress.advisoriesDetailed = p.advisoriesDetailed;
      progress.advisoriesTotal = p.advisoriesTotal;
      emit();
    },
  });
  progress.advisoriesDetailed = vulnerabilities.length - detailCapped;
  progress.advisoriesTotal = vulnerabilities.length;
  progress.depsChecked = depsChecked;
  progress.depsTotal = depsQueryable;
  progress.step = "done";
  emit();

  const posture: PostureIssue[] = [...head.posture];
  if (osvUnavailable) {
    posture.push({ id: "osv-unavailable", title: "Dependency check unavailable", severity: "info", detail: "The public flaw database (OSV.dev) could not be reached, so dependency vulnerabilities could not be checked in this scan.", fix: "Re-run the scan later." });
  }

  const scoreDetail = computeScore({ secrets: dedupedSecrets, vulnerabilities, posture, unpinnedCount: head.unpinnedCount });
  const { score, grade } = scoreDetail;
  const limits = buildLimits({
    filesScanned: head.filesScanned,
    filesTotal: head.filesTotal,
    historyOk: history.ok,
    historyMethod: history.method,
    historyCommitsScanned: history.commitsScanned,
    historyMs: history.historyMs ?? 0,
    historyNote: history.note,
    depsChecked,
    depsQueryable,
    depsTotal: head.dependencies.length,
    advisoriesTotal: vulnerabilities.length,
    detailCapped,
    treeTruncated: head.treeTruncated,
    tarballFallback: head.tarballFallback,
    // Phase 11: the line appears only when a history finding
    // actually carries HEAD-only usage.
    historyUsageFromHead: dedupedSecrets.some((s) => s.usage?.historyOnly === true),
  });
  if (head.retainedIncomplete) {
    limits.push("Some config files could not be kept in memory during the current-files download, so framework detection may be incomplete - every file was still checked for leaked secrets.");
  }
  const allowlistLine = allowlistLimitsLine(allowlistReport);
  if (allowlistLine) limits.push(allowlistLine);
  if (!history.ok) {
    limits.push(`History incomplete: ${history.commitsScanned} newest commit${history.commitsScanned === 1 ? "" : "s"} checked - older commits were not checked in this report.`);
  }

  // Phase 4: every caller gets the full report - the repo is public, so
  // the detail is information already public in the repo. Secrets are
  // still redacted fragments only (see secrets.ts / redact.ts).
  // Phase 5: the full report lists EVERYTHING - all secrets, all
  // dependencies, all advisories. No slice, no cap.
  const full: FullReport = {
    kind: "full",
    repo: head.repo,
    owner: head.owner,
    branch: head.branch,
    commit: head.headSha,
    score,
    grade,
    scoreDetail,
    counts: {
      secrets: dedupedSecrets.length,
      // Phase 10: the honest split - likely-test findings are still
      // counted in `secrets`; Phase 12: they deduct nothing from the
      // score (uncertain deduct half, genuine / untriaged deduct full)
      // - see scoreDetail for the exact breakdown.
      testKeySecrets: dedupedSecrets.filter((s) => s.triage?.verdict === "likely-test-key").length,
      vulnerabilities: vulnerabilities.length,
      frameworks: head.frameworks.length,
      dependencies: head.dependencies.length,
      postureIssues: posture.length,
      filesScanned: head.filesScanned,
      historyCommitsScanned: history.commitsScanned,
    },
    summary: plainSummary({ secrets: dedupedSecrets.length, vulnerabilities: vulnerabilities.length, postureIssues: posture.length, frameworks: head.frameworks.length, secretsByVerdict: { genuine: dedupedSecrets.filter((s) => s.triage?.verdict === "likely-genuine-leak" || !s.triage).length, uncertain: dedupedSecrets.filter((s) => s.triage?.verdict === "uncertain").length, test: dedupedSecrets.filter((s) => s.triage?.verdict === "likely-test-key").length } }),
    scannedAt: new Date().toISOString(),
    historyDepth: HISTORY_DEPTH,
    limits,
    secrets: dedupedSecrets,
    frameworks: head.frameworks,
    dependencies: head.dependencies,
    vulnerabilities,
    posture,
    allowlist: allowlistReport,
  };
  return full;
}

/** Last-resort history fallback (unchanged from Phase 8): when every
 *  history path fails, scan API patches of the most recent commits.
 *  One bad commit never fails the scan. */
export async function scanHistoryPatchFallback(
  owner: string,
  repo: string,
  branch: string,
  count: number,
): Promise<{ findings: SecretFinding[]; commitsScanned: number }> {
  const commits = await ghJson<{ sha: string; commit: { message: string } }[]>(
    `${GH_API}/repos/${owner}/${repo}/commits?per_page=50&sha=${encodeURIComponent(branch)}`,
  ).catch(() => []);
  const findings: SecretFinding[] = [];
  let scanned = 0;
  for (const commit of commits.slice(0, count)) {
    try {
      const detail = await ghJson<{ files?: { filename: string; patch?: string }[] }>(`${GH_API}/repos/${owner}/${repo}/commits/${commit.sha}`);
      scanned++;
      for (const f of detail.files ?? []) {
        if (!f.patch || isSkippable(f.filename)) continue;
        // Patches are diffs: scan added lines only (lines starting with +).
        const added = f.patch.split("\n").filter((l) => l.startsWith("+") && !l.startsWith("+++")).map((l) => l.slice(1)).join("\n");
        // Phase 10: triage the finding from the added lines (path,
        // filename, and nearby-line signals; a PEM block added by the
        // commit is fully present in them).
        const addedFindings = scanTextForSecrets({ path: f.filename, content: added, commit: commit.sha.slice(0, 7) });
        triageFindings(addedFindings, () => ({ content: added }));
        findings.push(...addedFindings);
      }
    } catch {
      // One bad commit must not fail the whole scan.
    }
  }
  return { findings, commitsScanned: scanned };
}

export async function scanRepo(owner: string, repo: string, options: ScanOptions = {}): Promise<FullReport> {
  validateOwnerRepo(owner, repo);
  const progress: ScanProgress = emptyProgress();
  const emit = () => options.onProgress?.({ ...progress });

  // HEAD first (chunk 1), then history, then assemble. Sequential now
  // (Phase 8 ran history concurrently with the HEAD fetch); the chunked
  // driver is the source of truth for ordering, and scanRepo is just
  // its in-process form. Same inputs, same report.
  const head = await scanHead(owner, repo, {
    ...options,
    onProgress: (p) => {
      progress.filesScanned = p.filesScanned;
      progress.filesTotal = p.filesTotal;
      progress.step = p.step;
      emit();
    },
  });
  progress.step = "history";
  emit();

  const historyCount = options.historyCommits ?? HISTORY_COMMITS;
  const historyStarted = Date.now();
  // Phase 8.1: history must never kill the scan - if the orchestrator
  // itself throws (it should not: it catches per path), degrade to the
  // patch fallback below instead of 500ing the whole report.
  let history: HistoryScanResult;
  try {
    history = await scanHistory({
      owner, repo, branch: head.branch,
      onProgress: (n) => {
        progress.commitsScanned = n;
        emit();
      },
    });
  } catch (e) {
    history = {
      ok: false, findings: [], commitsScanned: 0, patchBytes: 0,
      truncated: false, timedOut: false,
      note: `History scan failed (${e instanceof Error ? e.message : "unknown error"}).`,
      ms: 0, method: "git", cachedCommits: 0, commitsFetched: 0,
      restCalls: 0, gitRequests: 0,
    };
  }
  let historyFindings = history.findings;
  let historyScanned = history.commitsScanned;
  let historyOk = history.ok;
  let historyNote: string | null = history.note ?? null;
  if (!history.ok) {
    historyNote = `${history.note ?? "Full-history scan unavailable."} Used API patches of the ${historyCount} most recent commits instead.`;
    const fallback = await scanHistoryPatchFallback(owner, repo, head.branch, historyCount);
    historyFindings = fallback.findings;
    historyScanned = fallback.commitsScanned;
  }
  progress.commitsScanned = historyScanned;
  progress.step = "dependencies";
  emit();

  return assembleReport(
    head,
    { findings: historyFindings, commitsScanned: historyScanned, ok: historyOk, method: history.method, note: historyNote, historyMs: Date.now() - historyStarted },
    {
      ...options,
      onProgress: (p) => {
        progress.depsChecked = p.depsChecked;
        progress.depsTotal = p.depsTotal;
        progress.advisoriesDetailed = p.advisoriesDetailed;
        progress.advisoriesTotal = p.advisoriesTotal;
        progress.step = p.step;
        emit();
      },
    },
  );
}
