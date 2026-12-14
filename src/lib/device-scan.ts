// Phase 26: opt-in device scan, HEAD half. Runs in a Web Worker in
// the visitor's browser (see src/workers/device-scan.worker.ts) and
// is also directly testable with a stub fetch.
//
// Transport: the GitHub API only. api.github.com allows browser
// calls (its CORS policy allows any origin); tarball downloads do not
// (codeload is CORS-blocked for browsers), so files arrive one blob
// request at a time under the visitor's own GitHub quota:
// 60 requests/hour unauthenticated, 5,000 with the visitor's
// optional token. The quota math is done up front from the tree
// listing and the real rate-limit headers, and a repo that does not
// fit stops cleanly with a quota result so the UI can offer the
// server scan or a token. A partial scan is never presented as
// complete.
//
// Rules: the exact shared core (head-core.ts). This module only
// fetches bytes and feeds scanHeadEntry in priority order, holds
// the full corpus for usage parity with the whole-buffer server
// path, and runs finishHeadScan with a GitHub-API previous-lockfile
// reader. History stays on the server (hybrid ruling); the join
// (assembleOnDevice) runs the same assembleReport the server runs,
// with OSV queried directly from the browser.
//
// Token: when present it is sent only as Authorization on
// api.github.com requests from this browser (githubHeaders below is
// the one place that header is built). It never goes to
// GitSecure's server. See device-token.ts for the handling rules.

import {
  assembleReport,
  createHeadScanState,
  finishHeadScan,
  priority,
  scanHeadEntry,
  type AssembleHistoryInput,
  type CoreScanOptions,
} from "./head-core";
import { isSkippablePath } from "./paths";
import { emptyProgress, type ScanProgress } from "./progress";
import type { FullReport, HeadPartial } from "./types";

const GH_API = "https://api.github.com";
/** Known-empty previous lockfile, same sentinel the server uses:
 *  HEAD is the root commit or the parent has no package-lock.json,
 *  so every install-script package in HEAD is new. */
const EMPTY_PREV_LOCKFILE_JSON = '{"lockfileVersion":3,"packages":{}}';
/** Device memory bound: total bytes of scannable files held at once.
 *  Past this the honest answer is the server scan (streaming), not
 *  a tab crash. Matches the server retained-bytes budget scale. */
export const DEVICE_MAX_TOTAL_BYTES = 100_000_000;
const BLOB_POOL = 6;

export interface DeviceFetchResponse {
  status: number;
  headers: { get(name: string): string | null };
  json(): Promise<unknown>;
  text(): Promise<string>;
}
export type DeviceFetch = (
  url: string,
  init?: { headers?: Record<string, string> },
) => Promise<DeviceFetchResponse>;

const defaultFetch: DeviceFetch = (url, init) => fetch(url, { ...init, cache: "no-store" });

/** The one place the visitor token becomes a header. Only ever
 *  called for api.github.com URLs in this module. */
export function githubHeaders(token: string | null): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/vnd.github+json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

export type DeviceScanErrorKind = "not-found" | "private" | "rate-limit" | "timeout" | "upstream" | "head-moved";

export class DeviceScanError extends Error {
  readonly kind: DeviceScanErrorKind;
  readonly resetAtMs?: number;
  constructor(kind: DeviceScanErrorKind, message: string, opts?: { resetAtMs?: number }) {
    super(message);
    this.kind = kind;
    if (opts?.resetAtMs !== undefined) this.resetAtMs = opts.resetAtMs;
  }
}

export type DeviceHeadResult =
  | {
      status: "done";
      head: HeadPartial;
      branch: string;
      headSha: string;
      requestsUsed: number;
      rateRemaining: number | null;
    }
  | {
      status: "quota";
      branch: string;
      headSha: string;
      filesTotal: number;
      requestsNeeded: number;
      rateRemaining: number | null;
      rateResetAtMs: number | null;
      hasToken: boolean;
    }
  | {
      status: "too-big";
      branch: string;
      headSha: string;
      reason: "tree-truncated" | "bytes";
      filesTotal: number;
      totalBytes: number;
    };

export interface DeviceHeadOptions {
  token?: string | null;
  fetchFn?: DeviceFetch;
  onProgress?: (p: ScanProgress) => void;
  /** Test seam for the registry post-passes, same as the server. */
  fetchRegistry?: CoreScanOptions["fetchRegistry"];
}

interface RateState {
  remaining: number | null;
  resetAtMs: number | null;
  used: number;
}

function readRate(res: DeviceFetchResponse, rate: RateState): void {
  const remaining = res.headers.get("x-ratelimit-remaining");
  if (remaining !== null && remaining !== "") {
    const n = Number(remaining);
    if (Number.isFinite(n)) rate.remaining = n;
  }
  const reset = res.headers.get("x-ratelimit-reset");
  if (reset !== null && reset !== "") {
    const n = Number(reset);
    if (Number.isFinite(n) && n > 0) rate.resetAtMs = n * 1000;
  }
}

async function ghJson<T>(
  fetchFn: DeviceFetch,
  token: string | null,
  rate: RateState,
  url: string,
  raw = false,
): Promise<T> {
  let res: DeviceFetchResponse;
  try {
    const headers = githubHeaders(token);
    if (raw) headers.Accept = "application/vnd.github.raw+json";
    res = await fetchFn(url, { headers });
  } catch {
    throw new DeviceScanError("upstream", "GitHub could not be reached from your browser. Check your connection and try again.");
  }
  rate.used++;
  readRate(res, rate);
  if (res.status === 404) {
    throw new DeviceScanError("not-found", "Repository not found (or it is private). GitSecure scans public repos only.");
  }
  if (res.status === 401) {
    throw new DeviceScanError(
      "upstream",
      "GitHub rejected the token saved for this tab. Remove it and try again, or paste a fresh read-only token.",
    );
  }
  if (res.status === 429 || (res.status === 403 && rate.remaining === 0)) {
    throw new DeviceScanError("rate-limit", "GitHub's request limit for your connection was hit.", {
      resetAtMs: rate.resetAtMs ?? undefined,
    });
  }
  if (res.status === 403) {
    throw new DeviceScanError("upstream", "GitHub refused the request (403). The repo may be blocked or temporarily unavailable. Try again later.");
  }
  if (res.status < 200 || res.status >= 300) {
    throw new DeviceScanError("upstream", `GitHub answered with an unexpected error (${res.status}). Try again in a bit.`);
  }
  return (raw ? await res.text() : await res.json()) as T;
}

function base64ToText(b64: string): string {
  const clean = b64.replace(/\s/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  // Lossy UTF-8, matching the server tarball path (Buffer.toString):
  // invalid sequences become U+FFFD and the file is still scanned.
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

/** Previous package-lock.json via the GitHub API, mirroring the
 *  server reader's contract: known-empty JSON when HEAD is the root
 *  commit or the parent has no lockfile, null on any failure (the
 *  install-script rule then stays dormant, never noisy). */
async function fetchPrevLockViaApi(
  fetchFn: DeviceFetch,
  token: string | null,
  rate: RateState,
  owner: string,
  repo: string,
  headSha: string,
): Promise<string | null> {
  try {
    const commit = await ghJson<{ parents?: { sha: string }[] }>(
      fetchFn, token, rate, `${GH_API}/repos/${owner}/${repo}/commits/${headSha}`,
    );
    const parent = commit.parents?.[0]?.sha;
    if (!parent) return EMPTY_PREV_LOCKFILE_JSON;
    try {
      return await ghJson<string>(
        fetchFn, token, rate,
        `${GH_API}/repos/${owner}/${repo}/contents/package-lock.json?ref=${parent}`,
        true,
      );
    } catch (err) {
      if (err instanceof DeviceScanError && err.kind === "not-found") return EMPTY_PREV_LOCKFILE_JSON;
      return null;
    }
  } catch {
    return null;
  }
}

/** Scan HEAD on the device. Resolves branch and HEAD sha, lists the
 *  tree at that exact sha, checks quota and size honestly, then
 *  fetches and scans every non-skippable file with the shared core. */
export async function scanHeadOnDevice(
  owner: string,
  repo: string,
  options: DeviceHeadOptions = {},
): Promise<DeviceHeadResult> {
  const fetchFn = options.fetchFn ?? defaultFetch;
  const token = options.token ?? null;
  const rate: RateState = { remaining: null, resetAtMs: null, used: 0 };
  const progress = emptyProgress();
  const emit = () => options.onProgress?.({ ...progress });

  const repoInfo = await ghJson<{ default_branch?: string; private?: boolean }>(
    fetchFn, token, rate, `${GH_API}/repos/${owner}/${repo}`,
  );
  if (repoInfo.private) {
    // A token can see private repos. GitSecure scans public repos
    // only, on either side, so refuse before reading anything.
    throw new DeviceScanError("private", "That repository is private. GitSecure scans public repos only.");
  }
  const branch = repoInfo.default_branch;
  if (!branch) throw new DeviceScanError("upstream", "GitHub did not name a default branch for that repo. Try again in a bit.");

  const branchInfo = await ghJson<{ commit?: { sha?: string } }>(
    fetchFn, token, rate, `${GH_API}/repos/${owner}/${repo}/branches/${encodeURIComponent(branch)}`,
  );
  const headSha = branchInfo.commit?.sha;
  if (!headSha || !/^[0-9a-f]{40}$/.test(headSha)) {
    throw new DeviceScanError("upstream", "GitHub did not return a HEAD commit for that repo. Try again in a bit.");
  }

  const tree = await ghJson<{
    tree?: { path: string; type: string; sha: string; size?: number }[];
    truncated?: boolean;
  }>(fetchFn, token, rate, `${GH_API}/repos/${owner}/${repo}/git/trees/${headSha}?recursive=1`);
  const entries = (tree.tree ?? []).filter((t) => t.type === "blob" && !isSkippablePath(t.path));
  const totalBytes = entries.reduce((sum, t) => sum + (t.size ?? 0), 0);
  progress.filesTotal = entries.length;
  emit();

  if (tree.truncated) {
    return { status: "too-big", branch, headSha, reason: "tree-truncated", filesTotal: entries.length, totalBytes };
  }
  if (totalBytes > DEVICE_MAX_TOTAL_BYTES) {
    return { status: "too-big", branch, headSha, reason: "bytes", filesTotal: entries.length, totalBytes };
  }

  // Quota honesty, up front: one blob request per file, plus up to
  // two for the previous-lockfile read. Compare against the real
  // remaining count GitHub just reported, never an assumed limit.
  const requestsNeeded = entries.length + 2;
  if (rate.remaining !== null && requestsNeeded > rate.remaining) {
    return {
      status: "quota",
      branch,
      headSha,
      filesTotal: entries.length,
      requestsNeeded,
      rateRemaining: rate.remaining,
      rateResetAtMs: rate.resetAtMs,
      hasToken: token !== null,
    };
  }

  const chosen = [...entries].sort(
    (a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path),
  );
  const state = createHeadScanState(owner, repo, branch, headSha, false);
  state.chosen = chosen.map((t) => ({ path: t.path, size: t.size }));
  const corpus = new Map<string, string>();
  state.headCorpus = corpus;

  let next = 0;
  let scanned = 0;
  const workers = Array.from({ length: Math.min(BLOB_POOL, chosen.length) }, async () => {
    for (;;) {
      const i = next++;
      if (i >= chosen.length) return;
      const entry = chosen[i];
      const blob = await ghJson<{ content?: string; encoding?: string }>(
        fetchFn, token, rate, `${GH_API}/repos/${owner}/${repo}/git/blobs/${entry.sha}`,
      );
      const content = blob.encoding === "base64" && typeof blob.content === "string"
        ? base64ToText(blob.content)
        : "";
      corpus.set(entry.path, content);
      scanHeadEntry(state, entry.path, content);
      scanned++;
      progress.filesScanned = scanned;
      if (scanned % 10 === 0 || scanned === chosen.length) emit();
    }
  });
  await Promise.all(workers);
  progress.filesScanned = scanned;
  progress.step = "history";
  emit();

  const head = await finishHeadScan(state, {
    fetchRegistry: options.fetchRegistry,
    fetchPrevLock: (o, r, _branch, sha) => fetchPrevLockViaApi(fetchFn, token, rate, o, r, sha),
  });
  return { status: "done", head, branch, headSha, requestsUsed: rate.used, rateRemaining: rate.remaining };
}

/** Join a device HEAD partial with server history findings into the
 *  finished report, running the same assembleReport as the server
 *  (OSV queried directly from the browser). The report is labeled
 *  scanMode "device" and is never sent to GitSecure's server. */
export async function assembleOnDevice(
  head: HeadPartial,
  history: AssembleHistoryInput,
  options: CoreScanOptions = {},
): Promise<FullReport> {
  const report = await assembleReport(head, history, options);
  report.scanMode = "device";
  return report;
}
