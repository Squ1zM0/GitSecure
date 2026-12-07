// Start-scan endpoint (Phase 16) - POST /api/scan/start { owner, repo }
//
// The report page renders its progress shell immediately now, so the
// browser needs a way to run the FIRST chunk (the HEAD chunk): the
// chunk endpoint only continues a scan from a cursor. This route runs
// exactly one chunk from a fresh scan and returns the same partial
// shape POST /api/scan/chunk returns, so the client driver treats its
// response as the first chunk response and keeps driving from the
// cursor it carries. Backward-compatible addition: no existing route
// changes, no scan behaviour changes - advanceScan with a null cursor
// is what the chunk route's callers already rely on per chunk.
//
// Phase 24 (Option A): the HEAD chunk answers as newline-delimited
// JSON instead of one JSON body (see ../stream.ts) - each throttled
// progress event becomes one line and the final line carries the
// full AdvanceResult in exactly today's shape, so the file count
// climbs live instead of sitting at 0 for the whole chunk. Errors
// thrown before streaming starts answer as today's JSON error with
// the same status and kind.
import { NextResponse } from "next/server";
import { advanceScan, HEAD_ATTEMPT_DEADLINE_MS, lookupCachedReportForScan } from "@/lib/chunks";
import { checkNewScan, clientIp, newScanRateLimitMessage } from "@/lib/scan-rate-limit";
import { ScanError } from "@/lib/scan";
import { scanErrorResponse, streamChunk } from "../stream";

export const maxDuration = 60;

export async function POST(req: Request) {
  let body: { owner?: unknown; repo?: unknown };
  try {
    body = (await req.json()) as { owner?: unknown; repo?: unknown };
  } catch {
    return NextResponse.json(
      { error: "That request wasn't valid JSON. Send { owner, repo } to start a scan.", kind: "bad-format" },
      { status: 400 },
    );
  }
  const { owner, repo } = body;
  if (typeof owner !== "string" || typeof repo !== "string" || !owner || !repo) {
    return NextResponse.json(
      { error: "Send { owner, repo } to start a scan.", kind: "bad-format" },
      { status: 400 },
    );
  }
  try {
    // CPU fix: the page driver starts every fresh scan here, so
    // this route checks the finished-report cache first - a repeat
    // scan of an unchanged HEAD answers as a finished `done` result
    // line (the driver already handles `status: "done"` from the
    // start route: it saves the report and shows it immediately),
    // with no scan and no rate-limit charge. Only a cache miss
    // charges the new-scan budget, and only then does the HEAD
    // chunk run.
    const cached = await lookupCachedReportForScan(owner, repo);
    if (cached) {
      return await streamChunk(async () => ({ status: "done", report: cached }));
    }
    const ip = clientIp(req);
    const decision = checkNewScan(ip, `${owner}/${repo}`);
    if (!decision.allowed) {
      throw new ScanError(429, "rate-limit", newScanRateLimitMessage(decision.retryAfterSeconds), {
        resetAtMs: Date.now() + decision.retryAfterSeconds * 1000,
      });
    }
    // Phase 24: a real deadline from the request start, so this head
    // attempt ends with a partial + cursor well under Vercel's 60 s
    // ceiling instead of running until the function is killed
    // mid-stream (see HEAD_ATTEMPT_DEADLINE_MS for the arithmetic).
    // The deadline bounds the attempt, never the scan: the scan
    // continues across chunks from the cursor.
    return await streamChunk((onProgress) =>
      advanceScan({ owner, repo, cursor: null, onProgress, deadlineMs: Date.now() + HEAD_ATTEMPT_DEADLINE_MS }),
    );
  } catch (err) {
    return scanErrorResponse(err);
  }
}
