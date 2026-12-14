// History-only endpoint (Phase 26) - POST /api/scan/history
//
// The server half of the opt-in device scan. The visitor's browser
// scans HEAD itself (device-scan.ts) and joins the report locally;
// this endpoint runs ONLY the history stage, one chunk per call,
// using the same chunk driver as a full server scan:
//
//   First call:  { owner, repo, branch, headSha }
//   Later calls: { owner, repo, cursor }
//
// Response (both):
//   { status: "partial" | "history-done", cursor, chunkFindings,
//     historyScanned, historyComplete, historyStopped, historyMethod,
//     historyOk, note, progress }
//
// "history-done" means the next cursor stage is assemble; this
// endpoint never assembles and never receives the device HEAD
// partial or its findings, so local findings stay on the device
// and a device report can never enter the finished-report cache.
// The caller accumulates chunkFindings and assembles locally.
//
// Rate limits mirror the full scan: the first call charges the
// new-scan budget (history is the expensive server half that
// remains), later calls charge the chunk budget. The pinned
// headSha is verified against the live tip on the first call, so
// device HEAD findings and server history always describe the
// same commit.
import { NextResponse } from "next/server";
import { advanceScan } from "@/lib/chunks";
import { decodeCursor, encodeCursor, initialHistoryCursor } from "@/lib/cursor";
import { fetchHeadSha, ScanError, validateOwnerRepo } from "@/lib/scan";
import {
  checkChunk,
  checkNewScan,
  chunkRateLimitMessage,
  clientIp,
  newScanRateLimitMessage,
} from "@/lib/scan-rate-limit";
import { scanErrorResponse } from "../stream";

export const maxDuration = 60;

export async function POST(req: Request) {
  let body: { owner?: unknown; repo?: unknown; branch?: unknown; headSha?: unknown; cursor?: unknown };
  try {
    body = (await req.json()) as typeof body;
  } catch {
    return NextResponse.json(
      { error: "That request wasn't valid JSON. Send { owner, repo, branch, headSha } to start a history scan.", kind: "bad-format" },
      { status: 400 },
    );
  }
  const { owner, repo } = body;
  if (typeof owner !== "string" || typeof repo !== "string" || !owner || !repo) {
    return NextResponse.json(
      { error: "Send { owner, repo, branch, headSha } to start a history scan.", kind: "bad-format" },
      { status: 400 },
    );
  }
  try {
    validateOwnerRepo(owner, repo);
    let cursor: string;
    if (typeof body.cursor === "string" && body.cursor) {
      const decision = checkChunk(clientIp(req));
      if (!decision.allowed) {
        throw new ScanError(429, "rate-limit", chunkRateLimitMessage(decision.retryAfterSeconds), {
          resetAtMs: Date.now() + decision.retryAfterSeconds * 1000,
        });
      }
      const decoded = decodeCursor(body.cursor, owner, repo);
      if (decoded.stage === "head") {
        return NextResponse.json(
          { error: "That cursor is for the current-files step, not history. Start the history scan with { owner, repo, branch, headSha }.", kind: "bad-format" },
          { status: 400 },
        );
      }
      if (decoded.stage === "assemble") {
        // History already finished; answer from the cursor alone.
        return NextResponse.json({
          status: "history-done",
          cursor: body.cursor,
          chunkFindings: [],
          historyScanned: decoded.histScanned,
          historyComplete: decoded.histDone,
          historyStopped: decoded.histStop,
          historyMethod: decoded.historyMethod,
          historyOk: decoded.histDone && decoded.histStop === null,
          note: decoded.histNote,
          progress: null,
        });
      }
      cursor = body.cursor;
    } else {
      const { branch, headSha } = body;
      if (
        typeof branch !== "string" || !branch || branch.length > 255 ||
        typeof headSha !== "string" || !/^[0-9a-f]{40}$/.test(headSha)
      ) {
        return NextResponse.json(
          { error: "Send { owner, repo, branch, headSha } to start a history scan. headSha must be the full 40-character commit the device scanned.", kind: "bad-format" },
          { status: 400 },
        );
      }
      const decision = checkNewScan(clientIp(req), `${owner}/${repo}`);
      if (!decision.allowed) {
        throw new ScanError(429, "rate-limit", newScanRateLimitMessage(decision.retryAfterSeconds), {
          resetAtMs: Date.now() + decision.retryAfterSeconds * 1000,
        });
      }
      const tip = await fetchHeadSha(owner, repo, branch);
      if (tip !== headSha) {
        throw new ScanError(
          409,
          "head-moved",
          "That repo changed while it was being scanned, so the on-device results no longer match its history. Starting a fresh scan instead.",
        );
      }
      cursor = encodeCursor(initialHistoryCursor({ owner, repo, branch, headSha, historyMethod: "git" }));
    }

    const result = await advanceScan({ owner, repo, cursor, head: null, historyFindings: [] });
    if (result.status === "done") {
      // Unreachable by construction (history cursors never assemble
      // in one chunk), but never leak an assembled report from here.
      return NextResponse.json(
        { error: "That history scan finished unexpectedly. Start the scan again.", kind: "upstream" },
        { status: 502 },
      );
    }
    const next = decodeCursor(result.cursor, owner, repo);
    return NextResponse.json({
      status: next.stage === "assemble" ? "history-done" : "partial",
      cursor: result.cursor,
      chunkFindings: result.chunkFindings,
      historyScanned: result.partial.historyScanned,
      historyComplete: result.partial.historyComplete,
      historyStopped: result.partial.historyStopped,
      historyMethod: next.historyMethod,
      historyOk: next.histDone && next.histStop === null,
      note: result.note,
      progress: result.progress,
    });
  } catch (err) {
    return scanErrorResponse(err);
  }
}
