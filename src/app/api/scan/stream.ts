// Streaming HEAD chunks (Phase 24, Option A) - the shared wrapper
// for POST /api/scan/start and the head-stage branch of
// POST /api/scan/chunk.
//
// A HEAD chunk answers as newline-delimited JSON instead of one JSON
// body: each throttled onProgress event from advanceScan becomes one
// {"type":"progress","progress":{...}} line, and the final line is
// {"type":"result","result":{...}} carrying the full AdvanceResult in
// exactly the shape the plain-JSON routes return today
// (status/cursor/partial/chunkFindings/progress/note, or status
// done/report). History and assemble chunks stay plain JSON.
//
// The first queued item is awaited before answering: an error thrown
// before streaming starts (missing repo, rate limit, bad cursor) is
// today's JSON error with the same status and kind, not a 200
// stream. An error after the first line is already out ends the
// stream without a result line, which the client reads as a network
// failure and retries from the cursor, same as a dropped chunk
// response today.
import { NextResponse } from "next/server";
import type { AdvanceResult } from "@/lib/chunks";
import type { ScanProgress } from "@/lib/progress";
import { ScanError } from "@/lib/scan";

/** One progress line per ~250 files or ~500 ms, whichever comes first. */
export const PROGRESS_FILES_DELTA = 250;
export const PROGRESS_TIME_MS = 500;

/** Today's JSON error answer, shared by the plain and streaming
 *  routes: the ScanError status and kind, plus resetAtMs when GitHub
 *  said when the limit resets. */
export function scanErrorResponse(err: unknown): Response {
  if (err instanceof ScanError) {
    return NextResponse.json(
      { error: err.message, kind: err.kind, ...(err.resetAtMs !== undefined ? { resetAtMs: err.resetAtMs } : {}) },
      { status: err.status },
    );
  }
  return NextResponse.json({ error: "Scan failed. Try again in a bit.", kind: "unknown" }, { status: 500 });
}

/** Lenient cursor stage read: true only when the cursor decodes and
 *  says "head". Anything undecodable answers false, so the caller
 *  takes the plain-JSON path and advanceScan answers the real 400. */
export function isHeadStageCursor(cursor: string | null | undefined): boolean {
  if (typeof cursor !== "string" || !cursor) return false;
  try {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    const parsed = JSON.parse(raw) as { stage?: unknown };
    return parsed.stage === "head";
  } catch {
    return false;
  }
}

type StreamItem = { line: string } | { error: unknown };

/** Single-waiter async queue: the chunk run pushes lines in, the
 *  response stream pulls them out. `shift` returns null once the
 *  queue is closed and drained. */
function makeItemQueue() {
  const items: StreamItem[] = [];
  let waiter: ((item: StreamItem | null) => void) | null = null;
  let closed = false;
  return {
    push(item: StreamItem) {
      if (waiter) {
        const resolve = waiter;
        waiter = null;
        resolve(item);
      } else {
        items.push(item);
      }
    },
    close() {
      closed = true;
      if (waiter) {
        const resolve = waiter;
        waiter = null;
        resolve(null);
      }
    },
    async shift(): Promise<StreamItem | null> {
      if (items.length > 0) return items.shift() as StreamItem;
      if (closed) return null;
      return new Promise<StreamItem | null>((resolve) => {
        waiter = resolve;
      });
    },
  };
}

/** Run one HEAD chunk as an NDJSON stream. `run` is the chunk call
 *  (advanceScan with a null or head-stage cursor); its onProgress
 *  events are throttled to one line per PROGRESS_FILES_DELTA files
 *  or PROGRESS_TIME_MS, and the first event always goes out so the
 *  client sees movement immediately. */
export async function streamChunk(
  run: (onProgress: (p: ScanProgress) => void) => Promise<AdvanceResult>,
): Promise<Response> {
  const queue = makeItemQueue();
  let lastFiles = -1;
  let lastAt = 0;
  const emitProgress = (p: ScanProgress) => {
    const now = Date.now();
    if (lastFiles >= 0 && p.filesScanned - lastFiles < PROGRESS_FILES_DELTA && now - lastAt < PROGRESS_TIME_MS) return;
    lastFiles = p.filesScanned;
    lastAt = now;
    queue.push({ line: JSON.stringify({ type: "progress", progress: p }) });
  };
  void run(emitProgress).then(
    (result) => {
      queue.push({ line: JSON.stringify({ type: "result", result }) });
      queue.close();
    },
    (err: unknown) => {
      queue.push({ error: err });
      queue.close();
    },
  );
  // Wait for the first queued item before answering, so a pre-stream
  // error is today's JSON error and never a 200 stream.
  const first = await queue.shift();
  if (first === null) {
    // The run finished without queueing anything: a result always
    // queues a line, so this cannot happen - answer honestly instead
    // of hanging on an empty stream.
    return NextResponse.json({ error: "Scan failed. Try again in a bit.", kind: "unknown" }, { status: 500 });
  }
  if ("error" in first) return scanErrorResponse(first.error);
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      controller.enqueue(encoder.encode(`${first.line}\n`));
      for (;;) {
        const item = await queue.shift();
        if (item === null) {
          controller.close();
          return;
        }
        if ("error" in item) {
          controller.error(item.error instanceof Error ? item.error : new Error("Scan failed."));
          return;
        }
        controller.enqueue(encoder.encode(`${item.line}\n`));
      }
    },
  });
  return new Response(stream, {
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
    },
  });
}
