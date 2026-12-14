// Phase 26: device-scan Web Worker. Thin message shell around
// device-scan.ts so the rule engine never blocks the page. The
// visitor token arrives in the head message, is used only for
// api.github.com calls inside the worker, and is never posted back
// out or sent anywhere else.

import {
  assembleOnDevice,
  scanHeadOnDevice,
  DeviceScanError,
  type DeviceHeadResult,
} from "../lib/device-scan";
import type { AssembleHistoryInput } from "../lib/head-core";
import type { ScanProgress } from "../lib/progress";
import type { FullReport, HeadPartial } from "../lib/types";

export type DeviceWorkerRequest =
  | { type: "head"; owner: string; repo: string; token: string | null }
  | { type: "assemble"; head: HeadPartial; history: AssembleHistoryInput };

export type DeviceWorkerResponse =
  | { type: "progress"; progress: ScanProgress }
  | { type: "head-result"; result: DeviceHeadResult }
  | { type: "report"; report: FullReport }
  | { type: "error"; kind: string; message: string; resetAtMs?: number };

const ctx = self as unknown as {
  postMessage(message: DeviceWorkerResponse): void;
  onmessage: ((event: MessageEvent<DeviceWorkerRequest>) => void) | null;
};

ctx.onmessage = (event) => {
  const msg = event.data;
  void (async () => {
    try {
      if (msg.type === "head") {
        const result = await scanHeadOnDevice(msg.owner, msg.repo, {
          token: msg.token,
          onProgress: (progress) => ctx.postMessage({ type: "progress", progress }),
        });
        ctx.postMessage({ type: "head-result", result });
      } else if (msg.type === "assemble") {
        const report = await assembleOnDevice(msg.head, msg.history, {
          onProgress: (progress) => ctx.postMessage({ type: "progress", progress }),
        });
        ctx.postMessage({ type: "report", report });
      }
    } catch (err) {
      if (err instanceof DeviceScanError) {
        ctx.postMessage({ type: "error", kind: err.kind, message: err.message, resetAtMs: err.resetAtMs });
      } else {
        ctx.postMessage({
          type: "error",
          kind: "upstream",
          message: "The on-device scan hit an unexpected problem. Try again, or scan on our server instead.",
        });
      }
    }
  })();
};
