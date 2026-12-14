// Phase 26 tests: opt-in device scan. Run: npm run test:device-scan-phase26
//
// Proves, offline:
// 1. The bundled SHA-256 matches node:crypto (vectors + cross-check).
// 2. Parity: the device HEAD scan (GitHub API transport, stub fetch)
//    produces the same HeadPartial as the server core fed the same
//    files, and assembleOnDevice matches assembleReport except the
//    scanMode label and timestamp.
// 3. Quota honesty: a repo that does not fit the reported GitHub
//    quota stops before any blob fetch with a quota result, and a
//    truncated tree stops with too-big. Never partial-as-complete.
// 4. Token handling: header built only for GitHub calls, clearing
//    works, and statically the token never reaches GitSecure
//    origins (source check over the device code path).
// 5. History endpoint offline validation (bad body, bad headSha,
//    head-stage cursor rejected) without network.
// 6. No em dashes in this file or the Phase 26 source files.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "../src/lib/sha256";
import {
  assembleReport,
  createHeadScanState,
  finishHeadScan,
  priority,
  scanHeadEntry,
} from "../src/lib/head-core";
import { assembleOnDevice, githubHeaders, scanHeadOnDevice, type DeviceFetch } from "../src/lib/device-scan";
import { clearDeviceToken, getDeviceToken, hasDeviceToken, setDeviceToken } from "../src/lib/device-token";
import { POST as historyPOST } from "../src/app/api/scan/history/route";
import { encodeCursor } from "../src/lib/cursor";
import type { HeadPartial, SecretFinding } from "../src/lib/types";

let failures = 0;
let passed = 0;
function check(name: string, ok: boolean, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
  if (ok) passed++;
  else failures++;
}

const ROOT = process.cwd();
const HEAD_SHA = "a".repeat(40);
const FAKE = "Ab3dEf6h";

// --- 1. SHA-256 -------------------------------------------------------
check("sha256 empty", sha256Hex("") === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
check("sha256 abc", sha256Hex("abc") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
for (const s of ["x".repeat(55), "y".repeat(56), "z".repeat(64), "w".repeat(1000), "héllo wörld ✓"]) {
  const expected = createHash("sha256").update(s, "utf8").digest("hex");
  check(`sha256 cross-check len ${s.length}`, sha256Hex(s) === expected);
}
const rawBytes = new Uint8Array([0, 1, 2, 250, 251, 252]);
check(
  "sha256 raw bytes",
  sha256Hex(rawBytes) === createHash("sha256").update(rawBytes).digest("hex"),
);

// --- Fixture repo -----------------------------------------------------
const fixture = new Map<string, string>([
  ["package.json", JSON.stringify({ name: "fixture", dependencies: { react: "^19.0.0" } }, null, 2)],
  ["src/index.ts", `const token = "${"ghp_" + FAKE.repeat(8) + "1234"}";\nexport const t = token;\n`],
  [".env", `DATABASE_URL=${"postgres://user:" + "hunter2hunter2" + "@db.example.com:5432/app"}\n`],
  ["README.md", "# Fixture\nNothing to see here.\n"],
  [".github/workflows/ci.yml", "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"],
  ["tests/fixture.test.ts", `const key = "${"AKIA" + "IOSFODNN7EXAMPLE"}";\n`],
  ["node_modules/leftpad/index.js", `const k = "${"ghp_" + FAKE.repeat(8) + "9999"}";\n`],
  ["logo.png", "not really a png"],
]);

const registryStub = async () => ({
  status: 200,
  json: async () => ({ time: { created: "2015-01-01T00:00:00.000Z" } }),
});

async function serverHead(): Promise<HeadPartial> {
  const state = createHeadScanState("acme", "fixture", "main", HEAD_SHA, false);
  const chosen = [...fixture.keys()]
    .filter((p) => !p.startsWith("node_modules/") && !p.endsWith(".png"))
    .sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
  state.chosen = chosen.map((path) => ({ path }));
  state.headCorpus = new Map(chosen.map((p) => [p, fixture.get(p)!]));
  for (const path of chosen) scanHeadEntry(state, path, fixture.get(path)!);
  return finishHeadScan(state, { fetchRegistry: registryStub, fetchPrevLock: async () => null });
}

function stubGithub(opts: { remaining?: number; truncated?: boolean; files?: Map<string, string> } = {}) {
  const files = opts.files ?? fixture;
  const calls: string[] = [];
  const fetchFn: DeviceFetch = async (url, init) => {
    calls.push(url);
    const headers = new Map<string, string>([
      ["x-ratelimit-remaining", String(opts.remaining ?? 59)],
      ["x-ratelimit-reset", "1893456000"],
    ]);
    const respond = (status: number, body: unknown, raw = false) => ({
      status,
      headers: { get: (n: string) => headers.get(n.toLowerCase()) ?? null },
      json: async () => body,
      text: async () => (raw ? String(body) : JSON.stringify(body)),
    });
    void init;
    if (url === "https://api.github.com/repos/acme/fixture") {
      return respond(200, { default_branch: "main", private: false });
    }
    if (url === "https://api.github.com/repos/acme/fixture/branches/main") {
      return respond(200, { commit: { sha: HEAD_SHA } });
    }
    if (url.includes("/git/trees/")) {
      return respond(200, {
        truncated: opts.truncated ?? false,
        tree: [...files.entries()].map(([path, content]) => ({
          path,
          type: "blob",
          sha: `blob-${path}`,
          size: Buffer.byteLength(content),
        })),
      });
    }
    if (url.includes("/git/blobs/")) {
      const path = decodeURIComponent(url.split("/git/blobs/blob-")[1]);
      const content = files.get(path) ?? "";
      return respond(200, { content: Buffer.from(content, "utf8").toString("base64"), encoding: "base64" });
    }
    return respond(404, { message: "not found" });
  };
  return { fetchFn, calls };
}

function normalizeHead(head: HeadPartial): string {
  return JSON.stringify({
    filesScanned: head.filesScanned,
    filesTotal: head.filesTotal,
    secrets: head.secrets.map((s) => [s.type, s.file, s.line, s.fragment, s.triage?.verdict ?? null]).sort(),
    posture: head.posture.map((p) => [p.id, p.file ?? null, p.line ?? null]).sort(),
    frameworks: head.frameworks.map((f) => f.name).sort(),
    dependencies: head.dependencies.map((d) => `${d.ecosystem}:${d.name}@${d.version}`).sort(),
    unpinnedCount: head.unpinnedCount,
  });
}

async function main() {
  // --- 2. Parity ------------------------------------------------------
  const server = await serverHead();
  const { fetchFn } = stubGithub();
  const device = await scanHeadOnDevice("acme", "fixture", { fetchFn, fetchRegistry: registryStub });
  check("device head scan completes", device.status === "done", device.status);
  if (device.status === "done") {
    check(
      "device HeadPartial matches server core",
      normalizeHead(device.head) === normalizeHead(server),
      `device ${normalizeHead(device.head)}\nserver ${normalizeHead(server)}`,
    );
    check("skippable paths not fetched or counted", device.head.filesTotal === 6, `filesTotal=${device.head.filesTotal}`);

    const historyFinding: SecretFinding = {
      id: "hist-1",
      type: "github-token",
      title: "GitHub token",
      severity: "critical",
      confidence: "high",
      file: "src/old.ts",
      line: 3,
      commit: "abc1234",
      fragment: "ghp_…34",
      fix: "Revoke it.",
      plainEnglish: "A GitHub token was committed.",
    };
    const history = { findings: [historyFinding], commitsScanned: 42, ok: true, method: "git" as const, note: null };
    const serverReport = await assembleReport(server, history);
    const deviceReport = await assembleOnDevice(device.head, history);
    const strip = (r: typeof serverReport) => {
      const { scannedAt, scanMode, ...rest } = r as typeof r & { scanMode?: string };
      void scannedAt;
      void scanMode;
      return JSON.stringify(rest);
    };
    check("assemble parity (score, counts, findings)", strip(deviceReport) === strip(serverReport));
    check("device report labeled", deviceReport.scanMode === "device");
    check("server report unlabeled (server default)", serverReport.scanMode === undefined);
  }

  // --- 3. Quota honesty -------------------------------------------------
  const many = new Map<string, string>();
  for (let i = 0; i < 200; i++) many.set(`src/file${i}.ts`, "export const x = 1;\n");
  const quotaStub = stubGithub({ remaining: 40, files: many });
  const quota = await scanHeadOnDevice("acme", "fixture", { fetchFn: quotaStub.fetchFn });
  check("quota stop before blob fetches", quota.status === "quota" && !quotaStub.calls.some((u) => u.includes("/git/blobs/")));
  if (quota.status === "quota") {
    check("quota numbers honest", quota.filesTotal === 200 && quota.rateRemaining === 40);
  }
  const truncStub = stubGithub({ truncated: true });
  const trunc = await scanHeadOnDevice("acme", "fixture", { fetchFn: truncStub.fetchFn });
  check("truncated tree stops as too-big", trunc.status === "too-big" && trunc.reason === "tree-truncated");

  // --- 4. Token handling --------------------------------------------------
  check("no token, no Authorization header", !("Authorization" in githubHeaders(null)));
  check("token becomes Bearer header for GitHub", githubHeaders("tok123").Authorization === "Bearer tok123");
  setDeviceToken("  tok123  ");
  check("token stored trimmed in memory", getDeviceToken() === "tok123" && hasDeviceToken());
  clearDeviceToken();
  check("clearing works", getDeviceToken() === null && !hasDeviceToken());

  // Static check: the token identifier and Authorization construction
  // appear only in the allowed modules, and no device code path
  // sends anything token-shaped to GitSecure origins.
  const allowed = new Set([
    "src/lib/device-token.ts",
    "src/lib/device-scan.ts",
    "src/components/ScanModeChoice.tsx",
    "src/components/ScanProgress.tsx",
    "src/workers/device-scan.worker.ts",
  ]);
  const offenders: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(join(ROOT, dir))) {
      const rel = `${dir}/${name}`;
      if (statSync(join(ROOT, rel)).isDirectory()) walk(rel);
      else if (/\.(ts|tsx)$/.test(name)) {
        const text = readFileSync(join(ROOT, rel), "utf8");
        if (/getDeviceToken|setDeviceToken|clearDeviceToken/.test(text) && !allowed.has(rel)) offenders.push(rel);
      }
    }
  };
  walk("src");
  check("token access confined to allowed modules", offenders.length === 0, offenders.join(", "));

  const scanProgress = readFileSync(join(ROOT, "src/components/ScanProgress.tsx"), "utf8");
  const historyFetch = scanProgress.slice(scanProgress.indexOf("/api/scan/history") - 200, scanProgress.indexOf("/api/scan/history") + 600);
  check("history request carries no token", !/token/i.test(historyFetch));
  const deviceScan = readFileSync(join(ROOT, "src/lib/device-scan.ts"), "utf8");
  check(
    "device scan fetches only GitHub API origins directly",
    !/fetch\(["'`]\/api\//.test(deviceScan) && !deviceScan.includes("git-secure.com/api"),
  );
  const tokenModule = readFileSync(join(ROOT, "src/lib/device-token.ts"), "utf8");
  check(
    "token module uses no web storage",
    !/localStorage|sessionStorage|document\.cookie/.test(tokenModule.replace(/\/\/.*/g, "")),
  );

  // --- 5. History endpoint validation (offline) ---------------------------
  const badJson = await historyPOST(new Request("https://x/api/scan/history", { method: "POST", body: "nope" }));
  check("history endpoint rejects bad JSON", badJson.status === 400);
  const missing = await historyPOST(
    new Request("https://x/api/scan/history", { method: "POST", body: JSON.stringify({ owner: "acme", repo: "fixture" }) }),
  );
  check("history endpoint requires branch and headSha", missing.status === 400);
  const badSha = await historyPOST(
    new Request("https://x/api/scan/history", {
      method: "POST",
      body: JSON.stringify({ owner: "acme", repo: "fixture", branch: "main", headSha: "xyz" }),
    }),
  );
  check("history endpoint rejects short headSha", badSha.status === 400);
  const headCursor = encodeCursor({
    v: 1, owner: "acme", repo: "fixture", branch: "main", headSha: HEAD_SHA,
    stage: "head", historyMethod: "git", histScanned: 0, histResumeAfter: null,
    histPage: 1, histIdx: 0, histPageShas: [], histDone: false, histStop: null, histNote: null,
  });
  const wrongStage = await historyPOST(
    new Request("https://x/api/scan/history", {
      method: "POST",
      body: JSON.stringify({ owner: "acme", repo: "fixture", cursor: headCursor }),
    }),
  );
  check("history endpoint rejects head-stage cursor", wrongStage.status === 400);
  const assembleCursor = encodeCursor({
    v: 1, owner: "acme", repo: "fixture", branch: "main", headSha: HEAD_SHA,
    stage: "assemble", historyMethod: "git", histScanned: 42, histResumeAfter: null,
    histPage: 1, histIdx: 0, histPageShas: [], histDone: true, histStop: null, histNote: null,
  });
  const doneRes = await historyPOST(
    new Request("https://x/api/scan/history", {
      method: "POST",
      body: JSON.stringify({ owner: "acme", repo: "fixture", cursor: assembleCursor }),
    }),
  );
  const doneBody = (await doneRes.json()) as { status?: string; historyOk?: boolean; historyScanned?: number };
  check(
    "assemble-stage cursor answers history-done without assembling",
    doneRes.status === 200 && doneBody.status === "history-done" && doneBody.historyOk === true && doneBody.historyScanned === 42,
  );

  // --- 6. Em dashes -------------------------------------------------------
  const touched = [
    "scripts/test-device-scan-phase26.ts",
    "src/lib/sha256.ts",
    "src/lib/device-token.ts",
    "src/lib/device-scan.ts",
    "src/workers/device-scan.worker.ts",
    "src/app/api/scan/history/route.ts",
    "src/components/ScanModeChoice.tsx",
  ];
  for (const rel of touched) {
    const text = readFileSync(join(ROOT, rel), "utf8");
    check(`no em dashes in ${rel}`, !text.includes("\u2014"));
  }

  console.log(failures === 0 ? `\nAll Phase 26 checks passed (${passed} passed).` : `\n${failures} FAILURE(S)`);
  process.exit(failures === 0 ? 0 : 1);
}

void main().catch((err) => {
  console.error("Phase 26 test crashed:", err);
  process.exit(1);
});
