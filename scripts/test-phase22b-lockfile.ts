// Previous-lockfile plumbing (Phase 22b): planted hits and clean
// cases for the depdrift install-script rule's new data source.
// Fixtures are plain lockfile text and local git repos, never a
// literal secret-pattern string. Run: npx tsx scripts/test-phase22b-lockfile.ts

import { readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFile, spawn } from "node:child_process";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { EMPTY_PREV_LOCKFILE_JSON, fetchPrevLockContent, readPrevLockfileViaApi, readPrevLockfileViaGit } from "../src/lib/history";
import { lockfileHasInstallScript, scanSupplyRisks } from "../src/lib/supply-risks";
import { parsePackageLock } from "../src/lib/frameworks";
import { scanTextForSecrets } from "../src/lib/secrets";
import type { PostureIssue } from "../src/lib/types";

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

function git(cwd: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile("git", args, { cwd }, (err, stdout) => {
      if (err) reject(new Error(`git ${args.join(" ")} failed: ${err.message}`));
      else resolve(stdout.trim());
    });
  });
}

function lockWith(entries: string): string {
  return ["{", '  "lockfileVersion": 3,', '  "packages": {', entries, "  }", "}"].join("\n");
}
const hash = `"integrity": "sha512-${"a".repeat(20)}"`;
const lodashEntry = [
  '    "node_modules/lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      ${hash}`,
  "    }",
].join("\n");
const evilEntry = [
  '    "node_modules/evil-pkg": {',
  '      "version": "1.0.0",',
  '      "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz",',
  `      ${hash},`,
  '      "hasInstallScript": true',
  "    }",
].join("\n");
const parentLock = lockWith(lodashEntry);
const headLock = lockWith(`${lodashEntry},\n${evilEntry}`);

const installScriptHits = (list: PostureIssue[]): PostureIssue[] =>
  list.filter((f) => f.id.startsWith("supply-install-script-"));

function scanHeadLock(head: string, prev: string | null): PostureIssue[] {
  return scanSupplyRisks(
    new Map([["package-lock.json", head]]),
    parsePackageLock(head, "package-lock.json"),
    prev,
  );
}

// ---------------------------------------------------------------------------
// 1. Rule semantics against the previous lockfile value
// ---------------------------------------------------------------------------

const newHit = scanHeadLock(headLock, parentLock);
check(
  "semantics: new package with an install script in HEAD vs parent lockfile without it is a hit",
  installScriptHits(newHit).length === 1 &&
    installScriptHits(newHit)[0].severity === "high" &&
    installScriptHits(newHit)[0].file === "package-lock.json" &&
    /evil-pkg/.test(installScriptHits(newHit)[0].detail),
  newHit.map((f) => `${f.title}@${f.line}`).join("; "),
);

check(
  "semantics: same package present in the parent lockfile is clean",
  installScriptHits(scanHeadLock(headLock, headLock)).length === 0,
);

check(
  "semantics: identical lockfiles are clean (no new packages)",
  installScriptHits(scanHeadLock(parentLock, parentLock)).length === 0,
);

check(
  "semantics: unknown previous lockfile (null) keeps the rule dormant",
  installScriptHits(scanHeadLock(headLock, null)).length === 0,
);

const rootHit = scanHeadLock(headLock, EMPTY_PREV_LOCKFILE_JSON);
check(
  "semantics: root-commit case, previous package set known empty, fires on the install-script package",
  installScriptHits(rootHit).length === 1 && /evil-pkg/.test(installScriptHits(rootHit)[0].detail),
  rootHit.map((f) => `${f.title}@${f.line}`).join("; "),
);

check(
  "semantics: unparseable previous lockfile keeps the rule dormant (unknown, not empty)",
  installScriptHits(scanHeadLock(headLock, "not json")).length === 0,
);

check(
  "semantics: package-lock.json absent at HEAD keeps the rule dormant",
  installScriptHits(
    scanSupplyRisks(new Map([["package.json", '{"name":"fixture"}']]), [], parentLock),
  ).length === 0,
);

// ---------------------------------------------------------------------------
// 2. The scanHead gate: only fetch when a HEAD lockfile can fire
// ---------------------------------------------------------------------------

check("gate: HEAD lockfile with an install-script entry needs the fetch", lockfileHasInstallScript(new Map([["package-lock.json", headLock]])));
check("gate: HEAD lockfile without one does not", !lockfileHasInstallScript(new Map([["package-lock.json", parentLock]])));
check("gate: no lockfile at HEAD does not", !lockfileHasInstallScript(new Map([["package.json", '{"name":"fixture"}']])));
check("gate: unparseable lockfile does not", !lockfileHasInstallScript(new Map([["package-lock.json", "not json"]])));
check(
  "gate: nested lockfile with an install-script entry needs the fetch",
  lockfileHasInstallScript(new Map([["packages/a/package-lock.json", headLock]])),
);

// ---------------------------------------------------------------------------
// 3. Git path: local fixture repos over git http-backend
// ---------------------------------------------------------------------------

// Same fixture shape as scripts/test-history.ts: isomorphic-git cannot
// clone from a local filesystem path, so the fixture repos are served
// over HTTP by the system git's own CGI backend, bridged through
// this Node server. No api.github.com traffic is involved here.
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

async function main() {
  const gitRoot = await mkdtemp(join(tmpdir(), "gitsecure-prevlock-test-"));
  const gitServer = startGitSmartHttp(gitRoot);
  await new Promise<void>((resolve) => gitServer.listen(0, "127.0.0.1", resolve));
  const gitPort = (gitServer.address() as { port: number }).port;
  try {
    // Repo A: parent lockfile has lodash only, HEAD adds evil-pkg.
    const repoA = join(gitRoot, "repoA");
    await git(gitRoot, ["init", "-b", "main", "repoA"]);
    await git(repoA, ["config", "user.email", "test@example.com"]);
    await git(repoA, ["config", "user.name", "GitSecure Test"]);
    await writeFile(join(repoA, "package-lock.json"), parentLock);
    await git(repoA, ["add", "."]);
    await git(repoA, ["commit", "-m", "lock lodash"]);
    const parentShaA = await git(repoA, ["rev-parse", "HEAD"]);
    await writeFile(join(repoA, "package-lock.json"), headLock);
    await git(repoA, ["add", "."]);
    await git(repoA, ["commit", "-m", "add evil-pkg"]);
    const headShaA = await git(repoA, ["rev-parse", "HEAD"]);

    // Repo B: a single root commit whose lockfile already has evil-pkg.
    const repoB = join(gitRoot, "repoB");
    await git(gitRoot, ["init", "-b", "main", "repoB"]);
    await git(repoB, ["config", "user.email", "test@example.com"]);
    await git(repoB, ["config", "user.name", "GitSecure Test"]);
    await writeFile(join(repoB, "package-lock.json"), headLock);
    await git(repoB, ["add", "."]);
    await git(repoB, ["commit", "-m", "first commit"]);
    const headShaB = await git(repoB, ["rev-parse", "HEAD"]);

    // Repo C: parent commit has no lockfile at all, HEAD adds one.
    const repoC = join(gitRoot, "repoC");
    await git(gitRoot, ["init", "-b", "main", "repoC"]);
    await git(repoC, ["config", "user.email", "test@example.com"]);
    await git(repoC, ["config", "user.name", "GitSecure Test"]);
    await writeFile(join(repoC, "README.md"), "# fixture\n");
    await git(repoC, ["add", "."]);
    await git(repoC, ["commit", "-m", "readme only"]);
    await writeFile(join(repoC, "package-lock.json"), headLock);
    await git(repoC, ["add", "."]);
    await git(repoC, ["commit", "-m", "add lockfile"]);
    const headShaC = await git(repoC, ["rev-parse", "HEAD"]);

    const baseA = `http://127.0.0.1:${gitPort}/repoA`;
    const prevA = await readPrevLockfileViaGit("testowner", "testrepo", "main", headShaA, { cloneUrlOverride: baseA });
    check(
      "git: parent lockfile content comes back from the depth-2 clone",
      prevA !== null && prevA.includes("lodash") && !prevA.includes("evil-pkg"),
      prevA === null ? "null" : `${prevA.length} chars`,
    );
    check(
      "git: end to end, HEAD lockfile plus the cloned parent lockfile flags the new install-script package",
      prevA !== null && installScriptHits(scanHeadLock(headLock, prevA)).length === 1,
    );

    const prevB = await readPrevLockfileViaGit("testowner", "testrepo", "main", headShaB, {
      cloneUrlOverride: `http://127.0.0.1:${gitPort}/repoB`,
    });
    check("git: root commit returns the known-empty lockfile", prevB === EMPTY_PREV_LOCKFILE_JSON, prevB ?? "null");

    const prevC = await readPrevLockfileViaGit("testowner", "testrepo", "main", headShaC, {
      cloneUrlOverride: `http://127.0.0.1:${gitPort}/repoC`,
    });
    check("git: parent commit with no lockfile returns the known-empty lockfile", prevC === EMPTY_PREV_LOCKFILE_JSON, prevC ?? "null");

    const moved = await readPrevLockfileViaGit("testowner", "testrepo", "main", parentShaA, { cloneUrlOverride: baseA });
    check("git: a HEAD sha that is not the cloned tip returns null (unknown, not empty)", moved === null, moved ?? "non-null");

    check(
      "git: invalid owner fails closed (no clone attempted)",
      (await readPrevLockfileViaGit("bad;owner", "testrepo", "main", headShaA, { cloneUrlOverride: baseA })) === null,
    );

    check(
      "git: pack past the byte bound fails closed as null",
      (await readPrevLockfileViaGit("testowner", "testrepo", "main", headShaA, { cloneUrlOverride: baseA, maxPackBytes: 100 })) === null,
    );

    // --- API path: mock GitHub API on a local HTTP server. ---
    const HEAD_SHA = "a".repeat(40);
    const PARENT_SHA = "b".repeat(40);
    const ROOT_SHA = "c".repeat(40);
    const HEAD2_SHA = "e".repeat(40);
    const NOLOCK_PARENT = "d".repeat(40);
    const HEAD3_SHA = "f".repeat(40);
    const BADENC_PARENT = "1".repeat(40);
    const HEAD4_SHA = "2".repeat(40);
    const ERR_PARENT = "3".repeat(40);
    const parentB64 = Buffer.from(parentLock, "utf8").toString("base64");
    const apiServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
      const commitM = /^\/repos\/testowner\/testrepo\/commits\/([0-9a-f]+)$/.exec(url.pathname);
      if (commitM) {
        const sha = commitM[1];
        res.setHeader("Content-Type", "application/json");
        if (sha === HEAD_SHA) res.end(JSON.stringify({ sha, parents: [{ sha: PARENT_SHA }] }));
        else if (sha === ROOT_SHA) res.end(JSON.stringify({ sha, parents: [] }));
        else if (sha === HEAD2_SHA) res.end(JSON.stringify({ sha, parents: [{ sha: NOLOCK_PARENT }] }));
        else if (sha === HEAD3_SHA) res.end(JSON.stringify({ sha, parents: [{ sha: BADENC_PARENT }] }));
        else if (sha === HEAD4_SHA) res.end(JSON.stringify({ sha, parents: [{ sha: ERR_PARENT }] }));
        else {
          res.statusCode = 404;
          res.end(JSON.stringify({ message: "Not Found" }));
        }
        return;
      }
      if (url.pathname === "/repos/testowner/testrepo/contents/package-lock.json") {
        const ref = url.searchParams.get("ref");
        if (ref === PARENT_SHA) {
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ content: parentB64, encoding: "base64" }));
        } else if (ref === BADENC_PARENT) {
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ content: parentLock, encoding: "utf-8" }));
        } else if (ref === ERR_PARENT) {
          res.statusCode = 500;
          res.end("boom");
        } else {
          res.statusCode = 404;
          res.end(JSON.stringify({ message: "Not Found" }));
        }
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    await new Promise<void>((resolve) => apiServer.listen(0, "127.0.0.1", resolve));
    const apiBase = `http://127.0.0.1:${(apiServer.address() as { port: number }).port}`;
    try {
      const prevApi = await readPrevLockfileViaApi("testowner", "testrepo", HEAD_SHA, { apiBase });
      check(
        "api: parent lockfile content comes back from the contents call",
        prevApi !== null && prevApi.includes("lodash") && !prevApi.includes("evil-pkg"),
        prevApi === null ? "null" : `${prevApi.length} chars`,
      );
      check(
        "api: end to end, HEAD lockfile plus the API parent lockfile flags the new install-script package",
        prevApi !== null && installScriptHits(scanHeadLock(headLock, prevApi)).length === 1,
      );

      check(
        "api: root commit returns the known-empty lockfile",
        (await readPrevLockfileViaApi("testowner", "testrepo", ROOT_SHA, { apiBase })) === EMPTY_PREV_LOCKFILE_JSON,
      );
      check(
        "api: parent commit with no lockfile (contents 404) returns the known-empty lockfile",
        (await readPrevLockfileViaApi("testowner", "testrepo", HEAD2_SHA, { apiBase })) === EMPTY_PREV_LOCKFILE_JSON,
      );
      check(
        "api: unknown commit (commits 404) returns null",
        (await readPrevLockfileViaApi("testowner", "testrepo", "9".repeat(40), { apiBase })) === null,
      );
      check(
        "api: contents 500 returns null",
        (await readPrevLockfileViaApi("testowner", "testrepo", HEAD4_SHA, { apiBase })) === null,
      );
      check(
        "api: non-base64 encoding returns null",
        (await readPrevLockfileViaApi("testowner", "testrepo", HEAD3_SHA, { apiBase })) === null,
      );

      // --- Combiner: git first, API when git cannot answer. ---
      const combinedGit = await fetchPrevLockContent("testowner", "testrepo", "main", headShaA, {
        cloneUrlOverride: baseA,
        apiBase,
      });
      check(
        "combiner: git path wins when it answers",
        combinedGit !== null && combinedGit.includes("lodash") && !combinedGit.includes("evil-pkg"),
        combinedGit === null ? "null" : `${combinedGit.length} chars`,
      );

      const combinedApi = await fetchPrevLockContent("testowner", "testrepo", "main", HEAD_SHA, {
        cloneUrlOverride: "http://127.0.0.1:1/repo",
        apiBase,
      });
      check(
        "combiner: API path answers when the git clone cannot (closed port)",
        combinedApi !== null && combinedApi.includes("lodash") && !combinedApi.includes("evil-pkg"),
        combinedApi === null ? "null" : `${combinedApi.length} chars`,
      );

      check(
        "combiner: both paths failing returns null (rule stays dormant)",
        (await fetchPrevLockContent("testowner", "testrepo", "main", HEAD_SHA, {
          cloneUrlOverride: "http://127.0.0.1:1/repo",
          apiBase: "http://127.0.0.1:1",
        })) === null,
      );
    } finally {
      await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    }
  } finally {
    await new Promise<void>((resolve) => gitServer.close(() => resolve()));
    await rm(gitRoot, { recursive: true, force: true }).catch(() => undefined);
  }

  // ---------------------------------------------------------------------------
  // Self-scan: this test file must stay clean.
  // ---------------------------------------------------------------------------

  const selfTest = readFileSync(new URL(import.meta.url), "utf8");
  check("self-scan: this test file has no em dash", !/\u2014/.test(selfTest));
  const selfSecrets = scanTextForSecrets({ path: "scripts/test-phase22b-lockfile.ts", content: selfTest, commit: "HEAD" });
  check("self-scan: this test file holds no literal secret-pattern value", selfSecrets.length === 0, selfSecrets.map((f) => `${f.title}@${f.line}`).join("; "));

  console.log(`\n${passes} passed, ${failures} failed`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("Lockfile test crashed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
