// MCP end-to-end test — real protocol handshake against a RUNNING server.
// Start the production server first:
//   npm run build && npm start          (default http://localhost:3000)
// or point at another server:
//   MCP_BASE_URL=http://localhost:3000 npm run test:mcp
//
// What it checks, against the live server:
//   1. initialize handshake (client.connect) succeeds
//   2. tools/list returns scan_repo, get_report, resume_scan, list_checks
//      — and NO tool accepts a `full` or `owner` parameter (full detail
//      is the default for everyone now; there is no gate to opt into).
//      resume_scan takes a cursor and continues a still-running scan.
//   3. tools/call list_checks returns the plain-English check descriptions
//   4. tools/call scan_repo Squ1zM0/TechDirect returns the known FULL
//      result (66/C, 0 secrets, 4 vulns) — with the full detail present
//      (vulnerability IDs, js-yaml, fixed versions). Phase 19: 73, not
//      83 — the new script-injection check found a real ${{ }} in a
//      run: block in network-validation.yml (verified by hand).
//      Phase 22: 66, not 73 - two genuine new findings (low
//      no-precommit-secret-scan, medium workflow-missing-permissions
//      in network-validation.yml, both verified by hand).
//   5. tools/call scan_repo Squ1zM0/GitSecure returns 100/A with 57 secrets
//      counted — and the response DOES carry the full detail (file names,
//      line numbers, redacted fragments) while containing NO full fake
//      secret anywhere (redaction rule, proved on a repo WITH findings).
//      NOTE: the repo scored 3/F in the MVP era, then 0/F after the
//      Phase 2 push (remote main d6a7e13) added package-lock.json (119
//      deps fingerprinted), Tier 2 fixtures and a fake vite.config.ts.
//      It was 1/F in Phase 4: deductions 76 (secrets) + 19 (posture) + 4
//      (2 unpinned deps) = 99, with 6 secrets counted. It is 0/F in
//      Phase 5, for two honest reasons, both measured 2026-11-25 against
//      remote head e99ab65b: (a) 8 secrets, not 6 — the fake database URL
//      in the test scripts is now found at HEAD *and* in the older
//      commits that introduced it (same line, different commit = a
//      distinct finding; dedupe keys on commit); (b) 196 vulnerabilities,
//      not a handful — Phase 5 removed the 60-dep OSV query cap, so all
//      202 pinned deps are now checked, including the Tier 2 fixture
//      files with deliberately old versions (Django 4.2.0, Laravel,
//      Echo, Fiber…), which carry many real advisories. The change is
//      the scanner now reporting everything it finds, not a regression.
//      Phase 10: 20 secrets, not 8 — the repo's history grew to 20
//      commits, so the same known-fake fixture secrets are found at
//      HEAD and again in their introducing commits (e.g. the
//      test-scanner.ts fake passwords at HEAD and at 8f4ffa4). Proved
//      not to be a triage regression: the pre-change code (remote head
//      b30124a8, checked out to a scratch tree, built and run locally
//      2026-11-25) returns the identical 20 findings for the same repo
//      — triage annotates, it never adds findings. All 20 triage
//      likely-test-key (Phase 10 dogfood proof). Then 22, not 20: the
//      two Phase 10 pushes added 2 commits, and the triage test fixture
//      line (scripts/test-triage-phase10.ts:118) is found at HEAD and in
//      its introducing commit b4ca165 — same pattern, +2. All 22 triage
//      likely-test-key. Then 32, not 22: history grew to 25 commits
//      (Phase 11 push + the 11.1 fix push) and Phase 11 added new
//      fake-secret fixtures (test-usage-phase11.ts, test-scanner.ts
//      lines re-found in each introducing commit) — same pattern, +10.
//      All 32 triage likely-test-key after the 11.1 comment-strip fix
//      (before it, one fixture flipped to likely-genuine-leak on a
//      comment mention — see GITSECURE.md Phase 11.1).
//      Phase 12: 34 secrets, not 32 — history grew to 27 commits, so
//      the same fixture lines are re-found in two more introducing
//      commits (same pattern, +2). Of the 34, 32 triage likely-test-key
//      and 2 triage uncertain (the test-scanner.ts:104 and
//      test-usage-phase11.ts:333 hardcoded-password fixtures).
//      The score is STILL 0/F under the new triage-weighted rule —
//      measured 2026-11-26 against the live remote (see
//      test-results/phase12-score-breakdown.md): the secrets deduction
//      falls 384 -> 8 (32 test keys at weight 0, 2 uncertain at half),
//      but the 197 vulnerabilities alone deduct 547 and posture 84 +
//      unpinned 4, so the total is still 643 and the score floors at 0.
//      wouldBeScore is 0 too. Phase 12 fixes the false-alarm secrets
//      component; it does not lift this repo's grade while the real
//      fixture-driven vulnerabilities stand. The 0/F here is honest,
//      not a leftover of the old rule — and it is the stable assertion:
//      the secret count drifts up as history grows, the grade does not.
//      Phase 14: all 34 triage likely-test-key, 0 uncertain — the
//      docs/prose-mention fix removes the only non-test references
//      keeping the two `api_key` fixtures uncertain (secrets
//      deduction 8 -> 0, total 302 -> 294, score still 0/F), and
//      the fixed history usage corpus means their history copies
//      are no longer false dead ends (test-only references now
//      recorded). Measured 2026-11-26 by a direct local scanRepo
//      run against the live remote (see the Phase 14 worker
//      report), not assumed.
//      Phase 13: the vulnerabilities were FIXED, not relabelled —
//      Django 4.2.0 -> 5.2.17, next 14.2.5 -> 15.5.29, fiber/sinatra/
//      puma/phpunit and the real deps diff/zod upgraded to fixed
//      versions; one vulnerable fixture per ecosystem deliberately kept
//      (Echo, Rails, Laravel, Spring, Flask, vite, tokio). Measured
//      2026-11-26 (scripts/test-deps-phase13.ts): 73 vulnerabilities
//      (20 medium, 53 low) deducting 206, so the total is 8 + 206 +
//      84 + 4 = 302 — still 0/F, honestly, because the kept fixtures
//      plus posture still floor it.
//   6. bad owner/repo format and a missing repo return plain-English
//      errors, never a stack trace
//   7. the config snippets shown on the human pages are valid JSON
//   8. GET /mcp content negotiation (SEO fix, Dec 2026): a GET that
//      asks for text/html returns the 200 HTML guide page (the
//      end-to-end site tour for AI assistants); a GET that does NOT
//      ask for HTML goes to the MCP transport, which answers 4xx
//      (406 without an SSE Accept header) because the stateless
//      server holds no stream open. 405 is the same refusal on
//      other SDK versions. The guide page itself is checked here
//      too: the four tool names, the config snippets, the example
//      report links, and the no-storage promise, with no em dashes.
//
// Exit 0 = all checks pass. Any failure prints FAIL and exits 1.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { MCP_SNIPPETS } from "../src/lib/mcp-config";

const BASE = (process.env.MCP_BASE_URL ?? "http://localhost:3000").replace(/\/+$/, "");
const MCP_URL = `${BASE}/mcp`;
const SCAN_TIMEOUT_MS = 120_000;

let passed = 0;
function check(name: string, ok: boolean, detail = "") {
  if (ok) {
    passed++;
    console.log(`  PASS ${name}`);
  } else {
    console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ""}`);
    process.exitCode = 1;
  }
}
function toolText(result: { content?: unknown; isError?: boolean }): string {
  const content = (result as { content?: { type?: string; text?: string }[] }).content ?? [];
  return content.filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
}
function looksLikeStackTrace(text: string): boolean {
  return /^\s*at\s+\S+\s*\(/m.test(text) || text.includes("node:internal") || text.includes("Error: ");
}

async function main() {
  console.log(`MCP test against ${MCP_URL}`);
  console.log("  (start the production server first: npm run build && npm start)");

  // 0. Server reachable at all.
  let reachable = false;
  try {
    const res = await fetch(`${BASE}/`, { signal: AbortSignal.timeout(10_000) });
    reachable = res.ok;
  } catch {
    reachable = false;
  }
  check("server reachable (home page 200)", reachable);
  if (!reachable) {
    console.log("  Server is not running — start it with `npm run build && npm start` and re-run.");
    process.exit(1);
  }

  // 1. Real protocol handshake.
  const client = new Client({ name: "gitsecure-test", version: "0.1.0" }, { capabilities: {} });
  const transport = new StreamableHTTPClientTransport(new URL(MCP_URL));
  try {
    await client.connect(transport);
  } catch (err) {
    check("initialize handshake", false, err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
  check("initialize handshake", true);

  // 2. tools/list.
  const listed = await client.listTools();
  const names = listed.tools.map((t) => t.name).sort();
  check("tools/list returns scan_repo, get_report, resume_scan, list_checks", JSON.stringify(names) === JSON.stringify(["get_report", "list_checks", "resume_scan", "scan_repo"]), `got ${names.join(", ")}`);
  const toolsByName = new Map(listed.tools.map((t) => [t.name, t]));
  for (const name of ["scan_repo", "get_report", "resume_scan", "list_checks"]) {
    const tool = toolsByName.get(name);
    check(`tool ${name} has a plain-English description`, !!tool?.description && tool.description.length > 50, tool?.description ?? "(none)");
  }
  // NOTE: `owner` IS a legitimate input (the repo owner's name) — only
  // a `full` flag would be a gate parameter, and there is none: full
  // detail is the default for everyone now.
  const noGateParam = listed.tools.every((t) => {
    const props = (t.inputSchema as { properties?: Record<string, unknown> }).properties ?? {};
    return !("full" in props);
  });
  check("no tool accepts a `full` gate parameter (full detail is the default)", noGateParam);

  // 3. list_checks.
  const checks = await client.callTool({ name: "list_checks", arguments: {} });
  const checksText = toolText(checks);
  check("list_checks mentions leaked secrets", /leaked secret/i.test(checksText));
  check("list_checks mentions frameworks", /framework/i.test(checksText));
  check("list_checks mentions dependency flaws", /dependency/i.test(checksText));
  check("list_checks mentions posture", /posture/i.test(checksText));
  check("list_checks states the scan notes", /scan notes/i.test(checksText));
  check("list_checks names the secret usage check (in use vs dead end)", /secret usage/i.test(checksText) && /dead end/i.test(checksText));
  check("list_checks does not scan (no report JSON / score field)", !checksText.includes('"score"') && !checksText.includes('"counts"'));

  // 4. scan_repo TechDirect — known result 66/C, 0 secrets, 4 vulns.
  console.log("  calling scan_repo Squ1zM0/TechDirect (live scan, ~15 s)...");
  const td = await client.callTool(
    { name: "scan_repo", arguments: { owner: "Squ1zM0", repo: "TechDirect" } },
    undefined,
    { timeout: SCAN_TIMEOUT_MS },
  );
  check("scan_repo TechDirect is not an error", !td.isError, toolText(td).slice(0, 200));
  const tdText = toolText(td);
  let tdReport: { score?: number; grade?: string; counts?: Record<string, number>; kind?: string } | null = null;
  try {
    tdReport = JSON.parse(tdText) as typeof tdReport;
  } catch {
    tdReport = null;
  }
  check("scan_repo TechDirect returns parseable JSON", tdReport !== null);
  check("scan_repo TechDirect kind is full", tdReport?.kind === "full", `kind=${tdReport?.kind}`);
  check("scan_repo TechDirect score 66 / grade C (Phase 22: no-precommit + workflow-missing-permissions)", tdReport?.score === 66 && tdReport?.grade === "C", `got ${tdReport?.score}/${tdReport?.grade}`);
  check("scan_repo TechDirect 0 secrets, 4 vulns", tdReport?.counts?.secrets === 0 && tdReport?.counts?.vulnerabilities === 4, JSON.stringify(tdReport?.counts));
  const tdKeys = tdReport ? Object.keys(tdReport) : [];
  for (const field of ["secrets", "frameworks", "vulnerabilities", "posture", "dependencies"]) {
    check(`scan_repo TechDirect response HAS the "${field}" field (full detail)`, tdKeys.includes(field));
  }
  check("scan_repo TechDirect response names the vulnerable package (js-yaml)", tdText.includes("js-yaml"));
  check("scan_repo TechDirect response includes fixed versions", /"fixedVersion"/.test(tdText));
  check("scan_repo TechDirect scanned the whole tree (>250 files)", (tdReport?.counts?.filesScanned ?? 0) > 250, `filesScanned=${tdReport?.counts?.filesScanned}`);

  // 5. scan_repo GitSecure — 3/F, 6 secrets counted; the public-only
  // proof: a repo WITH findings must still leak no file/line/fragment.
  console.log("  calling scan_repo Squ1zM0/GitSecure (live scan, has known-fake findings)...");
  const gs = await client.callTool(
    { name: "scan_repo", arguments: { owner: "Squ1zM0", repo: "GitSecure" } },
    undefined,
    { timeout: SCAN_TIMEOUT_MS },
  );
  check("scan_repo GitSecure is not an error", !gs.isError, toolText(gs).slice(0, 200));
  // Phase 16: a cold self-scan takes ~52 s end to end (clone + walk),
  // longer than the 40 s API_FAST_PATH_WAIT_MS budget, so scan_repo
  // legitimately answers "still running" with a cursor — the tool's
  // documented contract (see src/lib/mcp.ts fullScan). Follow it with
  // resume_scan until the full report arrives instead of assuming one
  // call finishes; a warm cache usually completes in one call.
  let gsText = toolText(gs);
  let gsResumed = false;
  const tryParseReport = (text: string) => {
    try {
      return JSON.parse(text) as { score?: number; grade?: string; counts?: Record<string, number>; kind?: string };
    } catch {
      return null;
    }
  };
  for (let attempt = 0; attempt < 6 && tryParseReport(gsText) === null; attempt++) {
    const m = /cursor ([A-Za-z0-9_\-=]+)/.exec(gsText);
    if (!m) break;
    console.log(`  scan_repo still running — resuming via resume_scan (attempt ${attempt + 1})...`);
    const rs = await client.callTool(
      { name: "resume_scan", arguments: { cursor: m[1] } },
      undefined,
      { timeout: SCAN_TIMEOUT_MS },
    );
    gsText = toolText(rs);
    gsResumed = true;
  }
  if (gsResumed) check("scan_repo GitSecure still-running cursor resumes to a full report (Phase 16)", tryParseReport(gsText)?.kind === "full", gsText.slice(0, 200));
  let gsReport: { score?: number; grade?: string; counts?: Record<string, number>; kind?: string } | null = null;
  try {
    gsReport = JSON.parse(gsText) as typeof gsReport;
  } catch {
    gsReport = null;
  }
  check("scan_repo GitSecure returns parseable JSON", gsReport !== null);
  // Score is STILL 0/F in Phase 13 (was 0/F in Phase 5/10/11/12, for the
  // old reason: secrets deducted at full weight, then vulns 547). The
  // Phase 12 rule cuts the secrets deduction 384 -> 8 (32 test keys at
  // weight 0, 2 uncertain at half), and Phase 13 fixed the
  // vulnerabilities for real (197 -> 73, deduction 547 -> 206), but
  // posture 84 + unpinned 4 plus the deliberately kept-vulnerable
  // fixtures still floor the total at 302 — see
  // test-results/phase13-vuln-inventory.md and
  // scripts/test-deps-phase13.ts. Phase 13: 34 secrets, not 32 —
  // history grew to 27 commits (see the header note); the count drifts
  // with history, the grade does not.
  // Phase 14: the secrets deduction is now 0, not 8, and the total is
  // 294, not 302 — the 2 uncertain findings are gone, not relabelled
  // by hand: the Bug 2 fix (docs/prose mentions are not usage) removes
  // the only non-test references keeping the test-scanner.ts:104 and
  // test-usage-phase11.ts:333 `api_key` fixtures uncertain, so all 34
  // triage likely-test-key; the Bug 1 fix (history usage corpus now
  // actually reads the HEAD files) means their history copies are no
  // longer false dead ends either — they carry test-only references.
  // Score stays 0/F on vulns 206 + posture 84 + unpinned 4 alone.
  // Phase 14, post-push (measured live 2026-11-26, remote head
  // b156ece6): the fixture migration + SECURITY.md + Dependabot
  // cleared the rest for real — 0 vulnerabilities, 0 posture issues,
  // 0 unpinned deps, so the live self-scan is 100/A with
  // scoreDetail {secrets 0, vulns 0, posture 0, unpinned 0,
  // excluded 39, wouldBeScore 0}. Secrets are 39, not 37: the +2 are
  // quoted strings in the gitleaks independent-check doc
  // (test-results/independent-check/gitleaks-2026-11-27.md), first
  // counted in Phase 18. All 39 triage likely-test-key.
  // Phase 22 follow-ups (predicted by the local probe running the real
  // scan functions, to be confirmed live): 59, not 39. The +20 are the
  // leakferret widened hardcoded-password keywords (token, private_key
  // and the rest) firing on fake-secret assignments in test and fixture
  // files only, HEAD 29 plus history 30 over 87 commits.
  // All 59 triage likely-test-key, so the score stays 100/A.
  // Dec 13, 2026: fake-repo and fake-repo-tier2 fixture dirs removed
  // from the repo (OSV drift flagged the committed Django pin);
  // config.js carried 2 HEAD findings, so 57 total: HEAD 27 plus
  // history 30. Fixtures are generated at test time now.
  check("scan_repo GitSecure score 100 / grade A (Phase 22 follow-ups: 57 secrets, all test keys, 0 vulns, 0 posture — see header note)", gsReport?.score === 100 && gsReport?.grade === "A", `got ${gsReport?.score}/${gsReport?.grade}`);
  check("scan_repo GitSecure counts 57 secrets", gsReport?.counts?.secrets === 57, `got ${gsReport?.counts?.secrets}`);
  check("scan_repo GitSecure counts 0 vulnerabilities (Phase 14: was 73)", gsReport?.counts?.vulnerabilities === 0, `got ${gsReport?.counts?.vulnerabilities}`);
  // Phase 14 dogfood: all 57 known-fake fixture secrets triage
  // likely-test-key; the 2 formerly uncertain `api_key` fixtures
  // (test-scanner.ts:104, test-usage-phase11.ts:333) are test keys
  // now that docs/prose mentions no longer count as usage — and the
  // honest split must say so.
  const gsFull = gsReport as { secrets?: { triage?: { verdict?: string }; usage?: { deadEnd?: boolean } }[]; scoreDetail?: { secretsDeduction?: number; wouldBeScore?: number; secretsExcluded?: number; secretsHalfWeight?: number; vulnDeduction?: number; postureDeduction?: number; unpinnedDeduction?: number } } | null;
  const gsTestKeys = gsFull?.secrets?.filter((s) => s.triage?.verdict === "likely-test-key").length ?? -1;
  const gsUncertain = gsFull?.secrets?.filter((s) => s.triage?.verdict === "uncertain").length ?? -1;
  check("scan_repo GitSecure: all 57 secrets triage likely-test-key, 0 uncertain (Phase 14)", gsFull?.secrets?.length === 57 && gsTestKeys === 57 && gsUncertain === 0, `test keys ${gsTestKeys}, uncertain ${gsUncertain} of ${gsFull?.secrets?.length ?? "?"}`);
  check("scan_repo GitSecure: counts.testKeySecrets is 57", gsReport?.counts?.testKeySecrets === 57, `got ${gsReport?.counts?.testKeySecrets}`);
  check("scan_repo GitSecure: scoreDetail carries the Phase 14 breakdown (secrets 0, vulns 0, posture 0, unpinned 0, wouldBe 0, excluded 57, half 0)", gsFull?.scoreDetail?.secretsDeduction === 0 && gsFull?.scoreDetail?.wouldBeScore === 0 && gsFull?.scoreDetail?.secretsExcluded === 57 && gsFull?.scoreDetail?.secretsHalfWeight === 0 && gsFull?.scoreDetail?.vulnDeduction === 0 && gsFull?.scoreDetail?.postureDeduction === 0 && gsFull?.scoreDetail?.unpinnedDeduction === 0, JSON.stringify(gsFull?.scoreDetail));
  // Phase 11 dogfood: every secret finding in the MCP response
  // carries usage alongside triage (HEAD findings from scanHead,
  // history findings from the git-path HEAD corpus).
  check(
    "scan_repo GitSecure: every secret carries a usage annotation",
    (gsFull?.secrets?.length ?? 0) === 57 && (gsFull?.secrets ?? []).every((s) => s.usage !== undefined && typeof s.usage.deadEnd === "boolean"),
    `usage on ${(gsFull?.secrets ?? []).filter((s) => s.usage !== undefined).length} of ${gsFull?.secrets?.length ?? "?"} secrets`,
  );
  check("scan_repo GitSecure kind is full", gsReport?.kind === "full");
  // Full detail IS present now: file names, line numbers, fragments.
  check("scan_repo GitSecure response carries file names (full detail)", gsText.includes("tests/fixtures"));
  check("scan_repo GitSecure response carries redacted fragments", gsText.includes("fragment"));
  // But no FULL fake secret may ever appear — the redaction rule is
  // unchanged. Fake secrets assembled from fragments at runtime (never
  // literal — GitHub push protection blocks literal secret patterns).
  const FAKE = "FAKE";
  const fakeSecrets = [
    "https://discord.com/api/webhooks/" + "123456789012345678/" + FAKE.repeat(6) + "123456",
    "AKIA" + "IOSFODNN7EXAMPLE",
    "ghp_" + FAKE.repeat(8) + "1234",
    "sk_live_" + FAKE.repeat(6) + "12",
    "sk-proj-" + FAKE.repeat(7),
    "hunter2hunter2",
  ];
  for (const secret of fakeSecrets) {
    check(`scan_repo GitSecure response contains no full fake secret (${secret.slice(0, 18)}…)`, !gsText.includes(secret));
  }

  // 5b. get_report returns the same public shape.
  const gr = await client.callTool(
    { name: "get_report", arguments: { owner: "Squ1zM0", repo: "TechDirect" } },
    undefined,
    { timeout: SCAN_TIMEOUT_MS },
  );
  let grReport: { score?: number; grade?: string; kind?: string } | null = null;
  try {
    grReport = JSON.parse(toolText(gr)) as typeof grReport;
  } catch {
    grReport = null;
  }
  check("get_report TechDirect returns the full report (66/C)", !gr.isError && grReport?.kind === "full" && grReport?.score === 66 && grReport?.grade === "C", toolText(gr).slice(0, 200));

  // 5c. resume_scan: a bogus cursor is a plain-English error, never a
  // crash — the cursor protocol's failure mode, proved over MCP.
  const rsBad = await client.callTool({ name: "resume_scan", arguments: { cursor: "!!!not-a-cursor!!!" } });
  const rsBadText = toolText(rsBad);
  check("resume_scan with a bogus cursor is a tool error", !!rsBad.isError);
  check("resume_scan bogus-cursor error is plain English", /doesn't look right|fresh scan/i.test(rsBadText), rsBadText.slice(0, 200));
  check("resume_scan bogus-cursor error has no stack trace", !looksLikeStackTrace(rsBadText), rsBadText.slice(0, 200));
  const resumeTool = toolsByName.get("resume_scan");
  const resumeProps = (resumeTool?.inputSchema as { properties?: Record<string, unknown> }).properties ?? {};
  check("resume_scan takes a cursor input", "cursor" in resumeProps);

  // 6. Plain-English errors, never a stack trace.
  const bad = await client.callTool({ name: "scan_repo", arguments: { owner: "bad owner!", repo: "x" } });
  const badText = toolText(bad);
  check("bad owner/repo format is a tool error", !!bad.isError);
  check("bad owner/repo error is plain English", /letters, numbers/i.test(badText), badText.slice(0, 200));
  check("bad owner/repo error has no stack trace", !looksLikeStackTrace(badText), badText.slice(0, 200));

  const missing = await client.callTool(
    { name: "scan_repo", arguments: { owner: "Squ1zM0", repo: "NoSuchRepo12345" } },
    undefined,
    { timeout: SCAN_TIMEOUT_MS },
  );
  const missingText = toolText(missing);
  check("missing repo is a tool error", !!missing.isError);
  check("missing repo error is plain English (not found / private)", /not found|private/i.test(missingText), missingText.slice(0, 200));
  check("missing repo error has no stack trace", !looksLikeStackTrace(missingText), missingText.slice(0, 200));

  // 7. Config snippets on the human pages are valid JSON.
  for (const s of MCP_SNIPPETS) {
    let valid = false;
    try {
      const parsed = JSON.parse(s.json) as Record<string, unknown>;
      const servers = (parsed.mcpServers ?? parsed.servers) as Record<string, { url?: string; serverUrl?: string }> | undefined;
      valid = !!servers?.gitsecure && !!((servers.gitsecure as { url?: string }).url ?? (servers.gitsecure as { serverUrl?: string }).serverUrl);
    } catch {
      valid = false;
    }
    check(`config snippet for ${s.client} is valid JSON pointing at /mcp`, valid, s.json);
  }

  // 8. GET /mcp content negotiation: HTML gets the guide page, anything
  // else goes to the MCP transport and is refused with a 4xx. 406 =
  // the transport wants text/event-stream for a stream it cannot open
  // statelessly; 405 is the same refusal on other SDK versions.
  // The Accept below is explicit (application/json, not HTML) so the
  // check exercises the endpoint path, not the page.
  const getRes = await fetch(MCP_URL, { headers: { Accept: "application/json" } });
  check("GET /mcp without HTML Accept answers 4xx (stateless, no SSE stream)", getRes.status === 405 || getRes.status === 406, `got ${getRes.status}`);

  // 8b. The guide page: GET with Accept text/html returns 200 HTML
  // carrying the end-to-end site tour.
  const getHtml = await fetch(MCP_URL, { headers: { Accept: "text/html" } });
  const guideHtml = await getHtml.text();
  check("GET /mcp with Accept text/html returns 200 HTML", getHtml.ok && (getHtml.headers.get("content-type") ?? "").includes("text/html"), `got ${getHtml.status}`);
  check("guide page response varies on Accept (edge cache must not serve it to MCP clients)", (getHtml.headers.get("vary") ?? "").toLowerCase().includes("accept"), `vary=${getHtml.headers.get("vary")}`);
  check("guide page response varies on Origin (edge cache must not serve the cached guide to an off-site Origin)", (getHtml.headers.get("vary") ?? "").toLowerCase().includes("origin"), `vary=${getHtml.headers.get("vary")}`);
  check("guide page names the four MCP tools", ["scan_repo", "get_report", "resume_scan", "list_checks"].every((t) => guideHtml.includes(t)), guideHtml.slice(0, 200));
  check("guide page carries the MCP config snippets", guideHtml.includes("https://git-secure.com/mcp") && guideHtml.includes("mcpServers"), "no mcpServers snippet found");
  check("guide page links the example reports", ["/Squ1zM0/GitSecure", "/Squ1zM0/TechDirect", "/torvalds/linux", "/DefinitelyTyped/DefinitelyTyped", "/actions/checkout"].every((u) => guideHtml.includes(u)));
  check("guide page lists every scan route", ["/api/scan/start", "/api/scan/chunk", "/api/scan/{owner}/{repo}"].every((r) => guideHtml.includes(r)));
  check("guide page states the no-storage promise", /never shown in full/i.test(guideHtml) && /never stored in full/i.test(guideHtml) && /cached for up to 7 days/i.test(guideHtml));
  check("guide page has no em dashes", !guideHtml.includes("\u2014"));

  // 8c. Origin validation (Phase 25): an absent Origin and the
  // site's own origins are allowed; any other Origin is a plain 403,
  // before the transport or the rate limit sees it. The plain-GET
  // check above already proves the absent-Origin case.
  const evilGet = await fetch(MCP_URL, { headers: { Accept: "application/json", Origin: "https://evil.example" } });
  check("GET /mcp with an off-site Origin answers 403", evilGet.status === 403, `got ${evilGet.status}`);
  const evilGuide = await fetch(MCP_URL, { headers: { Accept: "text/html", Origin: "https://evil.example" } });
  check("GET /mcp guide with an off-site Origin answers 403", evilGuide.status === 403, `got ${evilGuide.status}`);
  const ownGet = await fetch(MCP_URL, { headers: { Accept: "application/json", Origin: "https://git-secure.com" } });
  check("GET /mcp with the site Origin answers 4xx (transport, not 403)", ownGet.status === 405 || ownGet.status === 406, `got ${ownGet.status}`);
  const wwwGet = await fetch(MCP_URL, { headers: { Accept: "application/json", Origin: "https://www.git-secure.com" } });
  check("GET /mcp with the www Origin answers 4xx (transport, not 403)", wwwGet.status === 405 || wwwGet.status === 406, `got ${wwwGet.status}`);
  const evilApi = await fetch(`${BASE}/api/mcp`, { headers: { Accept: "application/json", Origin: "https://evil.example" } });
  check("GET /api/mcp with an off-site Origin answers 403", evilApi.status === 403, `got ${evilApi.status}`);
  const evilPost = await fetch(MCP_URL, { method: "POST", headers: { "Content-Type": "application/json", Origin: "https://evil.example" }, body: "{}" });
  check("POST /mcp with an off-site Origin answers 403", evilPost.status === 403, `got ${evilPost.status}`);

  await client.close();
  console.log(`\nMCP test: ${passed} checks passed${process.exitCode ? " (FAILURES above)" : ""}.`);
}

main().catch((err) => {
  console.error("MCP test failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
