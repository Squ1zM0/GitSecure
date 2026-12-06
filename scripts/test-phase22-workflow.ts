// Phase 22 tests: GitHub Actions workflow risks (workflow-risks.ts):
// cache poisoning across the jactionlint per-action table, and token
// permissions missing entirely. Run: npx tsx scripts/test-phase22-workflow.ts
//
// Fixture discipline (Phase 14): no literal secret-pattern string is
// committed anywhere in this file. The pull request controlled
// expressions are assembled from fragments at runtime so the
// self-scan check at the end proves the file is clean.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanTextForCiRisks } from "../src/lib/ci-risks";
import { scanTextForCodeRisks } from "../src/lib/code-risks";
import { scanTextForWorkflowRisks } from "../src/lib/workflow-risks";
import type { PostureIssue } from "../src/lib/types";

function j(...parts: string[]): string {
  return parts.join("");
}

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

const WF = ".github/workflows/ci.yml";

const has = (list: PostureIssue[], id: string): boolean =>
  list.some((f) => f.id.startsWith(`workflow-${id}-`));
const ofRule = (list: PostureIssue[], id: string): PostureIssue[] =>
  list.filter((f) => f.id.startsWith(`workflow-${id}-`));

// Pull request controlled expressions, assembled so no literal
// interpolation sits in this file.
const exprPrNumber = j("${{ github.event.pull_request", ".number }}");
const exprHeadRef = j("${{ github.", "head_ref }}");
const exprPrHeadSha = j("${{ github.event.pull_request", ".head.sha }}");

function workflow(trigger: string[], body: string[]): string {
  return ["name: CI", ...trigger, "jobs:", "  test:", "    runs-on: ubuntu-latest", "    steps:", ...body, ""].join("\n");
}

const ON_PR = ["on: [pull_request]"];
/** pull_request_target workflow with a job permissions block, so the
 *  cache rule is tested in isolation from the permissions rule. */
function workflowPrt(body: string[]): string {
  return ["name: CI", "on: [pull_request_target]", "jobs:", "  test:", "    runs-on: ubuntu-latest", "    permissions:", "      contents: read", "    steps:", ...body, ""].join("\n");
}

const ON_PRT = ["on: [pull_request_target]"];
const ON_PUSH = ["on: [push]"];
const ON_PRT_BLOCK = ["on:", "  pull_request_target:"];

/** A uses: step with a with: block. withLines are full lines. */
function usesWith(spec: string, withLines: string[]): string[] {
  return [`      - uses: ${spec}`, "        with:", ...withLines];
}

// ---------------------------------------------------------------------------
// 1. Cache poisoning: explicit key with a pull request controlled value
// ---------------------------------------------------------------------------

const cacheRestoreKeysHit = workflow(ON_PR, usesWith("actions/cache@v4", [
  "          path: ~/.cache",
  `          restore-keys: cache-${exprHeadRef}-`,
]));
const cacheRestoreKeysFindings = scanTextForWorkflowRisks({ path: WF, content: cacheRestoreKeysHit });
check(
  "cache: restore-keys with head_ref flagged",
  has(cacheRestoreKeysFindings, "cache-poisoning-key") &&
    ofRule(cacheRestoreKeysFindings, "cache-poisoning-key")[0].severity === "high" &&
    ofRule(cacheRestoreKeysFindings, "cache-poisoning-key")[0].category === "actions" &&
    ofRule(cacheRestoreKeysFindings, "cache-poisoning-key")[0].line === 10,
  cacheRestoreKeysFindings.map((f) => `${f.id}@${f.line}`).join("; "),
);

const cacheRestoreKeysBlock = workflow(ON_PR, usesWith("actions/cache@v4", [
  "          path: ~/.cache",
  "          restore-keys: |",
  `            cache-${exprHeadRef}-`,
]));
check(
  "cache: block scalar restore-keys with head_ref flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: cacheRestoreKeysBlock }), "cache-poisoning-key"),
);

const cacheRestoreKeysClean = workflow(ON_PR, usesWith("actions/cache@v4", [
  "          path: ~/.cache",
  "          restore-keys: cache-${{ runner.os }}-node-",
]));
check(
  "cache: safe restore-keys is clean",
  scanTextForWorkflowRisks({ path: WF, content: cacheRestoreKeysClean }).length === 0,
);

// actions/cache key: is already covered by scan.ts
// (actions-cache-poisoning), so this scanner must not repeat it.
const cacheKeyCovered = workflow(ON_PR, usesWith("actions/cache@v4", [
  "          path: ~/.cache",
  `          key: cache-${exprHeadRef}`,
]));
check(
  "cache: key with head_ref is not re-flagged here (Phase 20 covers it)",
  scanTextForWorkflowRisks({ path: WF, content: cacheKeyCovered }).length === 0,
);

const rustCacheKeyHit = workflow(ON_PR, usesWith("swatinem/rust-cache@v2", [
  `          key: rust-${exprPrHeadSha}`,
]));
check(
  "cache: rust-cache key with PR sha flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: rustCacheKeyHit }), "cache-poisoning-key"),
);

const rustCacheKeyClean = workflow(ON_PR, usesWith("swatinem/rust-cache@v2", [
  "          key: rust-${{ runner.os }}-cargo",
]));
check(
  "cache: rust-cache key without PR values is clean",
  scanTextForWorkflowRisks({ path: WF, content: rustCacheKeyClean }).length === 0,
);

const buildPushHit = workflow(ON_PR, usesWith("docker/build-push-action@v6", [
  "          context: .",
  `          cache-from: type=gha,scope=${exprHeadRef}`,
]));
check(
  "cache: build-push-action cache-from gha with head_ref flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: buildPushHit }), "cache-poisoning-key"),
);

const buildPushClean = workflow(ON_PR, usesWith("docker/build-push-action@v6", [
  "          context: .",
  "          cache-from: type=gha,scope=main-build",
]));
check(
  "cache: build-push-action cache-from gha with safe scope is clean",
  scanTextForWorkflowRisks({ path: WF, content: buildPushClean }).length === 0,
);

const buildPushRegistry = workflow(ON_PR, usesWith("docker/build-push-action@v6", [
  "          context: .",
  `          cache-from: type=registry,ref=example.com/cache:${exprPrNumber}`,
]));
check(
  "cache: build-push-action cache-from registry is clean (not gha cache)",
  scanTextForWorkflowRisks({ path: WF, content: buildPushRegistry }).length === 0,
);

// ---------------------------------------------------------------------------
// 2. Cache poisoning: cache-restoring step in a pull_request_target workflow
// ---------------------------------------------------------------------------

const nodePrt = workflowPrt(usesWith("actions/setup-node@v4", ["          cache: npm"]));
check(
  "cache: setup-node with cache on pull_request_target flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: nodePrt }), "cache-poisoning-privileged"),
);

const nodePr = workflow(ON_PR, usesWith("actions/setup-node@v4", ["          cache: npm"]));
check(
  "cache: setup-node with cache on pull_request is clean",
  scanTextForWorkflowRisks({ path: WF, content: nodePr }).length === 0,
);

const nodeNoCache = workflowPrt(["      - uses: actions/setup-node@v4"]);
check(
  "cache: setup-node without cache input on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: nodeNoCache }).length === 0,
);

const nodePush = workflow(ON_PUSH, usesWith("actions/setup-node@v4", ["          cache: npm"]));
check(
  "cache: setup-node with cache on push is clean",
  scanTextForWorkflowRisks({ path: WF, content: nodePush }).length === 0,
);

const goV4 = workflowPrt(["      - uses: actions/setup-go@v4"]);
check(
  "cache: setup-go v4 on pull_request_target flagged (caching on by default since v4)",
  has(scanTextForWorkflowRisks({ path: WF, content: goV4 }), "cache-poisoning-privileged"),
);

const goV3 = workflowPrt(["      - uses: actions/setup-go@v3"]);
check(
  "cache: setup-go v3 on pull_request_target is clean (caching off by default)",
  scanTextForWorkflowRisks({ path: WF, content: goV3 }).length === 0,
);

const goV5Off = workflowPrt(usesWith("actions/setup-go@v5", ["          cache: false"]));
check(
  "cache: setup-go v5 with cache false on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: goV5Off }).length === 0,
);

const goV3On = workflowPrt(usesWith("actions/setup-go@v3", ["          cache: true"]));
check(
  "cache: setup-go v3 with cache true on pull_request_target flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: goV3On }), "cache-poisoning-privileged"),
);

const pythonPrt = workflowPrt(usesWith("actions/setup-python@v5", ["          cache: pip"]));
check(
  "cache: setup-python with cache on pull_request_target flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: pythonPrt }), "cache-poisoning-privileged"),
);

const javaPrt = workflowPrt(usesWith("actions/setup-java@v4", ["          cache: maven"]));
check(
  "cache: setup-java with cache on pull_request_target flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: javaPrt }), "cache-poisoning-privileged"),
);

const dotnetPrt = workflowPrt(usesWith("actions/setup-dotnet@v4", ["          cache: true"]));
check(
  "cache: setup-dotnet with cache on pull_request_target flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: dotnetPrt }), "cache-poisoning-privileged"),
);

const dotnetNoCache = workflowPrt(["      - uses: actions/setup-dotnet@v4"]);
check(
  "cache: setup-dotnet without cache input on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: dotnetNoCache }).length === 0,
);

const rubyPrt = workflowPrt(usesWith("ruby/setup-ruby@v1", ["          bundler-cache: true"]));
check(
  "cache: setup-ruby with bundler-cache on pull_request_target flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: rubyPrt }), "cache-poisoning-privileged"),
);

const rubyNoCache = workflowPrt(["      - uses: ruby/setup-ruby@v1"]);
check(
  "cache: setup-ruby without bundler-cache on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: rubyNoCache }).length === 0,
);

const uvPrt = workflowPrt(["      - uses: astral-sh/setup-uv@v4"]);
check(
  "cache: setup-uv on pull_request_target flagged (caching on by default)",
  has(scanTextForWorkflowRisks({ path: WF, content: uvPrt }), "cache-poisoning-privileged"),
);

const uvOff = workflowPrt(usesWith("astral-sh/setup-uv@v4", ["          enable-cache: false"]));
check(
  "cache: setup-uv with enable-cache false on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: uvOff }).length === 0,
);

const gradlePrt = workflowPrt(["      - uses: gradle/actions/setup-gradle@v3"]);
check(
  "cache: setup-gradle on pull_request_target flagged (caching on by default)",
  has(scanTextForWorkflowRisks({ path: WF, content: gradlePrt }), "cache-poisoning-privileged"),
);

const gradleOff = workflowPrt(usesWith("gradle/actions/setup-gradle@v3", ["          cache-disabled: true"]));
check(
  "cache: setup-gradle with cache-disabled on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: gradleOff }).length === 0,
);

const bunPrt = workflowPrt(["      - uses: oven-sh/setup-bun@v2"]);
check(
  "cache: setup-bun on pull_request_target flagged (binary cache on by default)",
  has(scanTextForWorkflowRisks({ path: WF, content: bunPrt }), "cache-poisoning-privileged"),
);

const bunOff = workflowPrt(usesWith("oven-sh/setup-bun@v2", ["          no-cache: true"]));
check(
  "cache: setup-bun with no-cache on pull_request_target is clean",
  scanTextForWorkflowRisks({ path: WF, content: bunOff }).length === 0,
);

const rustPrt = workflowPrt(["      - uses: swatinem/rust-cache@v2"]);
check(
  "cache: rust-cache on pull_request_target flagged (caching is its purpose)",
  has(scanTextForWorkflowRisks({ path: WF, content: rustPrt }), "cache-poisoning-privileged"),
);

const nodePrtBlock = workflow(ON_PRT_BLOCK, usesWith("actions/setup-node@v4", ["          cache: npm"]));
check(
  "cache: block form pull_request_target trigger is detected",
  has(scanTextForWorkflowRisks({ path: WF, content: nodePrtBlock }), "cache-poisoning-privileged"),
);

// ---------------------------------------------------------------------------
// 3. Token permissions: no permissions block at all
// ---------------------------------------------------------------------------

const prtNoPerms = workflow(ON_PRT, ["      - run: echo hello"]);
const prtNoPermsFindings = scanTextForWorkflowRisks({ path: WF, content: prtNoPerms });
check(
  "perms: pull_request_target with no permissions block flagged",
  has(prtNoPermsFindings, "missing-permissions-prt") &&
    ofRule(prtNoPermsFindings, "missing-permissions-prt")[0].severity === "high" &&
    ofRule(prtNoPermsFindings, "missing-permissions-prt")[0].line === 2,
  prtNoPermsFindings.map((f) => `${f.id}@${f.line}`).join("; "),
);

const prtJobPerms = [
  "name: CI",
  "on: [pull_request_target]",
  "jobs:",
  "  test:",
  "    runs-on: ubuntu-latest",
  "    permissions:",
  "      contents: read",
  "    steps:",
  "      - run: echo hello",
  "",
].join("\n");
check(
  "perms: pull_request_target with job permissions is clean",
  scanTextForWorkflowRisks({ path: WF, content: prtJobPerms }).length === 0,
);

const prtCheckout = workflowPrt(["      - uses: actions/checkout@v4"]);
check(
  "perms: pull_request_target with checkout is not re-flagged here (Phase 19 covers it)",
  scanTextForWorkflowRisks({ path: WF, content: prtCheckout }).length === 0,
);

const prtBlockNoPerms = workflow(ON_PRT_BLOCK, ["      - run: echo hello"]);
check(
  "perms: block form pull_request_target with no permissions flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: prtBlockNoPerms }), "missing-permissions-prt"),
);

const createPrNoPerms = workflow(ON_PR, ["      - uses: peter-evans/create-pull-request@v6"]);
const createPrFindings = scanTextForWorkflowRisks({ path: WF, content: createPrNoPerms });
check(
  "perms: create-pull-request with no permissions block flagged",
  has(createPrFindings, "missing-permissions-action") &&
    ofRule(createPrFindings, "missing-permissions-action")[0].severity === "medium" &&
    ofRule(createPrFindings, "missing-permissions-action")[0].line === 7,
  createPrFindings.map((f) => `${f.id}@${f.line}`).join("; "),
);

const createPrJobPerms = [
  "name: CI",
  "on: [pull_request]",
  "jobs:",
  "  test:",
  "    runs-on: ubuntu-latest",
  "    permissions:",
  "      contents: write",
  "      pull-requests: write",
  "    steps:",
  "      - uses: peter-evans/create-pull-request@v6",
  "",
].join("\n");
check(
  "perms: create-pull-request with job permissions is clean",
  scanTextForWorkflowRisks({ path: WF, content: createPrJobPerms }).length === 0,
);

const createPrWorkflowPerms = [
  "name: CI",
  "on: [pull_request]",
  "permissions:",
  "  contents: write",
  "  pull-requests: write",
  "jobs:",
  "  test:",
  "    runs-on: ubuntu-latest",
  "    steps:",
  "      - uses: peter-evans/create-pull-request@v6",
  "",
].join("\n");
check(
  "perms: create-pull-request with workflow permissions is clean",
  scanTextForWorkflowRisks({ path: WF, content: createPrWorkflowPerms }).length === 0,
);

const checkoutOnly = workflow(ON_PR, ["      - uses: actions/checkout@v4"]);
check(
  "perms: checkout alone with no permissions is clean (not a token-write action)",
  scanTextForWorkflowRisks({ path: WF, content: checkoutOnly }).length === 0,
);

const scriptNoPerms = workflow(ON_PR, ["      - uses: actions/github-script@v7"]);
check(
  "perms: github-script with no permissions block flagged",
  has(scanTextForWorkflowRisks({ path: WF, content: scriptNoPerms }), "missing-permissions-action"),
);

const twoJobs = [
  "name: CI",
  "on: [pull_request]",
  "jobs:",
  "  a:",
  "    runs-on: ubuntu-latest",
  "    permissions:",
  "      contents: write",
  "    steps:",
  "      - uses: peter-evans/create-pull-request@v6",
  "  b:",
  "    runs-on: ubuntu-latest",
  "    steps:",
  "      - uses: stefanzweifel/git-auto-commit-action@v5",
  "",
].join("\n");
const twoJobsFindings = scanTextForWorkflowRisks({ path: WF, content: twoJobs });
check(
  "perms: only the job without permissions is flagged",
  ofRule(twoJobsFindings, "missing-permissions-action").length === 1 &&
    ofRule(twoJobsFindings, "missing-permissions-action")[0].line === 13,
  twoJobsFindings.map((f) => `${f.id}@${f.line}`).join("; "),
);

check(
  "workflow: non-workflow file returns nothing",
  scanTextForWorkflowRisks({ path: "notes.txt", content: cacheRestoreKeysHit }).length === 0,
);
check(
  "workflow: empty content returns nothing",
  scanTextForWorkflowRisks({ path: WF, content: "" }).length === 0,
);

// ---------------------------------------------------------------------------
// Self-scan: this file must not trip any of the detectors it tests.
// The workflow checks run the file's own text through the scanner
// under a workflow path, so a literal pattern sitting in a fixture
// would fail here.
// ---------------------------------------------------------------------------

const selfPath = fileURLToPath(import.meta.url);
const selfContent = readFileSync(selfPath, "utf8");
const selfCodeRisks = scanTextForCodeRisks({ path: selfPath, content: selfContent });
const selfCiRisks = scanTextForCiRisks({ path: selfPath, content: selfContent });
const selfWorkflow = scanTextForWorkflowRisks({ path: ".github/workflows/self.yml", content: selfContent });
check(
  "self-scan: this test file is clean",
  selfCodeRisks.length === 0 && selfCiRisks.length === 0 && selfWorkflow.length === 0,
  [...selfCodeRisks, ...selfCiRisks, ...selfWorkflow].map((f) => `${f.id} line ${f.line}`).join("; "),
);

check("self-scan: no em dash in this file", !selfContent.includes("\u2014"));
check("self-scan: no literal secrets reference in this file", !/\$\{\{\s*secrets\./.test(selfContent));

const allFindings = [
  ...cacheRestoreKeysFindings,
  ...prtNoPermsFindings,
  ...createPrFindings,
  ...twoJobsFindings,
];
check(
  "self-scan: no em dash in any finding copy",
  allFindings.length > 0 && allFindings.every((f) => !/\u2014/.test(f.title + f.detail + f.fix)),
  allFindings.map((f) => f.title).join("; "),
);

const workflowSrc = readFileSync(fileURLToPath(new URL("../src/lib/workflow-risks.ts", import.meta.url)), "utf8");
check("self-scan: no em dash in workflow-risks source", !/\u2014/.test(workflowSrc));
check(
  "self-scan: workflow-risks source has no findings on itself",
  scanTextForWorkflowRisks({ path: ".github/workflows/self.yml", content: workflowSrc }).length === 0,
);

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
