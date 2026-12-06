// Phase 22: GitHub Actions workflow risks, ported as concepts from
// jactionlint (jdx/jactionlint, MIT): cache poisoning across its
// per-action cache table, and token permissions missing entirely.
// Static checks only. jactionlint's local workflow runner, which
// executes workflows in sandboxes, is never ported; only the rule
// concepts are reimplemented here, written fresh as GitSecure
// patterns.
//
// Line based, same shape as ci-risks.ts: a detector flags a dangerous
// pattern in a workflow step, with file, line, severity, and a short
// fix. Only files under .github/workflows/ are scanned.
//
// What is deliberately NOT in here (already covered by the Phase 19
// and 20 actions checks in scan.ts, or by infra.ts):
// - unpinned actions (infra.ts workflowFindings flags third-party
//   actions without a SHA pin as high, and first-party actions
//   without a version tag as medium; a first-party major tag such as
//   @v4 is a trusted pin by design, so it is not re-flagged here).
// - pull_request_target with checkout (scan.ts actions-pr-target).
// - permissions: write-all (scan.ts actions-write-all).
// - ${{ }} interpolation in run: blocks (scan.ts
//   actions-script-injection) and secrets passed to third-party
//   actions (scan.ts actions-secret-third-party).
// - actions/cache with a pull request controlled key:
//   (scan.ts actions-cache-poisoning). This file covers only the
//   restore-keys: half of that action, plus the other cache actions
//   in the jactionlint table.
// - a lockfile-aware unpinned check: jactionlint's lockfile is its
//   own format, not a GitHub standard, so there is nothing portable
//   to check against.

import type { PostureIssue, Severity } from "./types";

/** Only real workflow files are scanned. GitHub reads workflows
 *  only from this directory. */
function isWorkflowFile(path: string): boolean {
  return path.startsWith(".github/workflows/") && /\.ya?ml$/.test(path);
}

// A value a pull request author controls. github.head_ref is the
// fork branch name; every github.event.pull_request.* field comes
// from the pull request itself (number, title, head ref and sha,
// base ref). Other contexts in a key (runner.os, hashFiles of the
// lockfile, github.ref) are not attacker controlled content, so
// they never match.
const PR_CONTROLLED = /\$\{\{[^}]*github\.(?:event\.pull_request|head_ref)\b[^}]*\}\}/;

interface WithEntry {
  key: string;
  /** Text after the colon on the entry line, quotes stripped. */
  value: string;
  line: number;
  indent: number;
  /** Deeper-indented lines under the entry (block scalar values
   *  such as a multi-line restore-keys: list). */
  continuations: string[];
}

interface StepInfo {
  /** owner/action, lowercased, without the ref. */
  usesName: string;
  /** Ref as written after @, or null when there is none. */
  ref: string | null;
  usesLine: number;
  withEntries: WithEntry[];
}

function setUses(step: StepInfo, spec: string, lineNo: number): void {
  const at = spec.indexOf("@");
  step.usesName = (at >= 0 ? spec.slice(0, at) : spec).toLowerCase();
  step.ref = at >= 0 ? spec.slice(at + 1) : null;
  step.usesLine = lineNo;
}

/** Collect every step in the workflow: its uses: spec and the
 *  entries of its with: block. A step starts at a `- ` line and
 *  runs until a line at the same or lower indent. Blank and comment
 *  lines end nothing. */
function collectSteps(lines: string[]): StepInfo[] {
  const steps: StepInfo[] = [];
  let stepIndent: number | null = null;
  let cur: StepInfo | null = null;
  let withIndent: number | null = null;
  let entryIndent: number | null = null;
  let lastEntry: WithEntry | null = null;
  // A run: block's script lines are not YAML keys: a line in a
  // script that starts with `uses:` is shell text, not a step.
  let runIndent: number | null = null;
  const flushStep = () => {
    if (cur) steps.push(cur);
    cur = null;
    withIndent = null;
    entryIndent = null;
    lastEntry = null;
    runIndent = null;
  };
  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const line = raw.replace(/\r$/, "");
    if (/^\s*(#.*)?$/.test(line)) return;
    const indent = line.match(/^ */)?.[0].length ?? 0;
    const stepMatch = /^ *- +(.*)$/.exec(line);
    if (stepMatch && (stepIndent === null || indent <= stepIndent)) {
      if (stepIndent !== null) flushStep();
      stepIndent = indent;
      cur = { usesName: "", ref: null, usesLine: 0, withEntries: [] };
      const uses = /^uses:\s*["']?([^\s"'#]+)/.exec(stepMatch[1]);
      if (uses) setUses(cur, uses[1], lineNo);
      if (/^run:\s*(.*)$/.test(stepMatch[1])) runIndent = indent;
      return;
    }
    if (stepIndent === null) return;
    if (indent <= stepIndent) {
      flushStep();
      stepIndent = null;
      return;
    }
    if (runIndent !== null) {
      if (indent <= runIndent) runIndent = null;
      else return;
    }
    if (withIndent !== null) {
      if (indent <= withIndent) {
        withIndent = null;
        entryIndent = null;
        lastEntry = null;
      } else {
        if (entryIndent === null) entryIndent = indent;
        if (indent === entryIndent) {
          const m = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(line.trim());
          if (m) {
            lastEntry = {
              key: m[1],
              value: m[2].replace(/\s+#.*$/, "").trim(),
              line: lineNo,
              indent,
              continuations: [],
            };
            cur!.withEntries.push(lastEntry);
          } else {
            lastEntry = null;
          }
        } else if (indent > entryIndent && lastEntry) {
          lastEntry.continuations.push(line.trim());
        }
        return;
      }
    }
    if (cur && !cur.usesName) {
      const uses = /^\s*uses:\s*["']?([^\s"'#]+)/.exec(line);
      if (uses) {
        setUses(cur, uses[1], lineNo);
        return;
      }
    }
    if (/^\s*run:\s*(.*)$/.test(line)) {
      runIndent = indent;
      return;
    }
    if (/^\s*with:\s*(#.*)?$/.test(line)) {
      withIndent = indent;
      entryIndent = null;
      lastEntry = null;
    }
  });
  if (stepIndent !== null) flushStep();
  return steps;
}

function withInput(step: StepInfo, name: string): string | null {
  const entry = step.withEntries.find((e) => e.key.toLowerCase() === name);
  if (!entry) return null;
  return entry.value.replace(/^["']|["']$/g, "").trim();
}

function withBlock(step: StepInfo, name: string): { text: string; line: number } | null {
  const entry = step.withEntries.find((e) => e.key.toLowerCase() === name);
  if (!entry) return null;
  return { text: [entry.value, ...entry.continuations].join("\n"), line: entry.line };
}

/** True for a with: value that turns a feature on: any non-empty
 *  value that is not false, no, off or 0. */
function isTruthyInput(value: string | null): boolean {
  if (value === null) return false;
  const t = value.trim().toLowerCase();
  return t !== "" && t !== "false" && t !== "no" && t !== "off" && t !== "0";
}

function isFalseInput(value: string | null): boolean {
  if (value === null) return false;
  const t = value.trim().toLowerCase();
  return t === "false" || t === "no" || t === "off" || t === "0";
}

/** Major version of a ref such as v4 or v4.1.0, or null when the
 *  ref is not a version tag (branch name, full SHA, or missing). */
function refMajor(ref: string | null): number | null {
  if (!ref) return null;
  const m = /^v?(\d+)(?:\.\d+){0,2}$/.exec(ref.trim());
  return m ? parseInt(m[1], 10) : null;
}

// --- Cache poisoning (jactionlint rule_cache_poisoning table) ---

/** The per-action cache table, as enablement logic. Each entry
 *  answers one question: does this step restore a cache? The
 *  enablement input differs per action, and a few actions cache
 *  by default:
 *  - actions/setup-node, setup-python, setup-java, setup-dotnet:
 *    the `cache:` input turns caching on (off by default).
 *  - actions/setup-go: caching is on by default since v4, so v4+
 *    restores unless `cache: false`; older versions need
 *    `cache: true`. A ref that is not a version tag (branch, SHA,
 *    or missing) is treated as current, so caching on.
 *  - ruby/setup-ruby: `bundler-cache: true` turns caching on.
 *  - astral-sh/setup-uv: caching is on by default; only
 *    `enable-cache: false` turns it off.
 *  - gradle/actions/setup-gradle: caching is on by default; only
 *    `cache-disabled: true` turns it off.
 *  - oven-sh/setup-bun: the action caches the Bun executable
 *    itself; only `no-cache: true` turns that off. The cached
 *    artifact is only the binary, keyed by its download URL, so
 *    this is the weakest entry in the table.
 *  - swatinem/rust-cache: caching is the whole point of the
 *    action, so it always restores.
 *  actions/cache is not in this table: its key is explicit, so
 *  it is covered by the explicit-key rule below instead. */
function cacheEnabled(step: StepInfo): boolean {
  switch (step.usesName) {
    case "actions/setup-node":
    case "actions/setup-python":
    case "actions/setup-java":
    case "actions/setup-dotnet":
      return isTruthyInput(withInput(step, "cache"));
    case "actions/setup-go": {
      const cache = withInput(step, "cache");
      if (isFalseInput(cache)) return false;
      if (isTruthyInput(cache)) return true;
      const major = refMajor(step.ref);
      if (major === null) return true;
      return major >= 4;
    }
    case "ruby/setup-ruby":
      return isTruthyInput(withInput(step, "bundler-cache"));
    case "astral-sh/setup-uv":
      return !isFalseInput(withInput(step, "enable-cache"));
    case "gradle/actions/setup-gradle":
      return !isTruthyInput(withInput(step, "cache-disabled"));
    case "oven-sh/setup-bun":
      return !isTruthyInput(withInput(step, "no-cache"));
    case "swatinem/rust-cache":
      return true;
    default:
      return false;
  }
}

/** How to turn caching off for this step, for the fix text. Null
 *  when the action has no opt-out (it is a cache action). */
function cacheDisableHint(step: StepInfo): string | null {
  switch (step.usesName) {
    case "actions/setup-node":
    case "actions/setup-python":
    case "actions/setup-java":
    case "actions/setup-dotnet":
    case "actions/setup-go":
      return "add cache: false to the step";
    case "ruby/setup-ruby":
      return "add bundler-cache: false to the step";
    case "astral-sh/setup-uv":
      return "add enable-cache: false to the step";
    case "gradle/actions/setup-gradle":
      return "add cache-disabled: true to the step";
    case "oven-sh/setup-bun":
      return "add no-cache: true to the step";
    default:
      return null;
  }
}

/** An explicit cache key (or restore key, or cache-from scope)
 *  that contains a pull request controlled value. Returns the line
 *  of the key entry, or null. For actions/cache the `key:` input
 *  is already covered by scan.ts (actions-cache-poisoning), so
 *  only `restore-keys:` is checked for it; the same holds for
 *  actions/cache/restore. */
function explicitKeyHit(step: StepInfo): number | null {
  if (step.usesName === "actions/cache" || step.usesName === "actions/cache/restore") {
    const restoreKeys = withBlock(step, "restore-keys");
    if (restoreKeys && PR_CONTROLLED.test(restoreKeys.text)) return restoreKeys.line;
    return null;
  }
  if (step.usesName === "swatinem/rust-cache") {
    const key = withBlock(step, "key");
    if (key && PR_CONTROLLED.test(key.text)) return key.line;
    return null;
  }
  if (step.usesName === "docker/build-push-action") {
    const cacheFrom = withBlock(step, "cache-from");
    if (cacheFrom && /type\s*=\s*gha/.test(cacheFrom.text) && PR_CONTROLLED.test(cacheFrom.text)) return cacheFrom.line;
    return null;
  }
  return null;
}

/** Line number of the pull_request_target trigger, or 0 when the
 *  workflow does not run on it. Handles `on: [pull_request_target]`,
 *  `on: pull_request_target`, and the block form. */
function findPullRequestTarget(lines: string[]): number {
  let onIndent: number | null = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*(#.*)?$/.test(line)) continue;
    const indent = line.match(/^ */)?.[0].length ?? 0;
    const onMatch = /^(\s*)on\s*:\s*(.*)$/.exec(line);
    if (onMatch) {
      onIndent = onMatch[1].length;
      if (/\bpull_request_target\b/.test(onMatch[2])) return i + 1;
      continue;
    }
    if (onIndent === null) continue;
    if (indent <= onIndent) {
      onIndent = null;
      continue;
    }
    if (/^\s*pull_request_target\s*:/.test(line) || /^\s*-\s*pull_request_target\s*$/.test(line)) return i + 1;
  }
  return 0;
}

// --- Token permissions ---

/** Actions whose job is to write with the workflow token: opening
 *  or updating pull requests, posting comments, committing, or
 *  publishing releases. actions/github-script is first-party, but
 *  the script it runs is author controlled and commonly writes
 *  (comments, labels, releases), so it counts too. Plain read
 *  actions such as checkout, setup-*, upload-artifact and
 *  download-artifact are not in this list. */
const TOKEN_WRITE_ACTIONS = new Set([
  "peter-evans/create-pull-request",
  "peter-evans/create-or-update-comment",
  "actions/github-script",
  "endbug/add-and-commit",
  "stefanzweifel/git-auto-commit-action",
  "softprops/action-gh-release",
  "thollander/actions-comment-pull-request",
  "marocchino/sticky-pull-request-comment",
]);

interface JobInfo {
  name: string;
  line: number;
  hasPermissions: boolean;
  /** First token-write action use in the job, if any. */
  tokenWriteUse: { name: string; line: number } | null;
}

/** Jobs under the top-level `jobs:` key: each job's own
 *  permissions: block (indent 4) and whether any step uses a
 *  token-write action. */
function collectJobs(lines: string[]): JobInfo[] {
  const jobs: JobInfo[] = [];
  let inJobs = false;
  let cur: JobInfo | null = null;
  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const line = raw.replace(/\r$/, "");
    if (/^\s*(#.*)?$/.test(line)) return;
    const indent = line.match(/^ */)?.[0].length ?? 0;
    if (indent === 0) {
      if (/^jobs\s*:/.test(line)) {
        inJobs = true;
        cur = null;
      } else if (inJobs) {
        inJobs = false;
        cur = null;
      }
      return;
    }
    if (!inJobs) return;
    if (indent === 2) {
      const jobMatch = /^([A-Za-z0-9_][A-Za-z0-9_.-]*)\s*:/.exec(line.trim());
      if (jobMatch) {
        cur = { name: jobMatch[1], line: lineNo, hasPermissions: false, tokenWriteUse: null };
        jobs.push(cur);
      } else {
        cur = null;
      }
      return;
    }
    if (!cur) return;
    if (indent === 4 && /^\s*permissions\s*:/.test(line)) {
      cur.hasPermissions = true;
      return;
    }
    if (!cur.tokenWriteUse) {
      const uses = /^\s*(?:-\s*)?uses:\s*["']?([^\s"'#]+)/.exec(line);
      if (uses) {
        const at = uses[1].indexOf("@");
        const name = (at >= 0 ? uses[1].slice(0, at) : uses[1]).toLowerCase();
        if (TOKEN_WRITE_ACTIONS.has(name)) cur.tokenWriteUse = { name, line: lineNo };
      }
    }
  });
  return jobs;
}

/** Scan one workflow file for GitHub Actions risks. Returns no
 *  findings for files that are not workflow files. One finding per
 *  rule per line. */
export function scanTextForWorkflowRisks(file: { path: string; content: string }): PostureIssue[] {
  const findings: PostureIssue[] = [];
  if (!file.content) return findings;
  if (!isWorkflowFile(file.path)) return findings;
  const lines = file.content.split("\n");
  const prtLine = findPullRequestTarget(lines);
  const hasWorkflowPermissions = lines.some((l) => /^permissions\s*:/.test(l));
  const steps = collectSteps(lines);
  const seen = new Set<string>();
  const push = (ruleId: string, title: string, severity: Severity, detail: string, fix: string, line: number) => {
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      id: `workflow-${ruleId}-${file.path.replace(/[^A-Za-z0-9]/g, "-")}-${line}`,
      title,
      severity,
      detail,
      fix,
      category: "actions",
      file: file.path,
      line,
    });
  };

  // Cache poisoning: an explicit cache key built from a pull request
  // controlled value, or a cache-restoring step in a privileged
  // pull_request_target workflow. Both are high: a fork author can
  // plant code in the cache that later runs with the workflow token
  // and secrets. The per-action table and the version gate (setup-go
  // caching on by default since v4) follow jactionlint's
  // cache-poisoning rule.
  for (const step of steps) {
    const keyLine = explicitKeyHit(step);
    if (keyLine !== null) {
      push(
        "cache-poisoning-key",
        "Cache key can be poisoned from a pull request",
        "high",
        `${file.path} restores a cache with ${step.usesName} using a key built from a value a pull request author controls, so a fork author can poison the cache that later runs restore. jactionlint flags the same pattern in its cache-poisoning rule (per-action table).`,
        "Do not put pull request controlled values in a cache key, restore key, or cache-from scope, or scope the cache to the base branch.",
        keyLine,
      );
      continue;
    }
    if (prtLine > 0 && cacheEnabled(step)) {
      const hint = cacheDisableHint(step);
      push(
        "cache-poisoning-privileged",
        "Cache restored in a privileged pull_request_target workflow",
        "high",
        `${file.path} runs on pull_request_target and restores a dependency cache with ${step.usesName}, so a cache saved by a pull request run can be restored here and run with the workflow token and secrets. jactionlint flags the same pattern in its cache-poisoning rule (per-action table).`,
        hint
          ? `Do not restore caches in a pull_request_target workflow, or ${hint}.`
          : "Do not restore caches in a pull_request_target workflow, or drop this cache step from the privileged workflow.",
        step.usesLine,
      );
    }
  }

  // Token permissions: a workflow or job that can write with the
  // token but sets no permissions block at all. A permissions
  // block anywhere (workflow level, or the job's own) counts as
  // restricting the token; permissions: write-all is already
  // flagged by scan.ts (actions-write-all) and is not repeated
  // here. pull_request_target with checkout is already flagged by
  // scan.ts (actions-pr-target), so the pull_request_target case
  // here covers only workflows without a checkout step.
  if (!hasWorkflowPermissions) {
    const hasCheckout = steps.some((s) => s.usesName.endsWith("/checkout"));
    const jobs = collectJobs(lines);
    if (jobs.length === 0) {
      // No parseable jobs: fall back to a file level check.
      if (prtLine > 0 && !hasCheckout) {
        push(
          "missing-permissions-prt",
          "pull_request_target workflow has no permissions block",
          "high",
          `${file.path} runs on pull_request_target and sets no permissions block, so the workflow token keeps its broad default permissions in a workflow that runs on pull requests from forks.`,
          "Add a permissions block that grants only what the workflow needs, for example permissions: contents: read at the top of the workflow or on each job.",
          prtLine,
        );
      }
      const tokenWrite = steps.find((s) => TOKEN_WRITE_ACTIONS.has(s.usesName));
      if (tokenWrite) {
        push(
          "missing-permissions-action",
          "Workflow uses a token-write action with no permissions block",
          "medium",
          `${file.path} uses ${tokenWrite.usesName} with no permissions block on the workflow, so the token the action runs with keeps its broad default permissions.`,
          "Add a permissions block to the workflow or the job that grants only what the action needs, for example permissions: contents: write and pull-requests: write.",
          tokenWrite.usesLine,
        );
      }
    } else {
      if (prtLine > 0 && !hasCheckout && jobs.some((j) => !j.hasPermissions)) {
        push(
          "missing-permissions-prt",
          "pull_request_target workflow has no permissions block",
          "high",
          `${file.path} runs on pull_request_target and sets no permissions block, so the workflow token keeps its broad default permissions in a workflow that runs on pull requests from forks.`,
          "Add a permissions block that grants only what the workflow needs, for example permissions: contents: read at the top of the workflow or on each job.",
          prtLine,
        );
      }
      for (const job of jobs) {
        if (job.hasPermissions || !job.tokenWriteUse) continue;
        push(
          "missing-permissions-action",
          "Job uses a token-write action with no permissions block",
          "medium",
          `${file.path} uses ${job.tokenWriteUse.name} in job ${job.name} with no permissions block on the workflow or the job, so the token the action runs with keeps its broad default permissions.`,
          "Add a permissions block to the job (or the workflow) that grants only what the action needs, for example permissions: contents: write and pull-requests: write.",
          job.tokenWriteUse.line,
        );
      }
    }
  }
  return findings;
}
