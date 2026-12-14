// Phase 26: the isomorphic scan core. Everything in this module is
// pure TypeScript over file text (plus injected fetchers for the
// registry post-passes, OSV, and the previous-lockfile read), so the
// exact same code produces the HEAD partial and the assembled report
// on the server and in the visitor's browser (opt-in device scan).
// Extracted from scan.ts without behavior change: scan.ts re-exports
// these names and wraps finishHeadScan with the server-side
// previous-lockfile transport. Single source of rules, no fork.
//
// Hard rule (unchanged): a secret is never shown in full - redacted
// fragment only, never stored in full, never live-validated.

import { checkDependencies } from "./osv";
import { emptyProgress, type ScanProgress } from "./progress";
import type { RegistryFetcher } from "./phantom-pwned";
import { detectInfraFrameworks, infraFindings, isFirstPartyAction, parseWorkflowActions, parseWorkflowUses } from "./infra";
import { computeScore, plainSummary } from "./score";
import { envFileFinding, scanTextForSecrets } from "./secrets";
import { scanTextForCodeRisks, scanRepoWebConfig } from "./code-risks";
import { scanTextForCiRisks } from "./ci-risks";
import { scanTextForIacRisks, scanTextForK8sRisks } from "./iac-risks";
import { scanSupplyRisks, lockfileHasInstallScript } from "./supply-risks";
import { scanPhantomPwned, PHANTOM_MIN_AGE_DAYS } from "./phantom-pwned";
import { scanOmniAudit } from "./omni-audit";
import { scanRepoHygiene } from "./hygiene";
import { scanTextForWorkflowRisks } from "./workflow-risks";
import { fingerprintFrameworks, parseCargoLock, parseCargoToml, parseComposerJson, parseComposerLock, parseCsproj, parseGemfile, parseGemfileLock, parseGoMod, parseGradle, parsePackagesConfig, parsePackageJson, parsePackageLock, parsePoetryLock, parsePomXml, parsePubspecLock, parsePubspecYaml, parsePyprojectToml, parseRequirements, parseYamlLock, viteFindings } from "./frameworks";
import { collectPublicKeyIdentities, ensureTriage, triageFindings } from "./triage";
import { computeUsageForFindings } from "./usage";
import { applyAllowlist, emptyAllowlistState, parseAllowlistToState } from "./allowlist";
import { ALLOWLIST_FILENAME, allowlistLimitsLine, applyPathEntries, applyTipCommitSuppression, toAllowlistReport } from "./allowlist-report";
import type { Dependency, Framework, FullReport, HeadPartial, PostureIssue, SecretFinding } from "./types";

export const HISTORY_DEPTH = "Full history, newest first.";

/** Options the shared core accepts. Transports differ (server
 *  tarball/clone vs browser GitHub API); the rules do not. */
export interface CoreScanOptions {
  onProgress?: (p: ScanProgress) => void;
  deadlineMs?: number;
  osv?: { queryBudgetMs?: number | null; detailBudgetMs?: number | null };
  /** Registry fetcher for phantom / omni (tests stub it; production
   *  defaults to global fetch on both server and browser). */
  fetchRegistry?: RegistryFetcher;
  /** Previous-lockfile reader for the depdrift install-script rule.
   *  Server: depth-2 clone / API (history.ts). Browser: GitHub API
   *  parent commit + contents. Null return keeps the rule dormant;
   *  the known-empty lockfile JSON means every install-script
   *  package in HEAD is new. Absent = rule dormant. */
  fetchPrevLock?: (owner: string, repo: string, branch: string, headSha: string) => Promise<string | null>;
}

const textEncoder = new TextEncoder();
export function utf8ByteLength(content: string): number {
  return textEncoder.encode(content).length;
}

/** Priority: manifests, configs, workflows and source first - so the file
 *  cap still covers the files that matter on a big repo like TechDirect. */
export function priority(path: string): number {
  const base = path.split("/").pop() ?? "";
  if (["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.toml", "Cargo.lock", "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile", "go.mod", "go.sum", "Gemfile", "Gemfile.lock", "composer.json", "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "packages.config", "pubspec.yaml", "pubspec.lock"].includes(base) || base.endsWith(".csproj")) return 0;
  if (path.startsWith(".github/")) return 1;
  if (/\.(env|config\.(js|ts|mjs))$/.test(path) || base === ".gitignore" || base === "SECURITY.md") return 2;
  if (/\.(ts|tsx|js|jsx|py|rs|json|yaml|yml|toml|sh)$/.test(path)) return 3;
  if (/\.(md|txt)$/.test(path)) return 4;
  return 5;
}

/** Dedupe secret findings (same type/file/line/fragment/commit).
 *  Phase 5: NO cap - every finding is kept, however many there are.
 *  Exported so tests can prove a 150-finding set comes back whole. */
export function dedupeSecrets(secrets: SecretFinding[]): SecretFinding[] {
  const seen = new Set<string>();
  return secrets.filter((s) => {
    const key = `${s.type}:${s.file}:${s.line}:${s.fragment}:${s.commit}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Build the report's "About this scan" lines (Phase 8 rewrite).
 *  There is no list of caps any more. A complete scan says so once,
 *  with the exact counts - files, history commits, dependencies
 *  checked, advisories with full detail - and nothing else. A scan
 *  that could not cover everything says exactly what it could not
 *  cover, with the exact numbers, one line per fact. The last line is
 *  always the standing facts (public repos only; secrets never
 *  stored/logged/shown in full), which are facts, not caps. Pure
 *  function of its inputs so tests can prove the copy. */
export interface BuildLimitsInput {
  filesScanned: number;
  filesTotal: number;
  historyOk: boolean;
  /** "clone" (git binary), "git" (git-protocol path, no binary, no
   *  REST quota - added by the history worker in Phase 8), or "api". */
  historyMethod: "clone" | "api" | "git";
  historyCommitsScanned: number;
  historyMs: number;
  historyNote: string | null;
  depsChecked: number;
  depsQueryable: number;
  depsTotal: number;
  advisoriesTotal: number;
  detailCapped: number;
  treeTruncated: boolean;
  tarballFallback: boolean;
  /** Phase 11: true when at least one history finding carries usage
   *  computed from the HEAD files only (historyOnly). */
  historyUsageFromHead?: boolean;
}
export function buildLimits(input: BuildLimitsInput): string[] {
  const limits: string[] = [];
  if (input.filesScanned >= input.filesTotal) {
    limits.push(`Scanned all ${input.filesTotal} files in the tree (binary, dist, node_modules and .next skipped - generated/vendored paths, not source files).`);
  } else {
    limits.push(`Fetched ${input.filesScanned} of ${input.filesTotal} files in the tree - ${input.filesTotal - input.filesScanned} could not be fetched from GitHub, so they were not scanned.`);
  }
  if (input.historyOk) {
    const methodLabel =
      input.historyMethod === "api"
        ? "GitHub API - no git binary in this runtime"
        : input.historyMethod === "git"
          ? "git protocol - no git binary, no REST quota"
          : "ephemeral git clone";
    limits.push(`History checked: ${input.historyCommitsScanned} commit${input.historyCommitsScanned === 1 ? "" : "s"}, newest first (${methodLabel}).`);
  } else {
    limits.push(`History scan took ${(input.historyMs / 1000).toFixed(1)}s (clone and API history paths both unavailable; last-resort fallback scanned ${input.historyCommitsScanned} most recent commits).`);
  }
  if (input.historyNote) limits.push(input.historyNote);
  // Phase 8: the OSV query and detail phases have no time budget, so a
  // complete scan checks every pinned dep and details every advisory.
  // These lines only appear when a caller passed an explicit budget (or
  // OSV was unreachable mid-scan) and something was left uncovered.
  if (input.depsChecked < input.depsQueryable) {
    limits.push(`Dependency flaw check: ${input.depsChecked} of ${input.depsQueryable} pinned dependencies were checked against the flaw database (OSV.dev) - the rest were not checked for flaws in this scan. All ${input.depsTotal} dependencies are still listed in this report.`);
  }
  if (input.detailCapped > 0) {
    limits.push(`Full advisory detail (a plain summary, a severity score, and the version that fixes it) fetched for ${input.advisoriesTotal - input.detailCapped} of ${input.advisoriesTotal} listed advisories; ${input.detailCapped} listed with advisory ID only.`);
  }
  if (input.treeTruncated) limits.push("GitHub returned a truncated file tree - some files were not scanned. The tree was too large for GitHub to return in one response.");
  if (input.tarballFallback) limits.push("Tarball download was unavailable, so files were fetched one by one instead - same files, just slower.");
  if (input.historyUsageFromHead) limits.push("For secrets found in history, usage (whether anything still references the key) was checked against the current files only - the old commit's files are gone, so a reference that existed then but not now is not counted.");
  limits.push("Public repos only. No secret is ever stored after the scan finishes, logged, or shown in full.");
  return limits;
}


/** Fetch the branch HEAD sha (one commits-list call, newest commit
 *  only). Phase 15 (worker D): the happy-path scan no longer calls
 *  this - scanHead resolves the HEAD sha over the git protocol
 *  instead (history.ts resolveRemoteHead). This stays for the
 *  chunked driver's resume re-validation (chunks.ts), where the
 *  branch is already known and the pinned HEAD sha is re-checked.
 *  Throws ScanError 404 when the repo has no commits at all -
 *  an empty repo has no HEAD to scan. */

/** Retained manifest/config bytes cap in streaming mode - a bound on
 *  memory, not on coverage: files past it are still secret-scanned,
 *  just not kept for framework/infra reading (and the report says so). */
export const RETAINED_HEAD_BYTES_BUDGET = 100_000_000;

/** Which files the post-HEAD steps actually read content from, so the
 *  streaming path knows what to keep. Everything else is secret-scanned
 *  on the fly and dropped. The list is the exact union of what the
 *  downstream readers touch: manifests (priority 0), workflows and
 *  configs (priority 1–2), Docker / compose / Terraform / K8s files
 *  (infra.ts reads those by name), and .env / .ts / .js files (the
 *  VITE_ scan in frameworks.ts reads those). */
export function retainHeadFile(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  if (priority(path) <= 2) return true;
  if (base === "Dockerfile" || base.startsWith("Dockerfile.")) return true;
  if (["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "vercel.json"].includes(base)) return true;
  if (path.endsWith("supabase/config.toml")) return true;
  if (/\.tf$/.test(path) || /\.ya?ml$/.test(path)) return true;
  if (/\.(ts|tsx|js|jsx)$/.test(path)) return true;
  // Phase 19: exposed-file checks in buildPosture need these paths
  // retained (they are priority 5 otherwise, so streaming mode would
  // never see them). Content is budget-gated like any other retained
  // file; only the path is read by the checks.
  if (/\.(pem|key|sql|bak|orig|swp|sqlite|db)$/.test(path) || /\.tfstate(\.|$)/.test(path) || path.includes("/.terraform/") || path.startsWith(".terraform/")) return true;
  // Phase 22: the supply-chain checks need .gitmodules (submodules),
  // and the hygiene / web-config checks need their config files:
  // hosting headers and server configs, pre-commit secret scanning
  // configs, and the sensitive files the .gitignore-gaps check looks
  // for. Only the path is read by most of them; content is
  // budget-gated like any other retained file.
  if (base === ".gitmodules") return true;
  if ([".gitleaks.toml", ".secrets.baseline", ".secretsentinelignore", ".pre-commit-config.yaml", "_headers", "netlify.toml", "nginx.conf", ".htaccess", "httpd.conf", "apache2.conf"].includes(base)) return true;
  if (/secretlint/.test(base) && /\.(json|js|yml|yaml)$/.test(base)) return true;
  if (/\.conf$/.test(path) && /nginx/i.test(path)) return true;
  if (base === "id_rsa" || /\.(p12)$/.test(path) || /^credentials.*\.json$/.test(base) || /^\.env(\..+)?$/.test(base)) return true;
  return false;
}

/** Security posture from the retained HEAD files (no OSV input - the
 *  OSV-unavailable item is appended by assembleReport, which is the
 *  only place that knows whether OSV answered). Pure function of the
 *  files map, so the HEAD chunk and the assembler share it exactly. */
export function buildPosture(files: Map<string, string>): PostureIssue[] {
  const posture: PostureIssue[] = [];
  const paths = new Set(files.keys());
  // No SECURITY.md is flagged by scanRepoHygiene below (it reuses
  // the no-security-md id); the old inline check here is removed so
  // the finding is produced in exactly one place.
  if (![...paths].some((p) => p.includes("dependabot"))) posture.push({ id: "no-dependabot", title: "No Dependabot config", severity: "low", detail: "No .github/dependabot.yml was found, so dependency updates are not automated.", fix: "Add .github/dependabot.yml to get automated security update pull requests." });
  const gitignore = files.get(".gitignore") ?? [...files.entries()].find(([p]) => p.endsWith("/.gitignore"))?.[1];
  if (!gitignore) {
    posture.push({ id: "no-gitignore", title: "No .gitignore", severity: "medium", detail: "There is no .gitignore, so secrets and build output can be committed by accident.", fix: "Add a .gitignore covering .env, node_modules, *.pem and build output." });
  } else {
    const missing = [".env", "node_modules", "*.pem"].filter((pat) => !gitignore.includes(pat));
    if (missing.length > 0) posture.push({ id: "gitignore-gaps", title: ".gitignore gaps", severity: "medium", detail: `.gitignore does not cover: ${missing.join(", ")}.`, fix: `Add ${missing.join(", ")} to .gitignore.` });
  }
  if ([...paths].some((p) => /(^|\/)\.env(\.|$)/.test(p) && !p.endsWith(".env.example"))) {
    posture.push({ id: "env-committed", title: ".env file committed", severity: "high", detail: "An environment file is committed to the repo.", fix: "Remove it from the repo and git history, add .env to .gitignore, and rotate every credential in it." });
  }
  // GitHub Actions dangers.
  for (const [path, content] of files) {
    if (!path.startsWith(".github/workflows/")) continue;
    const usesList = parseWorkflowUses(content);
    // Third-party actions named by parseWorkflowUses; an action written
    // as a bare `uses:` line under `- name:` is not in that list, so
    // the first-party rule itself is the fallback for those.
    const thirdPartyNames = new Set(usesList.filter((a) => !a.firstParty).map((a) => a.name));
    const isThirdParty = (name: string) => thirdPartyNames.has(name) || !isFirstPartyAction(name);
    const hasCheckout = /uses:\s*["']?[^\s"'#]*checkout/i.test(content);
    if (/pull_request_target/.test(content) && hasCheckout) posture.push({ id: "actions-pr-target", title: "Workflow uses pull_request_target", severity: "high", detail: `${path} runs on pull_request_target and checks out code, so code from a fork pull request runs with repo secrets.`, fix: "Avoid pull_request_target unless you need it, and never check out PR code in that workflow.", category: "actions", file: path });
    if (/permissions:\s*write-all/.test(content)) posture.push({ id: "actions-write-all", title: "Workflow grants write-all permissions", severity: "medium", detail: `${path} grants write-all permissions to the workflow token.`, fix: "Grant only the permissions each job needs." });
    if (/echo\s+.*\$\{\{\s*secrets\./.test(content)) posture.push({ id: "actions-secret-echo", title: "Workflow may print a secret", severity: "high", detail: `${path} echoes a secret value, which can leak it into workflow logs.`, fix: "Never echo secrets. Mask them and pass them only to the step that needs them." });
    if (/(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash)\b/.test(content)) posture.push({ id: "actions-curl-pipe-shell", title: "Workflow pipes a download straight into a shell", severity: "high", detail: `${path} downloads a script and pipes it straight into sh or bash, so whatever the server returns runs with the workflow's permissions - a compromised or hijacked download owns the runner.`, fix: "Download the script to a file, verify its checksum or signature, then run the file - never pipe a download into a shell." });
    // Phase 19: per-step checks. A step is a `- ` line and the lines
    // indented under it; `run:` and `with:` blocks live inside it.
    // A `${{ }}` inside a run: block is script injection (high); a
    // secret in a third-party action's with: block is medium.
    const lines = content.split("\n");
    let stepIndent: number | null = null;
    let stepAction: string | null = null;
    let withIndent: number | null = null;
    let runIndent: number | null = null;
    let runHitLine = 0;
    let withHitLine = 0;
    const flushStep = () => {
      if (runHitLine > 0) {
        posture.push({ id: "actions-script-injection", title: "Script injection in workflow run block", severity: "high", detail: `${path} interpolates a GitHub expression (\${{ ... }}) inside a run: block. An attacker who controls the interpolated value can inject shell commands that run with the workflow's permissions.`, fix: "Pass the value through an environment variable (env:) instead of interpolating it into the run: script.", category: "actions", file: path, line: runHitLine });
      }
      if (withHitLine > 0 && stepAction && isThirdParty(stepAction)) {
        posture.push({ id: "actions-secret-third-party", title: "Secret passed to a third-party action", severity: "medium", detail: `${path} passes a secret to ${stepAction} in a with: block. A third-party action runs code you do not control, so it can read the secret and send it elsewhere.`, fix: "Pass the secret only to a first-party step, or call the tool directly in a run: step instead of handing the secret to a third-party action.", category: "actions", file: path, line: withHitLine });
      }
      runHitLine = 0;
      withHitLine = 0;
    };
    lines.forEach((raw, idx) => {
      const lineNo = idx + 1;
      const line = raw.replace(/\r$/, "");
      if (/^\s*(#.*)?$/.test(line)) return; // blank or comment: ends nothing
      const indent = line.match(/^ */)?.[0].length ?? 0;
      const stepMatch = /^ *- +(.*)$/.exec(line);
      if (stepMatch && (stepIndent === null || indent <= stepIndent)) {
        if (stepIndent !== null) flushStep();
        stepIndent = indent;
        stepAction = null;
        withIndent = null;
        runIndent = null;
        const uses = /^uses:\s*["']?([^\s"'#]+)/.exec(stepMatch[1]);
        if (uses) stepAction = uses[1];
        // A run: written on the dash line itself (`- run: echo ...`).
        const dashRun = /^run:\s*(.*)$/.exec(stepMatch[1]);
        if (dashRun) {
          runIndent = indent;
          if (/\$\{\{/.test(dashRun[1])) runHitLine = lineNo;
        }
        return;
      }
      if (stepIndent === null) return;
      if (indent <= stepIndent) {
        flushStep();
        stepIndent = null;
        stepAction = null;
        withIndent = null;
        runIndent = null;
        return;
      }
      if (runIndent !== null && indent <= runIndent) runIndent = null;
      if (withIndent !== null && indent <= withIndent) withIndent = null;
      if (!stepAction) {
        const uses = /^\s*uses:\s*["']?([^\s"'#]+)/.exec(line);
        if (uses) stepAction = uses[1];
      }
      if (/^\s*with:\s*(#.*)?$/.test(line)) {
        withIndent = indent;
        return;
      }
      if (withIndent !== null && indent > withIndent && withHitLine === 0 && /\$\{\{\s*secrets\./.test(line)) {
        withHitLine = lineNo;
      }
      const runMatch = /^(\s*)run:\s*(.*)$/.exec(line);
      if (runMatch) {
        runIndent = runMatch[1].length;
        if (runHitLine === 0 && /\$\{\{/.test(runMatch[2])) runHitLine = lineNo;
        return;
      }
      if (runIndent !== null && indent > runIndent && runHitLine === 0 && /\$\{\{/.test(line)) {
        runHitLine = lineNo;
      }
    });
    if (stepIndent !== null) flushStep();
    // Phase 20: deeper Actions risks, file level.
    if (/actions\/download-artifact/.test(content) && /pull_request/.test(content)) posture.push({ id: "actions-artifact-poisoning", title: "Workflow downloads an artifact on pull requests", severity: "medium", detail: `${path} downloads an artifact in a workflow that runs on pull requests, so code built from a fork can run in a later step.`, fix: "Do not execute code from a downloaded artifact in a pull request workflow, or verify its contents first.", category: "actions", file: path });
    if (/actions\/cache/.test(content) && /key\s*:.*github\.(event\.pull_request|head_ref)/.test(content)) posture.push({ id: "actions-cache-poisoning", title: "Cache key can be poisoned from a pull request", severity: "high", detail: `${path} builds a cache key from a pull request value, so a fork author can poison the cache that later runs restore.`, fix: "Do not put pull request controlled values in a cache key, or scope the cache to the base branch.", category: "actions", file: path });
    // Reusable workflow calls are job level `uses:` lines, not
    // step level `- uses:` lines, so parseWorkflowUses does not see
    // them; scan the lines directly. A branch or tag ref can change
    // under the caller; only a full SHA is pinned.
    for (const line of content.split("\n")) {
      const m = /^\s*uses:\s*["']?([^\s"']+)/.exec(line);
      if (!m || !m[1].includes(".github/workflows/")) continue;
      const spec = m[1];
      const at = spec.lastIndexOf("@");
      const ref = at >= 0 ? spec.slice(at + 1) : null;
      if (!ref || !/^[0-9a-f]{40}$/.test(ref)) posture.push({ id: "actions-reusable-unpinned", title: "Reusable workflow pinned to a branch", severity: "medium", detail: `${path} calls the reusable workflow ${spec} at ${ref ?? "no ref"}, which can change under the caller.`, fix: "Pin the reusable workflow to a full commit SHA.", category: "actions", file: path });
    }
    if (/runs-on\s*:\s*\[?[^\]\n]*self-hosted/.test(content)) posture.push({ id: "actions-self-hosted", title: "Workflow runs on a self-hosted runner", severity: "medium", detail: `${path} runs on a self-hosted runner, which keeps state between runs and can carry a compromise from one run to the next.`, fix: "Use GitHub hosted runners for pull request workflows, or isolate self-hosted runners per repo and wipe them between runs.", category: "actions", file: path });
  }
  // Phase 19: exposed files. .env is already flagged above and is
  // never re-flagged here.
  const terraformDirs = new Set<string>();
  for (const path of files.keys()) {
    const base = path.split("/").pop() ?? "";
    const tfIdx = path.indexOf(".terraform/");
    if (tfIdx >= 0 && (tfIdx === 0 || path[tfIdx - 1] === "/")) {
      const dir = path.slice(0, tfIdx + ".terraform".length);
      if (!terraformDirs.has(dir)) {
        terraformDirs.add(dir);
        posture.push({ id: "exposed-terraform-dir", title: "Terraform working directory committed", severity: "medium", detail: `${dir} is a .terraform working directory committed to the repo. It holds provider binaries and cached state that do not belong in version control.`, fix: "Remove .terraform from the repo and git history, and add .terraform/ to .gitignore.", category: "exposed-file", file: dir });
      }
      continue;
    }
    if (/\.pem$/i.test(base) || /\.key$/i.test(base)) {
      posture.push({ id: "exposed-private-key", title: "Private key file committed", severity: "high", detail: `${path} is a private key file committed to the repo. Anyone with repo access can use the key.`, fix: "Remove the file from the repo and git history, add *.pem and *.key to .gitignore, and rotate the key.", category: "exposed-file", file: path });
    } else if (/\.sql$/i.test(base)) {
      posture.push({ id: "exposed-sql-dump", title: "SQL database dump committed", severity: "high", detail: `${path} is a SQL file committed to the repo. Database dumps can hold user data and credentials.`, fix: "Remove the file from the repo and git history, and keep database dumps out of version control.", category: "exposed-file", file: path });
    } else if (/\.(bak|orig|swp)$/i.test(base)) {
      posture.push({ id: "exposed-backup-file", title: "Backup file committed", severity: "medium", detail: `${path} is a backup file committed to the repo. Backup copies can hold old secrets and data the repo no longer needs.`, fix: "Remove the file from the repo and add *.bak, *.orig, and *.swp to .gitignore.", category: "exposed-file", file: path });
    } else if (/\.tfstate(\.backup)?$/i.test(base)) {
      posture.push({ id: "exposed-tfstate", title: "Terraform state file committed", severity: "medium", detail: `${path} is a Terraform state file committed to the repo. State can hold secrets and infrastructure details.`, fix: "Remove the file from the repo and git history, store state in a remote backend, and add *.tfstate to .gitignore.", category: "exposed-file", file: path });
    } else if (/\.(sqlite|db)$/i.test(base)) {
      posture.push({ id: "exposed-database-file", title: "Database file committed", severity: "medium", detail: `${path} is a database file committed to the repo. It can hold user data and credentials.`, fix: "Remove the file from the repo and git history, and add *.sqlite and *.db to .gitignore.", category: "exposed-file", file: path });
    }
  }
  // Phase 19: install scripts. A non-empty postinstall, preinstall,
  // or prepare script runs arbitrary code on install.
  for (const [path, content] of files) {
    const base = path.split("/").pop() ?? "";
    if (base !== "package.json") continue;
    let parsed: { scripts?: Record<string, unknown> };
    try {
      parsed = JSON.parse(content) as { scripts?: Record<string, unknown> };
    } catch {
      continue;
    }
    const scripts = parsed.scripts;
    if (!scripts || typeof scripts !== "object") continue;
    for (const name of ["postinstall", "preinstall", "prepare"]) {
      const cmd = scripts[name];
      if (typeof cmd !== "string" || cmd.trim() === "") continue;
      const lineIdx = content.split("\n").findIndex((l) => l.includes(`"${name}"`));
      posture.push({
        id: `install-script-${name}`,
        title: `Install script ${name} runs on install`,
        severity: "medium",
        detail: `${path} defines a ${name} script that runs "${cmd}" on install. Anyone installing this package runs that command with their own permissions.`,
        fix: `Remove the ${name} script, or move the work it does into an explicit step users run on purpose.`,
        category: "install-script",
        file: path,
        ...(lineIdx >= 0 ? { line: lineIdx + 1 } : {}),
      });
    }
  }
  for (const v of viteFindings(files)) {
    posture.push({ id: `vite-${v.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`, title: v.title, severity: v.severity, detail: v.detail, fix: v.title.includes("VITE_") ? "Move real secrets out of VITE_ variables - use server-side secrets instead." : "Restrict the dev server to localhost and review the plugins you install." });
  }
  // Phase 6, Tier 3 infra findings (Docker / K8s / Terraform / Actions).
  // Each detail ends with "Fix: …" - split it out into the fix field.
  for (const v of infraFindings(files)) {
    const fixIdx = v.detail.indexOf("Fix: ");
    posture.push({
      id: `infra-${v.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
      title: v.title,
      severity: v.severity,
      detail: fixIdx >= 0 ? v.detail.slice(0, fixIdx).trim() : v.detail,
      fix: fixIdx >= 0 ? v.detail.slice(fixIdx + 5).trim() : v.detail,
      ...(v.file ? { file: v.file } : {}),
      ...(v.category ? { category: v.category } : {}),
    });
  }
  // Phase 22: IaC (Terraform) and Kubernetes findings, one per file.
  // The old infra.ts k8sFindings is removed; scanTextForK8sRisks
  // supersedes it with per-line attribution and more rules.
  for (const [path, content] of files) {
    for (const v of scanTextForIacRisks({ path, content })) posture.push(v);
    for (const v of scanTextForK8sRisks({ path, content })) posture.push(v);
  }
  // Phase 22: repo hygiene (.gitignore gaps, SECURITY.md, pre-commit
  // secret scanning) and web config (CSP, HSTS, and the per-config
  // checks in scanRepoWebConfig). Both are repo-level, run once here.
  posture.push(...scanRepoHygiene(files));
  posture.push(...scanRepoWebConfig(files));
  return posture;
}

// ---------------------------------------------------------------------------
// Shared HEAD-scan machinery (Phase 24).
//
// scanHead (one-shot: whole-buffer tarball, streaming tarball, or
// per-file fallback) and scanHeadZipBatch (zip batches, one chunk per
// batch) are two transports over the same scan: every file is
// secret-scanned the moment its content arrives, only retainable
// files are kept, and the post-pass (usage, triage, frameworks,
// dependencies, phantom, omni, supply, allowlist) runs ONCE over the
// accumulated state. The state below is that accumulated state, the
// per-entry function is the scan every transport calls, and
// finishHeadScan is the post-pass both call - so a repo scanned
// through zip batches finishes with the identical HeadPartial as
// the one-shot path for the same repo (same secrets, frameworks,
// dependencies, posture sets), up to the pre-existing streaming-mode
// caveat: the usage search runs over the retained files plus the
// files that produced findings, not the whole tree, so a reference
// that lives only in a non-retained file without findings is
// invisible to usage in streaming and zip mode alike (the
// whole-buffer tarball path sees it).
// ---------------------------------------------------------------------------

/** Accumulated HEAD-scan state: everything the post-pass reads.
 *  Plain JSON-able except for the Maps/Sets, which the zip
 *  accumulator serialises as arrays (see HeadZipAccum). */
export interface HeadScanState {
  owner: string;
  repo: string;
  branch: string;
  headSha: string;
  /** Retained file contents (manifests, configs, workflows, infra
   *  - see retainHeadFile), the only contents the post-pass reads. */
  files: Map<string, string>;
  retainedBytes: number;
  retainedIncomplete: boolean;
  scannedCount: number;
  /** Scanned paths, in arrival order. */
  scannedPaths: string[];
  headSecrets: SecretFinding[];
  headCodeRisks: PostureIssue[];
  headCiRisks: PostureIssue[];
  headWorkflowRisks: PostureIssue[];
  /** Contents of files that produced findings (up to 1 MB each),
   *  for triage content signals and allowlist digest recovery. */
  findingContents: Map<string, string>;
  repoPublicKeyIdentities: Set<string>;
  allowlistContent: string | null;
  treeTruncated: boolean;
  tarballFallback: boolean;
  /** True when the transport does not hold the whole tree (streaming
   *  tarball, zip batches): the retained-bytes budget then applies
   *  to non-essential files, and the usage corpus is the retained
   *  files plus the finding files. */
  streaming: boolean;
  /** Whole-buffer tarball path only: the full file set, so the usage
   *  search can run over every scanned file. Null everywhere else. */
  headCorpus: Map<string, string> | null;
  /** The file list the report counts as filesTotal. Null means
   *  "derive it from scannedPaths at post-pass time" (zip batches:
   *  every entry is eventually scanned, so the scanned set IS the
   *  file list). Set by the tarball paths, where the per-file
   *  fallback's tree list can be longer than the fetched set (files
   *  that could not be fetched still count in filesTotal, and the
   *  limits line says so). */
  chosen: { path: string; size?: number }[] | null;
}

export function createHeadScanState(owner: string, repo: string, branch: string, headSha: string, streaming: boolean): HeadScanState {
  return {
    owner, repo, branch, headSha,
    files: new Map(),
    retainedBytes: 0,
    retainedIncomplete: false,
    scannedCount: 0,
    scannedPaths: [],
    headSecrets: [],
    headCodeRisks: [],
    headCiRisks: [],
    headWorkflowRisks: [],
    findingContents: new Map(),
    repoPublicKeyIdentities: new Set(),
    allowlistContent: null,
    treeTruncated: false,
    tarballFallback: false,
    streaming,
    headCorpus: null,
    chosen: null,
  };
}

/** Scan one HEAD file the moment its content arrives: secrets,
 *  code risks, CI risks, workflow risks, public-key identities,
 *  the allowlist file, and retention for the post-pass. Pure
 *  function of the state (no progress, no I/O), so every transport
 *  calls the same code for every file. */
export function scanHeadEntry(state: HeadScanState, path: string, content: string): void {
  state.scannedCount++;
  state.scannedPaths.push(path);
  // Phase 22b: the allowlist file itself, at the repo root only.
  if (path === ALLOWLIST_FILENAME) state.allowlistContent = content;
  // Phase 10: repo-wide public-key identities (Layer 2 counterpart
  // check) are collected from every file as it arrives, and the
  // content of every file that produced a finding is kept (up to
  // 1 MB per file - see below) so triage can run after the loop
  // with the complete repo context. Only files with findings are
  // retained here - bounded by the finding count, not the tree size.
  if (content.includes("BEGIN PUBLIC KEY") || content.includes("BEGIN CERTIFICATE")) {
    for (const id of collectPublicKeyIdentities(content)) state.repoPublicKeyIdentities.add(id);
  }
  const beforeFindings = state.headSecrets.length;
  if (/(^|\/)\.env(\.|$)/.test(path) && !path.endsWith(".env.example")) {
    state.headSecrets.push(envFileFinding(path, "HEAD"));
  }
  state.headSecrets.push(...scanTextForSecrets({ path, content, commit: "HEAD" }));
  state.headCodeRisks.push(...scanTextForCodeRisks({ path, content }));
  state.headCiRisks.push(...scanTextForCiRisks({ path, content }));
  state.headWorkflowRisks.push(...scanTextForWorkflowRisks({ path, content }));
  // Keep the content only for files under 1 MB: triage needs the
  // file text for its content/crypto signals, and a multi-MB file
  // with one finding must not defeat the streaming path's bounded
  // memory. A finding in a larger file still gets its path,
  // filename, and detector signals - only the content signals are
  // unavailable for it.
  if (state.headSecrets.length > beforeFindings && utf8ByteLength(content) <= 1_000_000) state.findingContents.set(path, content);
  if (retainHeadFile(path)) {
    // Manifests / configs / workflows (priority <= 2) are the files
    // the dependency and posture steps MUST have - they are small
    // and always retained, so a flood of big .ts/.js files early in
    // the tarball cannot crowd them out of the budget. Everything
    // else is kept only while the retained-bytes budget lasts; when
    // it runs out the report says framework detection may be
    // incomplete (secrets were still checked in every file).
    const mustKeep = priority(path) <= 2;
    if (!mustKeep && state.streaming && state.retainedBytes + utf8ByteLength(content) > RETAINED_HEAD_BYTES_BUDGET) {
      state.retainedIncomplete = true;
    } else {
      state.files.set(path, content);
      state.retainedBytes += utf8ByteLength(content);
    }
  }
}

/** The HEAD post-pass, run ONCE over the accumulated state: usage,
 *  triage, allowlist, frameworks + dependencies, phantom + omni,
 *  supply, and the assembled posture. The file list is the state's
 *  chosen list when the transport set one, else the scanned paths
 *  in priority order (identical either way - the sort is total, so
 *  the derivation order cannot change the result). */
export async function finishHeadScan(state: HeadScanState, options: CoreScanOptions = {}): Promise<HeadPartial> {
  const { owner, repo, branch, headSha, files, findingContents, repoPublicKeyIdentities } = state;
  let headSecrets = state.headSecrets;
  const chosen = (state.chosen ?? state.scannedPaths.map((path) => ({ path }))).sort(
    (a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path),
  );
  // Phase 10 triage (HEAD): annotate every HEAD secret finding with
  // the layered triage verdict. Runs after the whole tree is scanned
  // so the public-counterpart and usage signals see the complete repo.
  // Phase 11 usage (HEAD) runs first - it needs the whole tree -
  // then triage consumes it as a post-verdict signal. The search
  // corpus is the full file set when the whole-buffer tarball path
  // ran (its Map is still in memory); in streaming mode it is the
  // retained files plus the files that produced findings - the same
  // retained subset Phase 10 searched, so a reference in a file
  // outside that subset cannot be seen there. Triage never removes
  // a finding - headSecrets keeps its length - and the score still
  // uses the detector severity (see triage.ts).
  const usageCorpus = state.headCorpus ?? new Map<string, string>([...files, ...findingContents]);
  computeUsageForFindings(headSecrets, usageCorpus, (f) => {
    const content = findingContents.get(f.file) ?? files.get(f.file);
    return {
      content,
      lineText: content !== undefined ? (content.split("\n")[f.line - 1] ?? null) : null,
    };
  });
  triageFindings(headSecrets, (f) => ({
    content: findingContents.get(f.file),
    repoPublicKeyIdentities,
    usage: f.usage,
  }));

  // Phase 22b allowlist (HEAD): apply AFTER secrets and triage, so
  // triage keeps working underneath - a kept finding still carries
  // its triage verdict and score weight, and a suppressed finding is
  // removed before the score is computed. Digest and pattern entries
  // recover the raw matched value from the finding's file content
  // (kept above for files with findings); rule+path entries need only
  // the finding's type and file. The parsed state and the HEAD counts
  // ride the HEAD partial to assembleReport, which applies the path
  // entries to history findings and merges the counts.
  const allowlistState = parseAllowlistToState(state.allowlistContent);
  if (allowlistState.present) {
    const applied = applyAllowlist(headSecrets, allowlistState, (f) => findingContents.get(f.file));
    headSecrets = applied.kept;
    applied.countsByEntry.forEach((n, i) => {
      allowlistState.entries[i].suppressed += n;
    });
    allowlistState.headSuppressed = applied.headSuppressed;
  }

  // Frameworks + dependencies (Tier 1 + Tier 2) - priority order, so
  // the OSV query covers the same manifests run to run.
  const deps: Dependency[] = [];
  for (const entry of chosen) {
    const content = files.get(entry.path);
    if (content === undefined) continue;
    const path = entry.path;
    const base = path.split("/").pop() ?? "";
    if (base === "package.json") deps.push(...parsePackageJson(content, path));
    else if (base === "package-lock.json") deps.push(...parsePackageLock(content, path));
    else if (base === "pnpm-lock.yaml" || base === "yarn.lock") deps.push(...parseYamlLock(content, path, "npm"));
    else if (base === "requirements.txt" || base === "Pipfile") deps.push(...parseRequirements(content, path));
    else if (base === "pyproject.toml") deps.push(...parsePyprojectToml(content, path));
    else if (base === "poetry.lock") deps.push(...parsePoetryLock(content, path));
    else if (base === "pubspec.yaml") deps.push(...parsePubspecYaml(content, path));
    else if (base === "pubspec.lock") deps.push(...parsePubspecLock(content, path));
    else if (base === "Cargo.toml") deps.push(...parseCargoToml(content, path));
    else if (base === "Cargo.lock") deps.push(...parseCargoLock(content, path));
    else if (base === "go.mod") deps.push(...parseGoMod(content, path));
    else if (base === "Gemfile") deps.push(...parseGemfile(content, path));
    else if (base === "Gemfile.lock") deps.push(...parseGemfileLock(content, path));
    else if (base === "composer.json") deps.push(...parseComposerJson(content, path));
    else if (base === "composer.lock") deps.push(...parseComposerLock(content, path));
    else if (base === "pom.xml") deps.push(...parsePomXml(content, path));
    else if (base === "build.gradle" || base === "build.gradle.kts") deps.push(...parseGradle(content, path));
    else if (base.endsWith(".csproj")) deps.push(...parseCsproj(content, path));
    else if (base === "packages.config") deps.push(...parsePackagesConfig(content, path));
    else if (path.startsWith(".github/workflows/") && (base.endsWith(".yml") || base.endsWith(".yaml"))) deps.push(...parseWorkflowActions(content, path));
  }
  // Dedupe dependencies by name+ecosystem (a package can appear in both a
  // manifest and a lockfile): keep the pinned version when one exists.
  const depByKey = new Map<string, Dependency>();
  for (const d of deps) {
    const key = `${d.ecosystem}:${d.name}`;
    const existing = depByKey.get(key);
    if (!existing) depByKey.set(key, d);
    else {
      const existingPinned = existing.version && !/[\^~><*]/.test(existing.version);
      const newPinned = d.version && !/[\^~><*]/.test(d.version);
      if (!existingPinned && newPinned) depByKey.set(key, { ...d, direct: existing.direct || d.direct });
      else if (d.direct) depByKey.set(key, { ...existing, direct: true });
    }
  }
  const dedupedDeps = [...depByKey.values()];

  const frameworks: Framework[] = fingerprintFrameworks(dedupedDeps, files);
  // Phase 6, Tier 3: infra frameworks (Docker, Kubernetes, Terraform,
  // GitHub Actions, CI/infra configs). One entry per framework name,
  // preferring a known version - same rule as fingerprintFrameworks'
  // internal dedupe (e.g. a Vercel preset naming a framework the
  // manifests already pin).
  for (const f of detectInfraFrameworks(files)) {
    const existing = frameworks.find((x) => x.name === f.name);
    if (!existing) frameworks.push(f);
    else if (!existing.version && f.version) Object.assign(existing, f);
  }
  frameworks.sort((a, b) => a.name.localeCompare(b.name));
  const unpinnedCount = dedupedDeps.filter((d) => d.direct && (!d.version || d.version === "*" || d.version.toLowerCase() === "latest")).length;

  // Phase 22b: phantom deps (registry existence + first-release age)
  // and pwned deps (curated compromised-release campaigns) run once
  // on the same deduped dependency list, next to scanSupplyRisks.
  // The phantom phase is network-bound and fail-open: when the
  // registries cannot be reached at all, its findings stay empty
  // and an info issue says the check was unavailable, mirroring
  // osv-unavailable in assembleReport. A name cap or partial lookup
  // failures get the same honest treatment, never silent guesses.
  const phantomPwned = await scanPhantomPwned(files, dedupedDeps, { deadlineMs: options.deadlineMs ?? null, minAgeDays: PHANTOM_MIN_AGE_DAYS, ...(options.fetchRegistry ? { fetchRegistry: options.fetchRegistry } : {}) });
  const phantomPwnedNotes: PostureIssue[] = [];
  if (phantomPwned.phantomUnavailable) {
    phantomPwnedNotes.push({
      id: "phantom-unavailable",
      title: "Phantom dependency check unavailable",
      severity: "info",
      detail: "The package registries (registry.npmjs.org, pypi.org) could not be reached, so dependency names could not be checked for nonexistence or newness in this scan.",
      fix: "Re-run the scan later.",
      category: "supply",
    });
  } else {
    if (phantomPwned.phantomCapped) {
      phantomPwnedNotes.push({
        id: "phantom-capped",
        title: `Phantom check covered ${phantomPwned.phantomChecked} of ${phantomPwned.phantomTotal} dependency names`,
        severity: "info",
        detail: `Only the first ${phantomPwned.phantomChecked} of ${phantomPwned.phantomTotal} dependency names were checked against the registries in this scan, so names past that bound were not checked for nonexistence or newness.`,
        fix: "No action needed unless a specific unchecked name is a concern.",
        category: "supply",
      });
    }
    if (phantomPwned.phantomLookupErrors > 0) {
      phantomPwnedNotes.push({
        id: "phantom-partial",
        title: `Phantom check could not look up ${phantomPwned.phantomLookupErrors} ${phantomPwned.phantomLookupErrors === 1 ? "name" : "names"}`,
        severity: "info",
        detail: `${phantomPwned.phantomLookupErrors} ${phantomPwned.phantomLookupErrors === 1 ? "dependency name" : "dependency names"} could not be looked up on the registries, so they were treated as clean rather than flagged. The rest were checked normally.`,
        fix: "Re-run the scan later to check the names that failed.",
        category: "supply",
      });
    }
  }

  // Phase 23: omni-audit dependency-confusion half: live registry
  // confirmation for deps fetched outside the public registry, plus
  // the .npmrc / pip.conf audit. Same fail-open bounds as the
  // phantom phase; the notes mirror phantom-unavailable /
  // phantom-capped / phantom-partial.
  const omniAudit = await scanOmniAudit(files, dedupedDeps, { deadlineMs: options.deadlineMs ?? null, ...(options.fetchRegistry ? { fetchRegistry: options.fetchRegistry } : {}) });
  const omniAuditNotes: PostureIssue[] = [];
  if (omniAudit.confusionUnavailable) {
    omniAuditNotes.push({
      id: "confusion-unavailable",
      title: "Dependency confusion check unavailable",
      severity: "info",
      detail: "The package registries (registry.npmjs.org, pypi.org) could not be reached, so dependencies fetched outside the registry could not be checked for a public name collision in this scan.",
      fix: "Re-run the scan later.",
      category: "supply",
    });
  } else {
    if (omniAudit.confusionCapped) {
      omniAuditNotes.push({
        id: "confusion-capped",
        title: `Confusion check covered ${omniAudit.confusionChecked} of ${omniAudit.confusionTotal} dependency names`,
        severity: "info",
        detail: `Only the first ${omniAudit.confusionChecked} of ${omniAudit.confusionTotal} dependency names were checked against the registries in this scan, so names past that bound were not checked for a public collision.`,
        fix: "No action needed unless a specific unchecked name is a concern.",
        category: "supply",
      });
    }
    if (omniAudit.confusionLookupErrors > 0) {
      omniAuditNotes.push({
        id: "confusion-partial",
        title: `Confusion check could not look up ${omniAudit.confusionLookupErrors} ${omniAudit.confusionLookupErrors === 1 ? "name" : "names"}`,
        severity: "info",
        detail: `${omniAudit.confusionLookupErrors} ${omniAudit.confusionLookupErrors === 1 ? "dependency name" : "dependency names"} could not be looked up on the registries, so they were treated as clean rather than flagged. The rest were checked normally.`,
        fix: "Re-run the scan later to check the names that failed.",
        category: "supply",
      });
    }
  }

  // Phase 22b (previous lockfile): the depdrift install-script rule
  // only fires for packages that are new relative to the previous
  // lockfile, so the fetch runs only when a retained HEAD lockfile
  // actually has an install-script entry; every other scan pays
  // nothing for it. Git first (a depth-2 shallow clone over the git
  // protocol, no REST quota), API fallback when the git path cannot
  // answer (server: history.ts fetchPrevLockContent; browser: GitHub API, see device-scan.ts). Any failure
  // returns null and the rule stays dormant, exactly as before this
  // plumbing: the fetch can never fail the scan.
  let prevLockContent: string | null = null;
  if (lockfileHasInstallScript(files)) {
    prevLockContent = options.fetchPrevLock ? await options.fetchPrevLock(owner, repo, branch, headSha) : null;
  }

  return {
    owner,
    repo,
    branch,
    headSha,
    filesScanned: state.scannedCount,
    filesTotal: chosen.length,
    treeTruncated: state.treeTruncated,
    tarballFallback: state.tarballFallback,
    secrets: headSecrets,
    frameworks,
    dependencies: dedupedDeps,
    // Phase 22: workflow risks ride the same per-file pass as the
    // code and CI risks, and supply-chain risks (typosquatting,
    // lockfile drift, git deps, submodules) run once on the retained
    // files with the deduped dependency list. The install-script rule
    // takes the previous lockfile fetched above (Phase 22b, previous
    // lockfile): null when no HEAD lockfile has an install-script
    // entry or the fetch failed, in which case the rule stays
    // dormant rather than noisy, and the known-empty lockfile when
    // HEAD is the root commit or the parent has no lockfile, in
    // which case every install-script package in HEAD is new.
    // Phase 22b appends the phantom and pwned findings (computed
    // above) plus their honest-coverage info notes. Phase 23
    // appends the omni-audit live-confusion and registry-config
    // findings plus their coverage notes.
    posture: [...buildPosture(files), ...state.headCodeRisks, ...state.headCiRisks, ...state.headWorkflowRisks, ...scanSupplyRisks(files, dedupedDeps, prevLockContent), ...phantomPwned.issues, ...phantomPwnedNotes, ...omniAudit.issues, ...omniAuditNotes],
    unpinnedCount,
    // Phase 15 (worker D): optimistic "git" - the git history path
    // is bounded while it runs, and the chunked driver flips the
    // cursor to "api" if it fails. No repo size is carried any more:
    // nothing in the scan reads it, because both gates that needed
    // it are streaming bounds now.
    historyMethod: "git",
    retainedIncomplete: state.retainedIncomplete,
    // Phase 22b allowlist: the parsed file plus the HEAD suppression
    // counts, so assembleReport can finish the job on history findings.
    allowlist: allowlistState,
  };
}

// ---------------------------------------------------------------------------

export interface AssembleHistoryInput {
  findings: SecretFinding[];
  commitsScanned: number;
  ok: boolean;
  method: "clone" | "api" | "git";
  /** Final limits note for the history step (rate-limit stop, guard
   *  trip, size-gate reason, or the patch-fallback sentence). */
  note: string | null;
  /** Milliseconds the history step took (only shown when it failed). */
  historyMs?: number;
}

/** Assemble (Phase 9): the last chunk. Merges the HEAD partial with
 *  the accumulated history findings, runs the dependency flaw check,
 *  and produces the finished FullReport. Idempotent: calling it twice
 *  with the same inputs produces the same report, so a client whose
 *  assemble call is interrupted simply calls it again with the same
 *  cursor and accumulated findings. */
export async function assembleReport(
  head: HeadPartial,
  history: AssembleHistoryInput,
  options: CoreScanOptions = {},
): Promise<FullReport> {
  const progress: ScanProgress = emptyProgress();
  progress.step = "dependencies";
  progress.filesScanned = head.filesScanned;
  progress.filesTotal = head.filesTotal;
  progress.commitsScanned = history.commitsScanned;
  const emit = () => options.onProgress?.({ ...progress });

  let dedupedSecrets = dedupeSecrets([...head.secrets, ...history.findings]);
  // Phase 10: every finding in the finished report carries a triage
  // annotation - history findings triaged at creation already have
  // one; anything that arrived without one (an older client/cursor)
  // gets a path+detector-only annotation here, never a missing one.
  ensureTriage(dedupedSecrets);
  // Phase 22b allowlist (history): HEAD findings were already
  // suppressed in scanHead, so what is left to suppress here are
  // history findings. Digest and pattern entries cannot match them -
  // the raw value is only available while the file content is in
  // hand, and the history walk is done - so only rule+path entries
  // apply, plus the tip-commit extension (a digest/pattern-suppressed
  // value re-appearing as a finding from the HEAD commit itself).
  // Suppression happens BEFORE computeScore below, so a suppressed
  // finding deducts nothing. A HEAD partial from an older client has
  // no allowlist state; that reads as "no allowlist file".
  const allowlistState = head.allowlist ?? emptyAllowlistState();
  let allowlistReport = toAllowlistReport(allowlistState);
  if (allowlistState.present) {
    const pathApplied = applyPathEntries(dedupedSecrets, allowlistState.entries);
    const tipApplied = applyTipCommitSuppression(pathApplied.kept, head.headSha, allowlistState.headSuppressed ?? []);
    dedupedSecrets = tipApplied.kept;
    const merged = allowlistState.entries.map((e) => ({ ...e }));
    pathApplied.countsByEntry.forEach((n, i) => {
      merged[i].suppressed += n;
    });
    tipApplied.countsByEntry.forEach((n, i) => {
      merged[i].suppressed += n;
    });
    allowlistReport = toAllowlistReport({ ...allowlistState, entries: merged });
  }
  const { vulnerabilities, unavailable: osvUnavailable, detailCapped, depsChecked, depsQueryable } = await checkDependencies(head.dependencies, {
    queryBudgetMs: options.osv?.queryBudgetMs ?? null,
    detailBudgetMs: options.osv?.detailBudgetMs ?? null,
    // Phase 16: the loop deadline, so an in-flight OSV query does
    // not run its full 15 s past it (see osv.ts).
    deadlineMs: options.deadlineMs,
    onProgress: (p) => {
      progress.depsChecked = p.depsChecked;
      progress.depsTotal = p.depsTotal;
      progress.advisoriesDetailed = p.advisoriesDetailed;
      progress.advisoriesTotal = p.advisoriesTotal;
      emit();
    },
  });
  progress.advisoriesDetailed = vulnerabilities.length - detailCapped;
  progress.advisoriesTotal = vulnerabilities.length;
  progress.depsChecked = depsChecked;
  progress.depsTotal = depsQueryable;
  progress.step = "done";
  emit();

  const posture: PostureIssue[] = [...head.posture];
  if (osvUnavailable) {
    posture.push({ id: "osv-unavailable", title: "Dependency check unavailable", severity: "info", detail: "The public flaw database (OSV.dev) could not be reached, so dependency vulnerabilities could not be checked in this scan.", fix: "Re-run the scan later." });
  }

  const scoreDetail = computeScore({ secrets: dedupedSecrets, vulnerabilities, posture, unpinnedCount: head.unpinnedCount });
  const { score, grade } = scoreDetail;
  const limits = buildLimits({
    filesScanned: head.filesScanned,
    filesTotal: head.filesTotal,
    historyOk: history.ok,
    historyMethod: history.method,
    historyCommitsScanned: history.commitsScanned,
    historyMs: history.historyMs ?? 0,
    historyNote: history.note,
    depsChecked,
    depsQueryable,
    depsTotal: head.dependencies.length,
    advisoriesTotal: vulnerabilities.length,
    detailCapped,
    treeTruncated: head.treeTruncated,
    tarballFallback: head.tarballFallback,
    // Phase 11: the line appears only when a history finding
    // actually carries HEAD-only usage.
    historyUsageFromHead: dedupedSecrets.some((s) => s.usage?.historyOnly === true),
  });
  if (head.retainedIncomplete) {
    limits.push("Some config files could not be kept in memory during the current-files download, so framework detection may be incomplete - every file was still checked for leaked secrets.");
  }
  const allowlistLine = allowlistLimitsLine(allowlistReport);
  if (allowlistLine) limits.push(allowlistLine);
  if (!history.ok) {
    limits.push(`History incomplete: ${history.commitsScanned} newest commit${history.commitsScanned === 1 ? "" : "s"} checked - older commits were not checked in this report.`);
  }

  // Phase 4: every caller gets the full report - the repo is public, so
  // the detail is information already public in the repo. Secrets are
  // still redacted fragments only (see secrets.ts / redact.ts).
  // Phase 5: the full report lists EVERYTHING - all secrets, all
  // dependencies, all advisories. No slice, no cap.
  const full: FullReport = {
    kind: "full",
    repo: head.repo,
    owner: head.owner,
    branch: head.branch,
    commit: head.headSha,
    score,
    grade,
    scoreDetail,
    counts: {
      secrets: dedupedSecrets.length,
      // Phase 10: the honest split - likely-test findings are still
      // counted in `secrets`; Phase 12: they deduct nothing from the
      // score (uncertain deduct half, genuine / untriaged deduct full)
      // - see scoreDetail for the exact breakdown.
      testKeySecrets: dedupedSecrets.filter((s) => s.triage?.verdict === "likely-test-key").length,
      vulnerabilities: vulnerabilities.length,
      frameworks: head.frameworks.length,
      dependencies: head.dependencies.length,
      postureIssues: posture.length,
      filesScanned: head.filesScanned,
      historyCommitsScanned: history.commitsScanned,
    },
    summary: plainSummary({ secrets: dedupedSecrets.length, vulnerabilities: vulnerabilities.length, postureIssues: posture.length, frameworks: head.frameworks.length, secretsByVerdict: { genuine: dedupedSecrets.filter((s) => s.triage?.verdict === "likely-genuine-leak" || !s.triage).length, uncertain: dedupedSecrets.filter((s) => s.triage?.verdict === "uncertain").length, test: dedupedSecrets.filter((s) => s.triage?.verdict === "likely-test-key").length } }),
    scannedAt: new Date().toISOString(),
    historyDepth: HISTORY_DEPTH,
    limits,
    secrets: dedupedSecrets,
    frameworks: head.frameworks,
    dependencies: head.dependencies,
    vulnerabilities,
    posture,
    allowlist: allowlistReport,
  };
  return full;
}
