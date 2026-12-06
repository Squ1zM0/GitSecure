// Repo hygiene checks (Phase 22, from the gitleaks / trufflehog /
// detect-secrets / secretlint pre-commit model in
// test-results/oss-tools/inventory.md). Repo level: every check here
// needs the whole file-name set, not one file's content, so the
// scanner calls scanRepoHygiene once per scan with the retained
// files map (the coordinator wires it into buildPosture in scan.ts).
// Each finding is a complete PostureIssue: detail and fix are
// separate fields, unlike InfraFinding in infra.ts, whose detail
// ends with "Fix: ..." for the caller to split, so no splitting is
// needed here.
//
// Overlap note for the coordinator: the SECURITY.md check below
// intentionally reuses buildPosture's existing "no-security-md" id.
// Wire this one INSTEAD of the inline check in buildPosture, or do
// not wire it, or the report gets the same finding twice. The
// .gitignore checks overlap buildPosture's "no-gitignore" /
// "gitignore-gaps" in spirit but not in shape: those fire on the
// .gitignore alone, these fire per sensitive file that is actually
// present and uncovered.

import type { PostureIssue } from "./types";

// --- Sensitive files: present in the repo, must be gitignored ---

/** True when the repo-relative path names a file that holds, or can
 *  hold, a credential: an env file (but never the .env.example
 *  template), a private key or keystore, a bare private key file, or
 *  a credentials JSON file. Name based only; content is never read. */
function isSensitiveFile(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  const lower = base.toLowerCase();
  if (lower === ".env") return true;
  if (lower.startsWith(".env.") && lower !== ".env.example") return true;
  if (lower.endsWith(".pem") || lower.endsWith(".key") || lower.endsWith(".p12")) return true;
  if (lower === "id_rsa") return true;
  if (lower.startsWith("credentials") && lower.endsWith(".json")) return true;
  return false;
}

// --- .gitignore coverage (real glob matching, not substring) ---

interface GitignoreEntry {
  negated: boolean;
  pattern: string;
}

/** Parse .gitignore lines into ordered entries. Blank lines and
 *  # comments are dropped; a trailing slash marks a directory-only
 *  pattern, which never covers a file. */
function parseGitignore(content: string): GitignoreEntry[] {
  const out: GitignoreEntry[] = [];
  for (const raw of content.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const negated = line.startsWith("!");
    const pattern = (negated ? line.slice(1) : line).trim();
    if (!pattern || pattern.endsWith("/")) continue;
    out.push({ negated, pattern });
  }
  return out;
}

/** Turn one gitignore glob into a regex. `*` and `?` never cross a
 *  slash; a leading double-star slash matches any depth including zero. */
function globToRegExp(glob: string): RegExp {
  let re = "^";
  let i = 0;
  if (glob.startsWith("**/")) {
    re += "(?:.*/)?";
    i = 3;
  }
  for (; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === "*") re += "[^/]*";
    else if (ch === "?") re += "[^/]";
    else if ("\\^$.|+()[]{}".includes(ch)) re += "\\" + ch;
    else re += ch;
  }
  return new RegExp(re + "$");
}

/** Git semantics for the subset that matters here: a pattern with no
 *  slash matches the file name in any directory, so `.env` covers
 *  `config/.env` but NOT `.env.local` (exact match only); a pattern
 *  with a slash matches the repo-relative path. The last matching
 *  pattern wins, so a later `!` negation re-exposes the file. */
function gitignoreCovers(entries: GitignoreEntry[], filePath: string): boolean {
  const base = filePath.split("/").pop() ?? "";
  let covered = false;
  for (const { negated, pattern } of entries) {
    const stripped = pattern.replace(/^\//, "");
    const target = stripped.includes("/") ? filePath : base;
    if (globToRegExp(stripped).test(target)) covered = !negated;
  }
  return covered;
}

// --- Pre-commit secret scanning config ---

/** A .pre-commit-config.yaml counts only when it carries a secrets
 *  hook from one of the five scanners in the inventory (gitleaks,
 *  trufflehog, detect-secrets, secretlint, SecretSentinel). A config
 *  with only formatting hooks does not count. */
const SECRET_SCAN_HOOK = /gitleaks|trufflehog|detect-secrets|secretlint|secretsentinel/i;

function hasPreCommitSecretScan(files: Map<string, string>): boolean {
  for (const [path, content] of files) {
    const base = path.split("/").pop() ?? "";
    if ((base === ".pre-commit-config.yaml" || base === ".pre-commit-config.yml") && SECRET_SCAN_HOOK.test(content)) return true;
    if (base === ".gitleaks.toml" || base === ".secrets.baseline" || base === ".secretsentinelignore") return true;
    if (base.startsWith(".secretlintrc") || /^secretlint\.config\./.test(base)) return true;
  }
  return false;
}

// --- The scan ---

/** Repo hygiene: .gitignore gaps for sensitive files, SECURITY.md,
 *  and pre-commit secret scanning config. One finding per uncovered
 *  sensitive file; the no-.gitignore case is a single finding
 *  naming the files present, not one per file; SECURITY.md and
 *  pre-commit config are one finding each. All findings are medium
 *  or low: an uncovered credential file is medium (the file is one
 *  accidental commit from public), the two missing-config items
 *  are low. */
export function scanRepoHygiene(files: Map<string, string>): PostureIssue[] {
  const out: PostureIssue[] = [];
  const paths = [...files.keys()];

  // .gitignore gaps. The root .gitignore is the one that matters;
  // a nested one is the fallback, matching buildPosture.
  const gitignore = files.get(".gitignore") ?? [...files.entries()].find(([p]) => p.endsWith("/.gitignore"))?.[1];
  const sensitive = paths.filter(isSensitiveFile);
  if (sensitive.length > 0) {
    if (!gitignore) {
      const shown = sensitive.slice(0, 5);
      const rest = sensitive.length - shown.length;
      out.push({
        id: "gitignore-missing-sensitive",
        title: "Sensitive files present with no .gitignore",
        severity: "medium",
        detail: `The repo has ${sensitive.length} sensitive file${sensitive.length === 1 ? "" : "s"} (${shown.join(", ")}${rest > 0 ? ` and ${rest} more` : ""}) but no .gitignore at all, so nothing stops them being committed.`,
        fix: "Add a .gitignore covering .env, *.pem, *.key, *.p12, id_rsa, and credentials*.json.",
        category: "hygiene",
      });
    } else {
      const entries = parseGitignore(gitignore);
      for (const path of sensitive) {
        if (gitignoreCovers(entries, path)) continue;
        const base = path.split("/").pop() ?? path;
        const slug = path.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "");
        out.push({
          id: `gitignore-gap-${slug}`,
          title: `.gitignore does not cover ${base}`,
          severity: "medium",
          detail: `${path} is a sensitive file in the repo, but .gitignore does not ignore it, so it can be committed by accident.`,
          fix: `Add a pattern covering ${base} to .gitignore.`,
          category: "hygiene",
          file: path,
        });
      }
    }
  }

  // SECURITY.md: any path that is SECURITY.md or ends in
  // /SECURITY.md counts, matching buildPosture's inline check, which
  // this replaces. GitHub itself recognises the file at the root,
  // under .github/, and under docs/; the looser any-location rule is
  // kept so no repo that was clean before is newly flagged.
  const hasSecurity = paths.some((p) => p === "SECURITY.md" || p.endsWith("/SECURITY.md"));
  if (!hasSecurity) {
    out.push({
      id: "no-security-md",
      title: "No SECURITY.md",
      severity: "low",
      detail: "There is no SECURITY.md, so someone who finds a vulnerability has no documented way to report it.",
      fix: "Add a SECURITY.md at the repo root or under .github/ with a contact address and a response timeframe.",
      category: "hygiene",
    });
  }

  // Pre-commit secret scanning config.
  if (!hasPreCommitSecretScan(files)) {
    out.push({
      id: "no-precommit-secret-scan",
      title: "No pre-commit secret scanning configured",
      severity: "low",
      detail: "The repo has no pre-commit secret scanning: no .pre-commit-config.yaml with a gitleaks, trufflehog, detect-secrets, secretlint, or SecretSentinel hook, and no .gitleaks.toml, .secrets.baseline, .secretsentinelignore, or secretlint config. A secret can be committed without anything catching it.",
      fix: "Add a pre-commit secret scanner, for example a gitleaks hook in .pre-commit-config.yaml, or a .gitleaks.toml config.",
      category: "hygiene",
    });
  }

  return out;
}
