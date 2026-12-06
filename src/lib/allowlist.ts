// SecretSentinel-style allowlist (Phase 22b) - a repo can declare
// known-safe patterns that GitSecure then does not flag, with the
// allowlist itself visible in the report so it cannot silently hide
// real findings.
//
// FILE AND FORMAT
//   The file is `.gitsecure-allowlist.json` at the repo root, JSON
//   (no new parser dependency, strict shape, easy to generate with
//   node or jq). The name is namespaced to GitSecure so it cannot
//   collide with another tool's config, and it says what it is. Only
//   the root file counts; a nested file of the same name is ignored.
//   The file is read from the scanned repo tree like any other file,
//   and it is itself secret-scanned like any other file: pasting a
//   real secret into it (instead of a digest) is still flagged.
//
//   {
//     "version": 1,
//     "entries": [
//       { "rule": "stripe-secret-key",
//         "sha256": "<64 hex chars>",
//         "reason": "Stripe test key used by the checkout fixture suite" },
//       { "rule": "github-token",
//         "path": "tests/fixtures/**",
//         "reason": "Fake tokens in the test fixtures" },
//       { "rule": "openai-api-key",
//         "pattern": "sk-proj-test-[A-Za-z0-9_-]{20,}",
//         "reason": "Synthetic test keys generated per run with a fixed test prefix" }
//     ]
//   }
//
// ENTRY RULES (every entry must satisfy all of these, or it is invalid,
// ignored, and named in the report notes - never silently skipped):
//   - `rule` is required and must name a detector id from secrets.ts
//     (or "env-file"). An entry can never suppress a finding of a
//     different rule than the one named.
//   - `reason` is required and non-empty: an entry without a reason is
//     invalid. The reason is shown in the report, so a reader can see
//     why each value was allowed.
//   - Exactly one match mechanism, plus an optional path narrowing:
//     `sha256` (digest), `pattern` (regex), or `path` (glob). A digest
//     and a pattern together are invalid (ambiguous). A digest or a
//     pattern may carry a `path` to narrow it further.
//
// DIGEST (the SecretSentinel model)
//   `sha256` is the lowercase hex SHA-256 of the EXACT detector match:
//   the exact substring the detector regex matched in the file (m[0]),
//   as UTF-8, with no trimming and no normalization. For most
//   detectors the match IS the credential (a `ghp_...` token, an
//   `sk_test_...` key); for assignment-style detectors the match
//   includes the assignment as written, e.g. the digest of
//   `aws_secret_access_key = "ABCD..."` is over that whole text.
//   A repo author computes it with:
//     printf '%s' '<exact matched text>' | sha256sum
//   The secret itself never appears in the allowlist file.
//   Two rules cannot use a digest entry: `private-key` (the detector
//   match is only the `-----BEGIN ... PRIVATE KEY-----` line, which
//   carries no distinguishing value - a digest of it would suppress
//   every private key) and `env-file` (no match at all). Digest entries
//   naming those rules are invalid, with a note saying to use
//   rule+path instead.
//
// PATTERN (bounded regex)
//   `pattern` is matched against the same raw matched text, as a FULL
//   match (not a substring), so it can only match values of that
//   shape. Bounds, so a broad pattern cannot swallow a whole category:
//   at most 200 characters, at least 8 literal characters (characters
//   that are not regex syntax - `.*` and `[A-Za-z0-9]+` have none and
//   are rejected), and it must not match the empty string.
//
// PATH (glob)
//   `path` is a glob over the repo-relative file path: `*` inside a
//   segment, `?` one character, `**` across segments, a trailing `/`
//   meaning the whole directory subtree. `..` segments, a leading `/`,
//   and an empty pattern are invalid.
//
// MALFORMED FILE
//   A file that is not JSON, has the wrong top-level shape, names an
//   unsupported version, or is over 64 KB is ignored ENTIRELY (no
//   entry from it applies) and the report notes say so. A malformed
//   allowlist never hides findings silently and never crashes the scan.
//   Individual bad entries are ignored one by one, each named in the
//   notes, and the valid entries still apply.
//
// WHERE IT APPLIES
//   The allowlist runs in scan.ts after secrets and triage, so triage
//   keeps working underneath (a kept finding still carries its triage
//   verdict and its score weight; a suppressed finding is removed
//   before the score is computed, so it deducts nothing).
//   Digest and pattern entries need the raw matched value, which is
//   only in hand while the file content is: they apply to HEAD
//   findings in scanHead, where the content is available for
//   recovery. History findings are suppressed by rule+path entries in
//   assembleReport, plus the tip-commit extension in
//   allowlist-report.ts (a digest/pattern-suppressed value
//   re-appearing as a finding from the HEAD commit itself). Threading
//   raw values through the history walk is a follow-up, not this build.

import { createHash } from "node:crypto";
import { DETECTORS, type ScannedLine } from "./secrets";
import { redactSecret } from "./redact";
import { ALLOWLIST_FILENAME, ALLOWLIST_MAX_NOTES, globMatch } from "./allowlist-report";
import type { AllowlistEntryKind, AllowlistEntryState, AllowlistHeadSuppressedKey, AllowlistState, SecretFinding } from "./types";

export { ALLOWLIST_FILENAME };

/** A parsed allowlist file: the validated entries plus every note
 *  about what was ignored and why. `present` is false only when the
 *  file does not exist at all - a malformed file is present with zero
 *  entries and a note, so the report can say so. */
export interface ParsedAllowlist {
  present: boolean;
  entries: AllowlistEntryState[];
  notes: string[];
}

/** Largest allowlist file parsed: a bound on parse work, not on the
 *  scan - a bigger file is ignored with a note, never truncated. */
export const ALLOWLIST_MAX_BYTES = 64 * 1024;
/** Longest pattern string accepted. */
export const ALLOWLIST_MAX_PATTERN_LEN = 200;
/** Fewest literal characters a pattern must carry. */
export const ALLOWLIST_MIN_PATTERN_LITERALS = 8;

/** Rules a digest entry cannot name: the detector match carries no
 *  distinguishing value for these, so a digest would suppress more
 *  than the one value (see the module header). */
const DIGEST_FORBIDDEN_RULES = new Set(["private-key", "env-file"]);

/** Every rule an entry may name: the detector ids plus the env-file
 *  finding type, which is not a detector but is a secret finding. */
const KNOWN_RULES = new Set<string>([...DETECTORS.map((d) => d.id), "env-file"]);

/** SHA-256 hex of a string, UTF-8. The digest definition: the exact
 *  detector match, no trimming, no normalization. */
export function sha256Hex(data: string): string {
  return createHash("sha256").update(data, "utf8").digest("hex");
}

function capNotes(notes: string[]): string[] {
  if (notes.length <= ALLOWLIST_MAX_NOTES) return notes;
  const kept = notes.slice(0, ALLOWLIST_MAX_NOTES);
  kept.push(`... and ${notes.length - ALLOWLIST_MAX_NOTES} more invalid entries (same file, same rules).`);
  return kept;
}

/** Count the literal characters in a regex pattern: escaped pairs
 *  count their escaped character as literal, character-class contents
 *  (`[...]`) and `{n,m}` quantifiers count as nothing (a set or a
 *  count is not a literal), and unescaped regex syntax
 *  (`.*+?^$()|`) counts as nothing. */
export function patternLiteralCount(pattern: string): number {
  let count = 0;
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "\\" && i + 1 < pattern.length) {
      count++;
      i++;
      continue;
    }
    if (c === "[") {
      // Skip the whole character class, including a leading ^ and a
      // leading ] (both literal inside a class, still not literals
      // of the value being matched).
      i++;
      if (pattern[i] === "^") i++;
      if (pattern[i] === "]") i++;
      while (i < pattern.length && pattern[i] !== "]") {
        if (pattern[i] === "\\") i++;
        i++;
      }
      continue;
    }
    if (c === "{") {
      const q = /^\{\d*(,\d*)?\}/.exec(pattern.slice(i));
      if (q) {
        i += q[0].length - 1;
        continue;
      }
      count++;
      continue;
    }
    if (".*+?^$()|".includes(c)) continue;
    count++;
  }
  return count;
}

/** Validate a pattern entry's regex. Returns the problem, or null
 *  when the pattern is acceptable. */
function patternProblem(pattern: string): string | null {
  if (pattern.length === 0) return "pattern is empty";
  if (pattern.length > ALLOWLIST_MAX_PATTERN_LEN) return `pattern is longer than ${ALLOWLIST_MAX_PATTERN_LEN} characters`;
  if (patternLiteralCount(pattern) < ALLOWLIST_MIN_PATTERN_LITERALS) {
    return `pattern has fewer than ${ALLOWLIST_MIN_PATTERN_LITERALS} literal characters - a broad pattern could suppress a whole category`;
  }
  let re: RegExp;
  try {
    re = new RegExp(`^(?:${pattern})$`);
  } catch {
    return "pattern is not a valid regular expression";
  }
  if (re.test("")) return "pattern matches the empty string";
  return null;
}

/** Normalize and validate a path glob. A trailing `/` means the whole
 *  directory subtree. Returns the normalized pattern, or the problem. */
function normalizePathPattern(raw: string): { path?: string; problem?: string } {
  if (raw.length === 0) return { problem: "path is empty" };
  if (raw.startsWith("/")) return { problem: "path must be repo-relative (no leading /)" };
  const trimmed = raw.endsWith("/") ? raw.slice(0, -1) : raw;
  if (trimmed.length === 0) return { problem: "path is empty" };
  if (trimmed.split("/").some((s) => s === "..")) return { problem: "path must not contain .. segments" };
  return { path: raw.endsWith("/") ? `${trimmed}/**` : trimmed };
}

/** Validate one raw entry object. Returns the validated entry, or
 *  appends the reason to `notes` and returns null (the entry is
 *  ignored). `index` is the entry's position in the file, for notes. */
function validateEntry(raw: unknown, index: number, notes: string[]): AllowlistEntryState | null {
  const label = `entry ${index}`;
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    notes.push(`Allowlist ${label} ignored: not an object.`);
    return null;
  }
  const e = raw as Record<string, unknown>;
  if (typeof e.rule !== "string" || e.rule.length === 0) {
    notes.push(`Allowlist ${label} ignored: rule is missing or empty (every entry must name the detector rule it allows).`);
    return null;
  }
  if (!KNOWN_RULES.has(e.rule)) {
    notes.push(`Allowlist ${label} ignored: unknown rule "${e.rule}" - check the spelling against the detector list.`);
    return null;
  }
  if (typeof e.reason !== "string" || e.reason.trim().length === 0) {
    notes.push(`Allowlist ${label} ignored: reason is missing or empty (every entry must say why the value is known-safe).`);
    return null;
  }
  const reason = (e.reason as string).trim();
  const hasDigest = typeof e.sha256 === "string" && (e.sha256 as string).length > 0;
  const hasPattern = typeof e.pattern === "string" && (e.pattern as string).length > 0;
  const hasPath = typeof e.path === "string" && (e.path as string).length > 0;
  if (!hasDigest && !hasPattern && !hasPath) {
    notes.push(`Allowlist ${label} ignored: no match - give a sha256 digest, a pattern, or a path.`);
    return null;
  }
  if (hasDigest && hasPattern) {
    notes.push(`Allowlist ${label} ignored: give either a sha256 digest or a pattern, not both.`);
    return null;
  }
  let kind: AllowlistEntryKind;
  let sha256: string | undefined;
  let pattern: string | undefined;
  let path: string | undefined;
  if (hasDigest) {
    kind = "digest";
    const rawDigest = (e.sha256 as string).trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(rawDigest)) {
      notes.push(`Allowlist ${label} ignored: sha256 must be 64 lowercase hex characters (the SHA-256 of the exact matched value).`);
      return null;
    }
    if (DIGEST_FORBIDDEN_RULES.has(e.rule)) {
      notes.push(
        `Allowlist ${label} ignored: a digest entry cannot name rule "${e.rule}" - its detector match carries no distinguishing value, so a digest would suppress more than one value. Use a rule and path entry for it instead.`,
      );
      return null;
    }
    sha256 = rawDigest;
  } else if (hasPattern) {
    kind = "pattern";
    const problem = patternProblem(e.pattern as string);
    if (problem) {
      notes.push(`Allowlist ${label} ignored: ${problem}.`);
      return null;
    }
    pattern = e.pattern as string;
  } else {
    kind = "path";
  }
  if (hasPath) {
    const norm = normalizePathPattern(e.path as string);
    if (norm.problem) {
      notes.push(`Allowlist ${label} ignored: ${norm.problem}.`);
      return null;
    }
    path = norm.path;
  }
  return { rule: e.rule, kind, sha256, path, pattern, reason, suppressed: 0 };
}

/** Parse the allowlist file content (`null` when the file does not
 *  exist). Never throws: a malformed file yields present=true with
 *  zero entries and a note, so the scan continues and the report says
 *  the file was ignored. */
export function parseAllowlist(content: string | null): ParsedAllowlist {
  if (content === null) return { present: false, entries: [], notes: [] };
  if (Buffer.byteLength(content, "utf8") > ALLOWLIST_MAX_BYTES) {
    return {
      present: true,
      entries: [],
      notes: [`Allowlist file ignored: it is larger than ${ALLOWLIST_MAX_BYTES / 1024} KB - an allowlist that big is a mistake, not a list.`],
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content) as unknown;
  } catch {
    return {
      present: true,
      entries: [],
      notes: ["Allowlist file ignored: it is not valid JSON - fix the file and re-run the scan. No entry from it was applied."],
    };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return {
      present: true,
      entries: [],
      notes: ["Allowlist file ignored: the top level must be an object with an \"entries\" array. No entry from it was applied."],
    };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== undefined && obj.version !== 1) {
    return {
      present: true,
      entries: [],
      notes: [`Allowlist file ignored: unsupported version ${JSON.stringify(obj.version)} - this scanner reads version 1. No entry from it was applied.`],
    };
  }
  if (!Array.isArray(obj.entries)) {
    return {
      present: true,
      entries: [],
      notes: ["Allowlist file ignored: \"entries\" must be an array. No entry from it was applied."],
    };
  }
  const notes: string[] = [];
  const entries: AllowlistEntryState[] = [];
  obj.entries.forEach((raw, i) => {
    const entry = validateEntry(raw, i, notes);
    if (entry) entries.push(entry);
  });
  return { present: true, entries, notes: capNotes(notes) };
}

/** Parse into the scan-time state shape (entries carry a suppressed
 *  count, starting at 0). */
export function parseAllowlistToState(content: string | null): AllowlistState {
  const parsed = parseAllowlist(content);
  return { present: parsed.present, entries: parsed.entries, notes: parsed.notes, headSuppressed: [] };
}

/** An allowlist state for a repo with no allowlist file. */
export function emptyAllowlistState(): AllowlistState {
  return { present: false, entries: [], notes: [], headSuppressed: [] };
}

// ---------------------------------------------------------------------------
// Raw-value recovery (for digest and pattern entries).
// ---------------------------------------------------------------------------

/** Recover the raw matched value for a finding, from the content it
 *  sits in: re-run the finding's detector regex on the finding's line
 *  and take the match whose redacted form equals the finding's
 *  fragment. The raw value never leaves this function except as a
 *  hash or a regex test: it is never stored, logged, or put on the
 *  finding. `content` is a whole file (HEAD) or the added lines of a
 *  history diff (each with its file line number). Returns null when
 *  the value cannot be recovered - then digest and pattern entries
 *  simply do not match, and the finding stays flagged. */
export function recoverRawValue(finding: SecretFinding, content: string | ScannedLine[]): string | null {
  const detector = DETECTORS.find((d) => d.id === finding.type);
  if (!detector) return null;
  const lines: { line: number; text: string }[] =
    typeof content === "string"
      ? content.split("\n").map((text, i) => ({ line: i + 1, text }))
      : content;
  const candidates = [
    ...lines.filter((l) => l.line === finding.line),
    ...lines.filter((l) => l.line !== finding.line),
  ];
  for (const { text } of candidates) {
    if (!text) continue;
    const re = new RegExp(detector.pattern.source, detector.pattern.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) break;
      if (redactSecret(m[0]) === finding.fragment) return m[0];
    }
  }
  return null;
}

/** True when one entry matches a finding. The rule must equal the
 *  finding's type first - an entry can never suppress a finding of a
 *  different rule. A digest entry needs the raw value (null means no
 *  match, never a pass); a pattern entry full-matches the raw value;
 *  a path entry needs only the file path, and a digest/pattern entry
 *  with a path needs that too. */
export function entryMatches(
  entry: AllowlistEntryState,
  finding: SecretFinding,
  rawValue: string | null,
): boolean {
  if (entry.rule !== finding.type) return false;
  if (entry.path && !globMatch(entry.path, finding.file)) return false;
  if (entry.kind === "digest") {
    if (rawValue === null || !entry.sha256) return false;
    return sha256Hex(rawValue) === entry.sha256;
  }
  if (entry.kind === "pattern") {
    if (rawValue === null || !entry.pattern) return false;
    return new RegExp(`^(?:${entry.pattern})$`).test(rawValue);
  }
  return true; // path entry: rule + path already checked
}

/** Apply a parsed allowlist to a findings list. `getContent` supplies
 *  the content for raw-value recovery per finding (whole-file content
 *  for HEAD findings, added lines for history findings); when it
 *  returns undefined for a finding, digest and pattern entries cannot
 *  match that finding, and only rule+path entries can. Returns the
 *  kept findings, per-entry suppressed counts (by entry index), and
 *  the keys of findings suppressed by digest/pattern entries (for the
 *  tip-commit extension in allowlist-report.ts). The first matching
 *  entry in file order wins, so one finding is never counted twice.
 *  Suppressed findings are removed here - the caller owns the counts
 *  and the report, and the score is computed from the kept list only. */
export function applyAllowlist(
  findings: SecretFinding[],
  state: AllowlistState,
  getContent?: (finding: SecretFinding) => string | ScannedLine[] | undefined,
): {
  kept: SecretFinding[];
  countsByEntry: Map<number, number>;
  headSuppressed: AllowlistHeadSuppressedKey[];
} {
  const countsByEntry = new Map<number, number>();
  const headSuppressed: AllowlistHeadSuppressedKey[] = [];
  const kept: SecretFinding[] = [];
  for (const f of findings) {
    let matched: number | null = null;
    let rawValue: string | null | undefined;
    for (let i = 0; i < state.entries.length; i++) {
      const entry = state.entries[i];
      if (entry.rule !== f.type) continue;
      if (entry.kind === "digest" || entry.kind === "pattern") {
        if (rawValue === undefined) {
          const content = getContent?.(f);
          rawValue = content === undefined ? null : recoverRawValue(f, content);
        }
      }
      if (entryMatches(entry, f, rawValue ?? null)) {
        matched = i;
        break;
      }
    }
    if (matched === null) {
      kept.push(f);
      continue;
    }
    countsByEntry.set(matched, (countsByEntry.get(matched) ?? 0) + 1);
    if (state.entries[matched].kind !== "path") {
      headSuppressed.push({ entry: matched, type: f.type, file: f.file, line: f.line, fragment: f.fragment });
    }
  }
  return { kept, countsByEntry, headSuppressed };
}
