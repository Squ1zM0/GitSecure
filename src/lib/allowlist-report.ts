// Allowlist report shaping and client-safe matching (Phase 22b).
//
// This module is CLIENT-SAFE: no node imports, so the browser can use
// it (provisional.ts builds the provisional report client-side from
// the saved HEAD partial). The server-only parts - parsing the file,
// SHA-256 digests, pattern entries - live in allowlist.ts, which
// imports this file.
//
// What lives here:
//   - the report shape (AllowlistReport) and the conversion from the
//     scan-time state (AllowlistState) to that shape,
//   - glob matching for rule+path entries,
//   - applying rule+path entries to a findings list,
//   - the tip-commit extension (see below).
//
// The report never carries a full digest: only the first 12 hex
// characters, so a reader can tell which entry suppressed what
// without the report becoming a second copy of the digests. The full
// digest is in the repo's own allowlist file, which is public repo
// content.

import type { AllowlistAppliedEntry, AllowlistEntryState, AllowlistHeadSuppressedKey, AllowlistReport, AllowlistState, SecretFinding } from "./types";

export const ALLOWLIST_FILENAME = ".gitsecure-allowlist.json";
/** How many hex characters of a digest the report shows. */
export const ALLOWLIST_DIGEST_PREFIX_LEN = 12;
/** Notes are capped so a file with hundreds of bad entries does not
 *  bloat the report - the cap line says how many more there were. */
export const ALLOWLIST_MAX_NOTES = 20;

/** An allowlist state for a repo with no allowlist file. */
export function emptyAllowlistState(): AllowlistState {
  return { present: false, entries: [], notes: [], headSuppressed: [] };
}

/** Shape the scan-time state into the report field. Pure data mapping:
 *  full digests become 12-char prefixes, suppressed counts carry over.
 *  When a file exists but nothing was suppressed, entries still list
 *  (with 0) so the report shows what was allowed and why. */
export function toAllowlistReport(state: AllowlistState): AllowlistReport {
  const entries: AllowlistAppliedEntry[] = state.entries.map((e) => {
    const out: AllowlistAppliedEntry = {
      rule: e.rule,
      kind: e.kind,
      reason: e.reason,
      suppressed: e.suppressed,
    };
    if (e.kind === "digest" && e.sha256) out.digestPrefix = e.sha256.slice(0, ALLOWLIST_DIGEST_PREFIX_LEN);
    if (e.path) out.path = e.path;
    if (e.pattern) out.pattern = e.pattern;
    return out;
  });
  const notes = [...state.notes];
  // Digest and pattern entries only ever match while the file content
  // is in hand (the HEAD scan). Say so when such an entry exists, so
  // a reader does not expect an old-commit finding to be suppressed
  // by a digest - history findings are suppressed by rule and path.
  if (state.present && state.entries.some((e) => e.kind === "digest" || e.kind === "pattern")) {
    notes.push(
      "Digest and pattern entries apply to the current files only: a finding from an older commit is suppressed by a rule and path entry, not by a digest, because the raw value is only available while the file content is in hand.",
    );
  }
  return {
    present: state.present,
    file: ALLOWLIST_FILENAME,
    entries,
    suppressedTotal: entries.reduce((a, e) => a + e.suppressed, 0),
    notes,
  };
}

/** One honest limits line for a report that suppressed findings, or
 *  null when nothing was suppressed. The line points at the Allowlist
 *  section, where the entries and reasons are listed. */
export function allowlistLimitsLine(report: AllowlistReport): string | null {
  if (!report.present || report.suppressedTotal === 0) return null;
  return `Allowlist ${ALLOWLIST_FILENAME} suppressed ${report.suppressedTotal} finding${report.suppressedTotal === 1 ? "" : "s"} - see the Allowlist section for which entries applied and why.`;
}

// ---------------------------------------------------------------------------
// Glob matching for rule+path entries.
// ---------------------------------------------------------------------------

/** Match one path segment against a glob segment: `*` matches any run
 *  of characters inside the segment, `?` matches exactly one. */
function matchSegment(globSeg: string, pathSeg: string): boolean {
  let re = "^";
  for (let i = 0; i < globSeg.length; i++) {
    const c = globSeg[i];
    if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(re + "$").test(pathSeg);
}

/** Match a repo-relative path against a glob pattern. `**` as a whole
 *  segment matches any number of segments (including zero), so
 *  `tests/**` covers a whole subtree and a leading `**` segment
 *  covers files at any depth. A plain path with no wildcards matches
 *  exactly. */
export function globMatch(pattern: string, path: string): boolean {
  const pSegs = pattern.split("/");
  const fSegs = path.split("/");
  const rec = (pi: number, fi: number): boolean => {
    if (pi === pSegs.length) return fi === fSegs.length;
    if (pSegs[pi] === "**") {
      for (let k = fi; k <= fSegs.length; k++) {
        if (rec(pi + 1, k)) return true;
      }
      return false;
    }
    if (fi >= fSegs.length) return false;
    return matchSegment(pSegs[pi], fSegs[fi]) && rec(pi + 1, fi + 1);
  };
  return rec(0, 0);
}

/** True when a rule+path entry matches a finding: the rule must be
 *  the finding's detector type, and the finding's file must match the
 *  entry's glob. The rule check is what stops an entry from ever
 *  suppressing a finding of a different rule. */
export function pathEntryMatches(entry: AllowlistEntryState, finding: SecretFinding): boolean {
  if (entry.rule !== finding.type) return false;
  if (!entry.path) return false;
  return globMatch(entry.path, finding.file);
}

/** Apply rule+path entries to a findings list. Returns the kept
 *  findings plus, per entry index, how many findings that entry
 *  suppressed. The first matching entry (in file order) wins, so one
 *  finding is never counted twice. Entries of other kinds are skipped
 *  here - they need the raw value (allowlist.ts) or a HEAD key (below). */
export function applyPathEntries(
  findings: SecretFinding[],
  entries: AllowlistEntryState[],
): { kept: SecretFinding[]; countsByEntry: Map<number, number> } {
  const countsByEntry = new Map<number, number>();
  const kept: SecretFinding[] = [];
  for (const f of findings) {
    let matched: number | null = null;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      if (e.kind !== "path") continue;
      if (pathEntryMatches(e, f)) {
        matched = i;
        break;
      }
    }
    if (matched === null) kept.push(f);
    else countsByEntry.set(matched, (countsByEntry.get(matched) ?? 0) + 1);
  }
  return { kept, countsByEntry };
}

// ---------------------------------------------------------------------------
// Tip-commit extension.
// ---------------------------------------------------------------------------

/** Suppress a history finding that is the SAME matched value a
 *  digest or pattern entry already suppressed at HEAD, re-appearing
 *  as a finding from the HEAD commit itself.
 *
 *  Why this exists: the history walk includes the HEAD commit, so a
 *  value introduced in the latest commit is found twice - once by the
 *  HEAD scan (suppressed by the digest) and once by the history walk
 *  (where the raw value is no longer available to re-check the
 *  digest). Without this, a repo that adds a fixture and its
 *  allowlist entry in one commit would still show the finding.
 *
 *  Why it is exact, not a guess: the history finding's commit must be
 *  the HEAD commit (short sha), and its type, file, line, and
 *  redacted fragment must equal the suppressed HEAD finding's. The
 *  HEAD commit is the newest commit, so nothing changed the file
 *  after it: same file, same line, same detector, same fragment
 *  means the same line text, the same regex match, and therefore the
 *  same digest. It never applies to older commits - those need a
 *  rule+path entry. */
export function applyTipCommitSuppression(
  findings: SecretFinding[],
  headSha: string,
  headSuppressed: AllowlistHeadSuppressedKey[],
): { kept: SecretFinding[]; countsByEntry: Map<number, number> } {
  const countsByEntry = new Map<number, number>();
  if (headSuppressed.length === 0) return { kept: findings, countsByEntry };
  const headShort = headSha.slice(0, 7);
  const kept: SecretFinding[] = [];
  for (const f of findings) {
    if (f.commit !== headShort) {
      kept.push(f);
      continue;
    }
    const key = headSuppressed.find(
      (k) => k.type === f.type && k.file === f.file && k.line === f.line && k.fragment === f.fragment,
    );
    if (!key) {
      kept.push(f);
      continue;
    }
    countsByEntry.set(key.entry, (countsByEntry.get(key.entry) ?? 0) + 1);
  }
  return { kept, countsByEntry };
}
