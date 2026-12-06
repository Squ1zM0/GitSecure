// Phase 22b allowlist test - the SecretSentinel-style allowlist:
// a repo can declare known-safe values by SHA-256 digest, rule+path,
// or bounded pattern, each with a required reason, and GitSecure does
// not flag them - with the allowlist itself visible in the report.
//
// Run: npx tsx scripts/test-phase22b-allowlist.ts
//
// All secret-shaped values are assembled from fragments at runtime
// (a prefix plus a repeated character) - no literal secret-pattern
// string is ever written in this file (GitHub push protection blocks
// those even when fake). The digest of a value is computed in memory
// with the same sha256Hex the scanner uses, exactly as a repo author
// would compute it over the exact matched text.

import { createHash } from "node:crypto";
import { scanTextForSecrets } from "../src/lib/secrets";
import { triageFindings } from "../src/lib/triage";
import { computeScore } from "../src/lib/score";
import {
  ALLOWLIST_MAX_BYTES,
  applyAllowlist,
  emptyAllowlistState,
  entryMatches,
  parseAllowlist,
  parseAllowlistToState,
  patternLiteralCount,
  recoverRawValue,
  sha256Hex,
} from "../src/lib/allowlist";
import {
  ALLOWLIST_DIGEST_PREFIX_LEN,
  allowlistLimitsLine,
  applyPathEntries,
  applyTipCommitSuppression,
  globMatch,
  toAllowlistReport,
} from "../src/lib/allowlist-report";
import type { AllowlistState, SecretFinding } from "../src/lib/types";

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

// --- Invented values, assembled in memory (never literal) ---
const ghToken = "ghp_" + "A".repeat(36);
const ghTokenOther = "ghp_" + "B".repeat(36);
const stripeTest = "sk_test_" + "C".repeat(24);
const slackTok = "xoxb-" + "D".repeat(24);
const openaiTest = "sk-proj-test-" + "E".repeat(20);
const openaiLive = "sk-proj-live-" + "F".repeat(20);

function scanFile(path: string, content: string, commit: string | null = "HEAD"): SecretFinding[] {
  return scanTextForSecrets({ path, content, commit });
}
function digestOf(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}
function allowlistJson(entries: unknown[], version: unknown = 1): string {
  return JSON.stringify({ version, entries });
}
function triaged(findings: SecretFinding[], contentByFile: Map<string, string>): SecretFinding[] {
  return triageFindings(findings, (f) => ({ content: contentByFile.get(f.file) }));
}

// --- A: parsing and validation ---

check("Parse: null content is no file", (() => {
  const p = parseAllowlist(null);
  return !p.present && p.entries.length === 0 && p.notes.length === 0;
})());

check("Parse: valid digest entry", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken), reason: "Known test token" }]));
  return p.present && p.entries.length === 1 && p.entries[0].kind === "digest" && p.entries[0].rule === "github-token";
})());

check("Parse: valid path entry", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", path: "tests/fixtures/**", reason: "Fake tokens" }]));
  return p.entries.length === 1 && p.entries[0].kind === "path" && p.entries[0].path === "tests/fixtures/**";
})());

check("Parse: valid pattern entry", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "openai-api-key", pattern: "sk-proj-test-[A-Za-z0-9_-]{20,}", reason: "Synthetic test keys" }]));
  return p.entries.length === 1 && p.entries[0].kind === "pattern";
})());

check("Parse: trailing slash path becomes subtree glob", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", path: "tests/fixtures/", reason: "Fake tokens" }]));
  return p.entries.length === 1 && p.entries[0].path === "tests/fixtures/**";
})());

check("Parse: malformed JSON is present with zero entries and a note", (() => {
  const p = parseAllowlist("{not json");
  return p.present && p.entries.length === 0 && p.notes.some((n) => /not valid JSON/.test(n));
})());

check("Parse: top-level array is ignored with a note", (() => {
  const p = parseAllowlist(JSON.stringify([{ rule: "github-token", path: "tests/**", reason: "x" }]));
  return p.present && p.entries.length === 0 && p.notes.some((n) => /top level must be an object/.test(n));
})());

check("Parse: entries not an array is ignored with a note", (() => {
  const p = parseAllowlist(JSON.stringify({ version: 1, entries: "nope" }));
  return p.present && p.entries.length === 0 && p.notes.some((n) => /"entries" must be an array/.test(n));
})());

check("Parse: unsupported version is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", path: "tests/**", reason: "x" }], 2));
  return p.present && p.entries.length === 0 && p.notes.some((n) => /unsupported version/.test(n));
})());

check("Parse: version 1 is accepted, version absent is accepted", (() => {
  const a = parseAllowlist(allowlistJson([{ rule: "github-token", path: "tests/**", reason: "x" }], 1));
  const b = parseAllowlist(JSON.stringify({ entries: [{ rule: "github-token", path: "tests/**", reason: "x" }] }));
  return a.entries.length === 1 && b.entries.length === 1;
})());

check("Parse: missing reason is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken) }]));
  return p.entries.length === 0 && p.notes.some((n) => /reason is missing/.test(n));
})());

check("Parse: blank reason is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", path: "tests/**", reason: "   " }]));
  return p.entries.length === 0 && p.notes.some((n) => /reason is missing/.test(n));
})());

check("Parse: unknown rule is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "githb-token", path: "tests/**", reason: "Typo" }]));
  return p.entries.length === 0 && p.notes.some((n) => /unknown rule/.test(n));
})());

check("Parse: rule with no mechanism is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", reason: "No match given" }]));
  return p.entries.length === 0 && p.notes.some((n) => /no match/.test(n));
})());

check("Parse: digest plus pattern together is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken), pattern: "ghp_[A-Za-z0-9]{36}", reason: "Both" }]));
  return p.entries.length === 0 && p.notes.some((n) => /either a sha256 digest or a pattern/.test(n));
})());

check("Parse: short digest is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", sha256: "abcd1234", reason: "Too short" }]));
  return p.entries.length === 0 && p.notes.some((n) => /64 lowercase hex/.test(n));
})());

check("Parse: non-hex digest is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", sha256: "z".repeat(64), reason: "Not hex" }]));
  return p.entries.length === 0 && p.notes.some((n) => /64 lowercase hex/.test(n));
})());

check("Parse: uppercase digest is accepted and normalized", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken).toUpperCase(), reason: "Upper" }]));
  return p.entries.length === 1 && p.entries[0].sha256 === digestOf(ghToken);
})());

check("Parse: digest for private-key is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "private-key", sha256: digestOf("x".repeat(40)), reason: "Test key" }]));
  return p.entries.length === 0 && p.notes.some((n) => /cannot name rule "private-key"/.test(n));
})());

check("Parse: digest for env-file is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "env-file", sha256: digestOf("x".repeat(40)), reason: "Env" }]));
  return p.entries.length === 0 && p.notes.some((n) => /cannot name rule "env-file"/.test(n));
})());

check("Parse: path with .. is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", path: "tests/../src/**", reason: "Traversal" }]));
  return p.entries.length === 0 && p.notes.some((n) => /\.\. segments/.test(n));
})());

check("Parse: absolute path is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "github-token", path: "/tests/**", reason: "Absolute" }]));
  return p.entries.length === 0 && p.notes.some((n) => /repo-relative/.test(n));
})());

check("Parse: overbroad pattern .* is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "openai-api-key", pattern: ".*", reason: "Too broad" }]));
  return p.entries.length === 0 && p.notes.some((n) => /fewer than 8 literal/.test(n));
})());

check("Parse: pattern with fewer than 8 literals is ignored", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "openai-api-key", pattern: "sk-[A-Za-z0-9]{20,}", reason: "Short" }]));
  return p.entries.length === 0 && p.notes.some((n) => /fewer than 8 literal/.test(n));
})());

check("Parse: pattern matching the empty string is ignored", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "openai-api-key", pattern: "(abcdefgh)?", reason: "Empty match" }]));
  return p.entries.length === 0 && p.notes.some((n) => /matches the empty string/.test(n));
})());

check("Parse: pattern over 200 chars is ignored", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "openai-api-key", pattern: "sk-proj-test-" + "[A-Za-z0-9]".repeat(25), reason: "Too long" }]));
  return p.entries.length === 0 && p.notes.some((n) => /longer than 200/.test(n));
})());

check("Parse: invalid regex is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson([{ rule: "openai-api-key", pattern: "sk-proj-test-[A-Za-z0-9", reason: "Broken" }]));
  return p.entries.length === 0 && p.notes.some((n) => /not a valid regular expression/.test(n));
})());

check("Parse: non-object entry is ignored with a note", (() => {
  const p = parseAllowlist(allowlistJson(["just a string", { rule: "github-token", path: "tests/**", reason: "Good one" }]));
  return p.entries.length === 1 && p.notes.some((n) => /not an object/.test(n));
})());

check("Parse: valid entries still apply when a sibling is invalid", (() => {
  const p = parseAllowlist(allowlistJson([
    { rule: "github-token", path: "tests/**" },
    { rule: "github-token", path: "tests/**", reason: "Good one" },
  ]));
  return p.entries.length === 1 && p.notes.length === 1;
})());

check("Parse: oversized file is ignored with a note", (() => {
  const p = parseAllowlist(" ".repeat(ALLOWLIST_MAX_BYTES + 1));
  return p.present && p.entries.length === 0 && p.notes.some((n) => /larger than 64 KB/.test(n));
})());

check("Parse: notes are capped with a summary line", (() => {
  const bad = Array.from({ length: 30 }, () => ({ rule: "github-token", path: "tests/**" }));
  const p = parseAllowlist(allowlistJson(bad));
  return p.notes.length === 21 && /10 more invalid entries/.test(p.notes[20] ?? "");
})());

// --- B: glob matching ---

check("Glob: exact path matches, other path does not", globMatch("tests/fixtures/keys.json", "tests/fixtures/keys.json") && !globMatch("tests/fixtures/keys.json", "tests/fixtures/other.json"));
check("Glob: * stays inside one segment", globMatch("tests/*.json", "tests/a.json") && !globMatch("tests/*.json", "tests/a/b.json"));
check("Glob: ** crosses segments", globMatch("tests/**", "tests/a/b/c.txt") && globMatch("tests/**", "tests/a.txt"));
check("Glob: leading ** matches at any depth", globMatch("**/*.json", "a/b/c.json") && globMatch("**/*.json", "c.json"));
check("Glob: ? matches exactly one character", globMatch("tests/file?.json", "tests/file1.json") && !globMatch("tests/file?.json", "tests/file12.json"));
check("Glob: ** matches zero segments", globMatch("tests/**/keys.json", "tests/keys.json"));

// --- C: digest mechanism ---

const ghContent = `const token = "${ghToken}";\n`;
const ghFinding = scanFile("src/config.ts", ghContent).find((f) => f.type === "github-token")!;
check("Digest: detector fires on the planted token", ghFinding !== undefined, `${scanFile("src/config.ts", ghContent).length} findings`);

const digestState = parseAllowlistToState(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken), reason: "Known test token" }]));
check("Digest: exact digest suppresses the finding", (() => {
  const r = applyAllowlist([ghFinding], digestState, () => ghContent);
  return r.kept.length === 0 && r.countsByEntry.get(0) === 1;
})());

check("Digest: wrong digest does not suppress", (() => {
  const wrong = parseAllowlistToState(allowlistJson([{ rule: "github-token", sha256: digestOf(ghTokenOther), reason: "Different value" }]));
  const r = applyAllowlist([ghFinding], wrong, () => ghContent);
  return r.kept.length === 1;
})());

check("Digest: entry for another rule does not suppress", (() => {
  const other = parseAllowlistToState(allowlistJson([{ rule: "slack-token", sha256: digestOf(ghToken), reason: "Wrong rule" }]));
  const r = applyAllowlist([ghFinding], other, () => ghContent);
  return r.kept.length === 1;
})());

check("Digest: same value in another file is still suppressed (digest is value-scoped, not path-scoped)", (() => {
  const elsewhere = scanFile("src/other.ts", ghContent).find((f) => f.type === "github-token")!;
  const r = applyAllowlist([elsewhere], digestState, () => ghContent);
  return r.kept.length === 0;
})());

check("Digest: digest plus path narrows to that path only", (() => {
  const narrowed = parseAllowlistToState(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken), path: "src/config.ts", reason: "Only here" }]));
  const here = applyAllowlist([ghFinding], narrowed, () => ghContent);
  const elsewhere = scanFile("src/other.ts", ghContent).find((f) => f.type === "github-token")!;
  const there = applyAllowlist([elsewhere], narrowed, () => ghContent);
  return here.kept.length === 0 && there.kept.length === 1;
})());

check("Digest: no content available means no match (finding stays flagged)", (() => {
  const r = applyAllowlist([ghFinding], digestState, () => undefined);
  return r.kept.length === 1;
})());

check("Digest: recoverRawValue returns the exact matched text", recoverRawValue(ghFinding, ghContent) === ghToken);
check("Digest: sha256Hex is the SHA-256 of the exact match", sha256Hex(ghToken) === digestOf(ghToken));
check("Digest: patternLiteralCount counts literals only", patternLiteralCount("sk-proj-test-[A-Za-z0-9_-]{20,}") === 13 && patternLiteralCount(".*") === 0);

// --- D: rule+path mechanism ---

const fixtureFinding = scanFile("tests/fixtures/keys.ts", `const t = "${ghToken}";\n`).find((f) => f.type === "github-token")!;
const prodFinding = scanFile("src/config.ts", `const t = "${ghToken}";\n`).find((f) => f.type === "github-token")!;
const slackFixture = scanFile("tests/fixtures/keys.ts", `const t = "${slackTok}";\n`).find((f) => f.type === "slack-token")!;
const pathState = parseAllowlistToState(allowlistJson([{ rule: "github-token", path: "tests/fixtures/**", reason: "Fake tokens in fixtures" }]));

check("Path: rule+path hit is suppressed", (() => {
  const r = applyAllowlist([fixtureFinding], pathState, () => undefined);
  return r.kept.length === 0 && r.countsByEntry.get(0) === 1;
})());

check("Path: same rule outside the path is not suppressed", (() => {
  const r = applyAllowlist([prodFinding], pathState, () => undefined);
  return r.kept.length === 1;
})());

check("Path: same path, different rule is not suppressed", (() => {
  const r = applyAllowlist([slackFixture], pathState, () => undefined);
  return r.kept.length === 1;
})());

check("Path: entry matches without any content (path needs no raw value)", (() => {
  const r = applyPathEntries([fixtureFinding, prodFinding], pathState.entries);
  return r.kept.length === 1 && r.kept[0] === prodFinding && r.countsByEntry.get(0) === 1;
})());

// --- E: pattern mechanism ---

const openaiFinding = scanFile("src/keys.ts", `const k = "${openaiTest}";\n`).find((f) => f.type === "openai-api-key")!;
const openaiLiveFinding = scanFile("src/keys.ts", `const k = "${openaiLive}";\n`).find((f) => f.type === "openai-api-key")!;
const patternState = parseAllowlistToState(allowlistJson([{ rule: "openai-api-key", pattern: "sk-proj-test-[A-Za-z0-9_-]{20,}", reason: "Synthetic test keys" }]));

check("Pattern: matching value is suppressed", (() => {
  const r = applyAllowlist([openaiFinding], patternState, () => `const k = "${openaiTest}";\n`);
  return r.kept.length === 0 && r.countsByEntry.get(0) === 1;
})());

check("Pattern: non-matching value of the same rule is kept", (() => {
  const r = applyAllowlist([openaiLiveFinding], patternState, () => `const k = "${openaiLive}";\n`);
  return r.kept.length === 1;
})());

check("Pattern: entryMatches full-matches (substring does not count)", (() => {
  const entry = patternState.entries[0];
  return entryMatches(entry, openaiFinding, openaiTest) && !entryMatches(entry, openaiFinding, `prefix-${openaiTest}`);
})());

// --- F: malformed file, missing reason, no file ---

const malformedState = parseAllowlistToState("{not json");
check("Malformed: file ignored, findings unchanged", (() => {
  const r = applyAllowlist([ghFinding, fixtureFinding], malformedState, () => ghContent);
  return r.kept.length === 2 && malformedState.notes.length > 0;
})());

const noReasonState = parseAllowlistToState(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken) }]));
check("Missing reason: entry ignored, finding kept", (() => {
  const r = applyAllowlist([ghFinding], noReasonState, () => ghContent);
  return r.kept.length === 1 && noReasonState.notes.some((n) => /reason is missing/.test(n));
})());

const noFileState = emptyAllowlistState();
check("No allowlist file: baseline unchanged", (() => {
  const r = applyAllowlist([ghFinding, fixtureFinding], noFileState, () => ghContent);
  return r.kept.length === 2;
})());

// --- G: triage still applies underneath, and the score ---

// A Stripe test-mode key in a test path triages likely-test-key
// (weight 0) and is kept when not allowlisted; a production GitHub
// token triages likely-genuine-leak (full weight). Suppressing the
// production token by digest must return the score to 100.
const stripeContent = `const key = "${stripeTest}";\n`;
const stripeFinding = scanFile("tests/checkout.test.ts", stripeContent).find((f) => f.type === "stripe-secret-key")!;
const contents = new Map<string, string>([
  ["tests/checkout.test.ts", stripeContent],
  ["src/config.ts", ghContent],
]);
const both = triaged([stripeFinding, ghFinding], contents);
check("Triage underneath: test key still triages likely-test-key", both[0].triage?.verdict === "likely-test-key", both[0].triage?.verdict ?? "none");
check("Triage underneath: production token still triages likely-genuine-leak", both[1].triage?.verdict === "likely-genuine-leak", both[1].triage?.verdict ?? "none");
check("Triage underneath: kept finding keeps its triage after allowlist apply", (() => {
  const r = applyAllowlist(both, digestState, (f) => contents.get(f.file));
  return r.kept.length === 1 && r.kept[0].triage?.verdict === "likely-test-key";
})());

const scoreBefore = computeScore({ secrets: both, vulnerabilities: [], posture: [], unpinnedCount: 0 });
check("Score: genuine critical deducts 25, test key deducts 0", scoreBefore.score === 75 && scoreBefore.secretsExcluded === 1, `score ${scoreBefore.score}`);
check("Score: suppressed finding deducts nothing (score back to 100)", (() => {
  const r = applyAllowlist(both, digestState, (f) => contents.get(f.file));
  const after = computeScore({ secrets: r.kept, vulnerabilities: [], posture: [], unpinnedCount: 0 });
  return after.score === 100 && after.secretsExcluded === 1;
})());

// --- H: tip-commit extension ---

const headSha = "abcdef1234567890abcdef1234567890abcdef12";
const tipState = parseAllowlistToState(allowlistJson([{ rule: "github-token", sha256: digestOf(ghToken), reason: "Known test token" }]));
const headApplied = applyAllowlist([ghFinding], tipState, () => ghContent);
check("Tip-commit: HEAD suppression records the finding key", headApplied.headSuppressed.length === 1 && headApplied.headSuppressed[0].entry === 0);

const historyTipFinding = scanFile("src/config.ts", ghContent, headSha.slice(0, 7)).find((f) => f.type === "github-token")!;
const historyOldFinding = scanFile("src/config.ts", ghContent, "1234567").find((f) => f.type === "github-token")!;
check("Tip-commit: same value from the HEAD commit is suppressed", (() => {
  const r = applyTipCommitSuppression([historyTipFinding], headSha, headApplied.headSuppressed);
  return r.kept.length === 0 && r.countsByEntry.get(0) === 1;
})());
check("Tip-commit: same value from an older commit is kept", (() => {
  const r = applyTipCommitSuppression([historyOldFinding], headSha, headApplied.headSuppressed);
  return r.kept.length === 1;
})());
check("Tip-commit: different line is kept", (() => {
  const moved = scanFile("src/config.ts", `\nconst t = "${ghToken}";\n`, headSha.slice(0, 7)).find((f) => f.type === "github-token")!;
  const r = applyTipCommitSuppression([moved], headSha, headApplied.headSuppressed);
  return r.kept.length === 1;
})());

// --- I: report shaping ---

const reportState: AllowlistState = {
  present: true,
  entries: [
    { rule: "github-token", kind: "digest", sha256: digestOf(ghToken), reason: "Known test token", suppressed: 2 },
    { rule: "github-token", kind: "path", path: "tests/fixtures/**", reason: "Fake tokens", suppressed: 0 },
  ],
  notes: ["Allowlist entry 2 ignored: reason is missing or empty (every entry must say why the value is known-safe)."],
  headSuppressed: [],
};
const report = toAllowlistReport(reportState);
check("Report: present, entries carry counts, total sums", report.present && report.entries.length === 2 && report.suppressedTotal === 2 && report.entries[0].suppressed === 2 && report.entries[1].suppressed === 0);
check("Report: digest shows as a 12-char prefix only", report.entries[0].digestPrefix === digestOf(ghToken).slice(0, ALLOWLIST_DIGEST_PREFIX_LEN));
check("Report: full digest never appears in the report JSON", !JSON.stringify(report).includes(digestOf(ghToken)));
check("Report: notes are carried", report.notes.length === 2 && report.notes[0].includes("reason is missing"));
check("Report: digest note explains the HEAD-only boundary", report.notes.some((n) => /current files only/.test(n)));
check("Report: limits line names the file and count", allowlistLimitsLine(report) === "Allowlist .gitsecure-allowlist.json suppressed 2 findings - see the Allowlist section for which entries applied and why.");
check("Report: no suppression means no limits line", allowlistLimitsLine(toAllowlistReport(emptyAllowlistState())) === null);
check("Report: file with zero entries still renders a present section", (() => {
  const r = toAllowlistReport({ present: true, entries: [], notes: ["Allowlist file ignored: it is not valid JSON - fix the file and re-run the scan. No entry from it was applied."], headSuppressed: [] });
  return r.present && r.entries.length === 0 && r.suppressedTotal === 0;
})());

// --- J: simulated scanHead flow over an in-memory file map ---

const fileMap = new Map<string, string>([
  [".gitsecure-allowlist.json", allowlistJson([
    { rule: "github-token", sha256: digestOf(ghToken), reason: "Known test token" },
    { rule: "slack-token", path: "tests/fixtures/**", reason: "Fake Slack tokens in fixtures" },
  ])],
  ["src/config.ts", `const value = "${ghToken}";\n`],
  ["src/other.ts", `const value = "${ghTokenOther}";\n`],
  ["tests/fixtures/keys.ts", `const t = "${slackTok}";\n`],
  ["tests/checkout.test.ts", stripeContent],
]);
const simContents = new Map<string, string>();
const simFindings: SecretFinding[] = [];
for (const [path, content] of fileMap) {
  const found = scanFile(path, content);
  if (found.length > 0) simContents.set(path, content);
  simFindings.push(...found);
}
const simTriaged = triaged(simFindings, simContents);
const simState = parseAllowlistToState(fileMap.get(".gitsecure-allowlist.json") ?? null);
const simApplied = applyAllowlist(simTriaged, simState, (f) => simContents.get(f.file));
simApplied.countsByEntry.forEach((n, i) => {
  simState.entries[i].suppressed += n;
});
simState.headSuppressed = simApplied.headSuppressed;
const simReport = toAllowlistReport(simState);
check("Simulated scan: digest token suppressed, other token kept", simApplied.kept.some((f) => f.file === "src/other.ts") && !simApplied.kept.some((f) => f.file === "src/config.ts"));
check("Simulated scan: fixture Slack token suppressed by path", !simApplied.kept.some((f) => f.file === "tests/fixtures/keys.ts"));
check("Simulated scan: test Stripe key kept with its triage verdict", (() => {
  const kept = simApplied.kept.find((f) => f.file === "tests/checkout.test.ts");
  return kept?.triage?.verdict === "likely-test-key";
})());
check("Simulated scan: per-entry counts are 1 and 1, total 2", simReport.suppressedTotal === 2 && simReport.entries[0].suppressed === 1 && simReport.entries[1].suppressed === 1);
check("Simulated scan: kept findings score 75 (test key weight 0, other token critical)", (() => {
  const s = computeScore({ secrets: simApplied.kept, vulnerabilities: [], posture: [], unpinnedCount: 0 });
  return s.score === 75;
})());

// --- Summary ---
console.log(`\n${passes} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
