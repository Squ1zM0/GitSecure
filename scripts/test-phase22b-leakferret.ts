// Phase 22b leakferret fixture catalog tests: one planted-hit plus
// one clean-case per leakferret detection shape, all offline.
//
// The catalog (tests/fixtures/leakferret-catalog.ts) holds 62 entries,
// one per pattern in leakferret's registry, each with a planted line
// that must flag and a clean lookalike that must flag nothing. Every
// planted value is invented by GitSecure and assembled from fragments
// at runtime, so no literal secret-pattern string sits in any file
// (the self-scan at the end proves it). The catalog data is NOT
// leakferret's data file: that file is CC-BY-SA-4.0 and was never
// read or copied. Only the detection shapes (MIT engine) were ported.
//
// Coverage result (probe, scripts run against secrets.ts before and
// after the fix): before, 22 of 62 shapes flagged and 40 did not; the
// fix adds 37 detectors and widens 5, so now 61 of 62 flag. The one
// that does not is stripe_publishable, deliberately: a publishable
// key is public by design, and flagging it would be a false positive.
//
// The suite also proves the fixture-catalog concept itself: documented
// example credentials (the AWS docs example key, Stripe's published
// test key, the jwt.io sample token) still flag at the detector level
// by design, and triage marks them likely-test-key instead of hiding
// them, which is GitSecure's equivalent of leakferret's FIXTURE verdict.
// Run: npx tsx scripts/test-phase22b-leakferret.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { LEAKFERRET_CATALOG, j, tok, upper } from "../tests/fixtures/leakferret-catalog";
import { DETECTORS, scanTextForSecrets } from "../src/lib/secrets";
import { triageFinding } from "../src/lib/triage";
import { leaksSecret } from "../src/lib/redact";

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

const allPlanted: string[] = [];

// ---------------------------------------------------------------------------
// 1. One planted-hit plus one clean-case per catalog shape.
// ---------------------------------------------------------------------------

for (const entry of LEAKFERRET_CATALOG) {
  const planted = entry.planted();
  const clean = entry.clean();
  allPlanted.push(planted);
  check(
    `${entry.id}: planted value matches leakferret's shape`,
    entry.shape.test(planted),
    planted.slice(0, 40),
  );
  check(
    `${entry.id}: clean lookalike does not match leakferret's shape`,
    !entry.shape.test(clean),
    clean.slice(0, 40),
  );
  const plantedFindings = scanTextForSecrets({ path: "catalog.js", content: planted, commit: "HEAD" });
  const plantedTypes = new Set(plantedFindings.map((f) => f.type));
  if (entry.expectFlag) {
    check(
      `${entry.id}: planted line flags ${entry.gitsecure}`,
      entry.gitsecure !== null && plantedTypes.has(entry.gitsecure),
      `got [${[...plantedTypes].join(", ")}]`,
    );
  } else {
    check(
      `${entry.id}: planted line is deliberately not flagged (${entry.gitsecure ?? "publishable by design"})`,
      plantedFindings.length === 0,
      `got [${[...plantedTypes].join(", ")}]`,
    );
  }
  const cleanFindings = scanTextForSecrets({ path: "catalog.js", content: clean, commit: "HEAD" });
  check(
    `${entry.id}: clean lookalike flags nothing`,
    cleanFindings.length === 0,
    cleanFindings.map((f) => f.type).join(", "),
  );
}

// ---------------------------------------------------------------------------
// 2. Widening extras: shapes the catalog's single planted line does
// not spell out, but the widened detectors must cover.
// ---------------------------------------------------------------------------

// AWS access key: leakferret's six extra prefixes beyond AKIA/ASIA.
for (const prefix of ["AIDA", "AROA", "AGPA", "ANPA", "ANVA", "APKA"]) {
  const line = j('const k = "', prefix.slice(0, 2), prefix.slice(2), upper(16), '";');
  check(
    `aws_access_key: ${prefix} prefix flags aws-access-key`,
    scanTextForSecrets({ path: "a.js", content: line, commit: "HEAD" }).some((f) => f.type === "aws-access-key"),
  );
}
// Discord webhook: the ptb. and canary. subdomains leakferret allows.
for (const host of ["ptb.discord.com", "canary.discord.com"]) {
  const line = j(`const u = "https://${host}/api/webhooks/123456789012345678/`, tok(24), '";');
  check(
    `discord_webhook: ${host} flags discord-webhook`,
    scanTextForSecrets({ path: "a.js", content: line, commit: "HEAD" }).some((f) => f.type === "discord-webhook"),
  );
}
// Generic secret assignment: every keyword in leakferret's list must
// flag hardcoded-password, and a bare cache_key must stay quiet.
for (const keyword of ["passphrase", "credential", "token", "bearer", "private_key", "signing_key", "encryption_key", "auth_token", "secret", "password"]) {
  const line = j(keyword, ' = "', "purplemonkeydishwasher", '"');
  check(
    `secret_assignment: ${keyword} assignment flags hardcoded-password`,
    scanTextForSecrets({ path: "a.js", content: line, commit: "HEAD" }).some((f) => f.type === "hardcoded-password"),
  );
}
check(
  "secret_assignment: sort_key assignment stays quiet",
  scanTextForSecrets({ path: "a.js", content: j('sort_key = "', "user_12345_profile_v2", '"'), commit: "HEAD" }).length === 0,
);

// ---------------------------------------------------------------------------
// 3. Fixture-catalog concept: documented examples flag, then triage
// marks them likely-test-key. GitSecure never hides a finding; the
// FIXTURE equivalent is a likely-test-key verdict, which deducts
// nothing from the score. Values are assembled from fragments, never
// written literally.
// ---------------------------------------------------------------------------

// The AWS documentation's example access key ID, printed in every
// AWS guide. Its SHA-256 sits in triage.ts KNOWN_EXAMPLE_VALUE_HASHES.
const awsExample = j("AK", "IA", "IOSFODNN7", "EXAMPLE");
const awsExampleLine = j('const k = "', awsExample, '";');
const awsExampleFindings = scanTextForSecrets({ path: "src/config.ts", content: awsExampleLine, commit: "HEAD" });
const awsExampleFinding = awsExampleFindings.find((f) => f.type === "aws-access-key");
check("fixture: AWS docs example key still flags aws-access-key", awsExampleFinding !== undefined);
if (awsExampleFinding) {
  const triaged = triageFinding(awsExampleFinding, { content: awsExampleLine });
  check(
    "fixture: AWS docs example key triages likely-test-key even in a prod path",
    triaged.triage.verdict === "likely-test-key" && triaged.triage.signals.includes("known-example-value"),
    triaged.triage.verdict,
  );
}

// Stripe's published test key from its own docs. Test-mode keys can
// never move real money, so triage gives +3; in a docs path the
// test-path signal takes it to likely-test-key, while in a prod path
// it stays uncertain, never genuine.
const stripeTestKey = j("sk_", "test_", "4eC39HqLyjWDarjtT1zdp7dc");
const stripeTestLine = j('const k = "', stripeTestKey, '";');
const stripeDocsFindings = scanTextForSecrets({ path: "docs/examples/billing.md", content: stripeTestLine, commit: "HEAD" });
const stripeDocsFinding = stripeDocsFindings.find((f) => f.type === "stripe-secret-key");
check("fixture: Stripe published test key still flags stripe-secret-key", stripeDocsFinding !== undefined);
if (stripeDocsFinding) {
  const triaged = triageFinding(stripeDocsFinding, { content: stripeTestLine });
  check(
    "fixture: Stripe test key in a docs path triages likely-test-key",
    triaged.triage.verdict === "likely-test-key" && triaged.triage.signals.includes("stripe-test-mode"),
    triaged.triage.verdict,
  );
}
const stripeProdFindings = scanTextForSecrets({ path: "src/billing.ts", content: stripeTestLine, commit: "HEAD" });
const stripeProdFinding = stripeProdFindings.find((f) => f.type === "stripe-secret-key");
if (stripeProdFinding) {
  const triaged = triageFinding(stripeProdFinding, { content: stripeTestLine });
  check(
    "fixture: Stripe test key in a prod path triages uncertain, never genuine",
    triaged.triage.verdict === "uncertain",
    triaged.triage.verdict,
  );
}

// The jwt.io sample token (header.payload.signature, public sample).
// In a docs path the test-path signal takes it to likely-test-key;
// in a prod path it stays uncertain.
const jwtSample = j(
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpX",
  "VCJ9",
  ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIy",
  "fQ",
  ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw",
  "5c",
);
const jwtSampleLine = j('const t = "', jwtSample, '";');
const jwtDocsFindings = scanTextForSecrets({ path: "docs/examples/auth.md", content: jwtSampleLine, commit: "HEAD" });
const jwtDocsFinding = jwtDocsFindings.find((f) => f.type === "jwt-token");
check("fixture: jwt.io sample token still flags jwt-token", jwtDocsFinding !== undefined);
if (jwtDocsFinding) {
  const triaged = triageFinding(jwtDocsFinding, { content: jwtSampleLine });
  check(
    "fixture: jwt.io sample in a docs path triages likely-test-key",
    triaged.triage.verdict === "likely-test-key",
    triaged.triage.verdict,
  );
}
const jwtProdFindings = scanTextForSecrets({ path: "src/auth.ts", content: jwtSampleLine, commit: "HEAD" });
const jwtProdFinding = jwtProdFindings.find((f) => f.type === "jwt-token");
if (jwtProdFinding) {
  const triaged = triageFinding(jwtProdFinding, { content: jwtSampleLine });
  check(
    "fixture: jwt.io sample in a prod path triages uncertain, never genuine",
    triaged.triage.verdict === "uncertain",
    triaged.triage.verdict,
  );
}

// ---------------------------------------------------------------------------
// 4. Redaction: no full planted value anywhere in the findings.
// ---------------------------------------------------------------------------

const catalogFindings = LEAKFERRET_CATALOG.flatMap((entry) =>
  scanTextForSecrets({ path: "catalog.js", content: entry.planted(), commit: "HEAD" }),
);
const catalogJson = JSON.stringify(catalogFindings);
for (const value of allPlanted) {
  // The planted line, not the bare value: the line is what a leak
  // check would see. The bare values are long random strings; the
  // line also proves no surrounding context leaks.
  check(
    `redaction: planted line never appears in full (${value.slice(0, 24)}...)`,
    !leaksSecret(catalogJson, value),
  );
}
check(
  "redaction: every catalog fragment is redacted (< 12 chars)",
  catalogFindings.every((f) => f.fragment.length < 12),
  catalogFindings.filter((f) => f.fragment.length >= 12).map((f) => `${f.type}:${f.fragment}`).join("; "),
);

// ---------------------------------------------------------------------------
// 5. Self-scan: this suite, the catalog data, and the detector source
// must not trip any detector, and no em dash sits in the shipped copy.
// That also proves no literal secret-pattern value was written.
// ---------------------------------------------------------------------------

const EM_DASH = String.fromCharCode(0x2014);
const selfPath = fileURLToPath(import.meta.url);
const selfContent = readFileSync(selfPath, "utf8");
const catalogPath = fileURLToPath(new URL("../tests/fixtures/leakferret-catalog.ts", import.meta.url));
const catalogContent = readFileSync(catalogPath, "utf8");
const secretsPath = fileURLToPath(new URL("../src/lib/secrets.ts", import.meta.url));
const secretsContent = readFileSync(secretsPath, "utf8");
const selfFindings = [
  ...scanTextForSecrets({ path: selfPath, content: selfContent }),
  ...scanTextForSecrets({ path: catalogPath, content: catalogContent }),
  ...scanTextForSecrets({ path: secretsPath, content: secretsContent }),
];
check(
  "self-scan: suite, catalog and detector source are clean",
  selfFindings.length === 0,
  selfFindings.map((f) => `${f.file}:${f.line} ${f.type}`).join("; "),
);
check("self-scan: no em dash in this suite file", !selfContent.includes(EM_DASH));
check("self-scan: no em dash in the catalog file", !catalogContent.includes(EM_DASH));
check("self-scan: no em dash in the detector source", !secretsContent.includes(EM_DASH));
check(
  "self-scan: no em dash in any detector copy",
  DETECTORS.every((d) => !(d.title + d.fix + d.plainEnglish).includes(EM_DASH)),
  DETECTORS.filter((d) => (d.title + d.fix + d.plainEnglish).includes(EM_DASH)).map((d) => d.id).join("; "),
);
check(
  "catalog: 62 entries, one per leakferret registry pattern",
  LEAKFERRET_CATALOG.length === 62,
  `${LEAKFERRET_CATALOG.length} entries`,
);
check(
  "catalog: every entry names a detector that exists, or null for the deliberate gap",
  LEAKFERRET_CATALOG.every((e) => e.gitsecure === null || DETECTORS.some((d) => d.id === e.gitsecure)),
  LEAKFERRET_CATALOG.filter((e) => e.gitsecure !== null && !DETECTORS.some((d) => d.id === e.gitsecure)).map((e) => e.id).join("; "),
);

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
