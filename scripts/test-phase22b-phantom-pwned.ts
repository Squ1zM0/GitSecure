// Phantom deps + pwned deps (Phase 22b): planted hits and clean
// cases for every check. All registry lookups run through a stub
// fetcher, never the live registries. Fixtures are plain manifest
// text, never a literal secret-pattern string.
// Run: npx tsx scripts/test-phase22b-phantom-pwned.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanPhantomDeps, scanPwnedDeps, scanPhantomPwned, type RegistryFetcher, type RegistryResponse } from "../src/lib/phantom-pwned";
import { PWNED_CAMPAIGNS, type PwnedCampaign } from "../src/lib/data/pwned-campaigns";
import { parsePackageJson, parsePackageLock, parseRequirements } from "../src/lib/frameworks";
import { scanTextForSecrets } from "../src/lib/secrets";
import { computeScore } from "../src/lib/score";
import type { Dependency, PostureIssue } from "../src/lib/types";

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

const NOW = new Date("2026-12-06T00:00:00Z");
const OLD = "2020-01-01T00:00:00Z";
const RECENT = "2026-12-01T00:00:00Z";

const has = (list: PostureIssue[], prefix: string): boolean => list.some((f) => f.id.startsWith(prefix));
const byId = (list: PostureIssue[], prefix: string): PostureIssue | undefined => list.find((f) => f.id.startsWith(prefix));

function dep(name: string, ecosystem: Dependency["ecosystem"], version: string | null, sourceFile: string): Dependency {
  return { name, ecosystem, version, direct: true, sourceFile };
}

function pkgFixture(deps: string, extra = ""): string {
  return ["{", '  "name": "fixture",', '  "dependencies": {', deps, "  }", extra, "}"].filter((l) => l !== "").join("\n");
}

// --- Stub registry fetcher: canned answers keyed on the exact URL
// the implementation builds. Anything unlisted answers 404, the
// same as a name the registry does not know. "throw" simulates a
// dead network. The calls list records every URL asked for, so
// dedup and ecosystem-skipping are observable.
type StubEntry = { status: number; body: unknown } | "throw";
function stubFetcher(entries: Record<string, StubEntry>, calls: string[]): RegistryFetcher {
  return async (url: string): Promise<RegistryResponse> => {
    calls.push(url);
    const entry = entries[url];
    if (entry === undefined) return { status: 404, json: async () => ({}) };
    if (entry === "throw") throw new Error("network down");
    return { status: entry.status, json: async () => entry.body };
  };
}

const npmUrl = (name: string): string => `https://registry.npmjs.org/${encodeURIComponent(name)}`;
const pypiUrl = (name: string): string => `https://pypi.org/pypi/${encodeURIComponent(name.toLowerCase())}/json`;
const npmOld = (created = OLD): StubEntry => ({ status: 200, body: { time: { created } } });
const npmNew = (created = RECENT): StubEntry => ({ status: 200, body: { time: { created } } });
const pypiOld = (upload = OLD): StubEntry => ({ status: 200, body: { releases: { "1.0.0": [{ upload_time_iso_8601: upload }] } } });
const pypiNew = (upload = RECENT): StubEntry => ({ status: 200, body: { releases: { "0.1.0": [{ upload_time_iso_8601: upload }] } } });

const BASE_OPTS = { now: NOW, budgetMs: 60_000, deadlineMs: null as number | null };

async function main() {
// ---------------------------------------------------------------------------
// 1. Phantom: npm
// ---------------------------------------------------------------------------

const phantomPkg = pkgFixture('    "definitely-not-real-pkg-zzz": "^1.0.0"');
const phantomCalls: string[] = [];
const phantomRes = await scanPhantomDeps(
  new Map([["package.json", phantomPkg]]),
  parsePackageJson(phantomPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, phantomCalls) },
);
const phantomHit = byId(phantomRes.issues, "supply-phantom-");
check(
  "phantom npm: nonexistent name flagged high",
  phantomRes.issues.length === 1 &&
    phantomHit !== undefined &&
    phantomHit.severity === "high" &&
    phantomHit.category === "supply" &&
    phantomHit.file === "package.json" &&
    phantomHit.line === 4 &&
    /does not exist on npm/.test(phantomHit.title) &&
    /private package/.test(phantomHit.detail),
  phantomRes.issues.map((f) => `${f.title}@${f.line}`).join("; "),
);
check("phantom npm: one lookup for one name", phantomCalls.length === 1 && phantomCalls[0] === npmUrl("definitely-not-real-pkg-zzz"), phantomCalls.join(", "));
check("phantom npm: the 404 answer counts as a checked name", phantomRes.checked === 1 && phantomRes.total === 1 && phantomRes.lookupErrors === 0, `checked=${phantomRes.checked} total=${phantomRes.total}`);

const reactPkg = pkgFixture('    "react": "^19.0.0"');
const reactCalls: string[] = [];
const reactRes = await scanPhantomDeps(
  new Map([["package.json", reactPkg]]),
  parsePackageJson(reactPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmOld() }, reactCalls) },
);
check("phantom npm: existing old package is clean", reactRes.issues.length === 0 && reactRes.checked === 1 && reactRes.total === 1, reactRes.issues.map((f) => f.title).join("; "));
check("phantom npm: scoped and exact name lookup URL", reactCalls[0] === npmUrl("react"), reactCalls.join(", "));

const scopedPkg = pkgFixture('    "@scope/does-not-exist-zzz": "^1.0.0"');
const scopedRes = await scanPhantomDeps(
  new Map([["package.json", scopedPkg]]),
  parsePackageJson(scopedPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, []) },
);
check(
  "phantom npm: scoped nonexistent name flagged (encoded URL path)",
  has(scopedRes.issues, "supply-phantom-") && scopedRes.issues[0].severity === "high",
  scopedRes.issues.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// 2. Phantom: NEW-age, npm
// ---------------------------------------------------------------------------

const freshPkg = pkgFixture('    "fresh-pkg-zzz": "^0.1.0"');
const freshRes = await scanPhantomDeps(
  new Map([["package.json", freshPkg]]),
  parsePackageJson(freshPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("fresh-pkg-zzz")]: npmNew() }, []) },
);
const freshHit = byId(freshRes.issues, "supply-new-package-");
check(
  "new npm: package first published 5 days ago flagged medium",
  freshRes.issues.length === 1 &&
    freshHit !== undefined &&
    freshHit.severity === "medium" &&
    freshHit.category === "supply" &&
    /5 days ago/.test(freshHit.title) &&
    /2026-12-01/.test(freshHit.detail),
  freshRes.issues.map((f) => f.title).join("; "),
);

const oldPkg = pkgFixture('    "react": "^19.0.0"');
const oldRes = await scanPhantomDeps(
  new Map([["package.json", oldPkg]]),
  parsePackageJson(oldPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmOld("2013-05-29T00:00:00Z") }, []) },
);
check("new npm: package first published years ago is clean", oldRes.issues.length === 0, oldRes.issues.map((f) => f.title).join("; "));

const noTimeRes = await scanPhantomDeps(
  new Map([["package.json", oldPkg]]),
  parsePackageJson(oldPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: { status: 200, body: {} } }, []) },
);
check("new npm: existing package with no timestamp is OK, never NEW", noTimeRes.issues.length === 0 && noTimeRes.checked === 1, noTimeRes.issues.map((f) => f.title).join("; "));

// ---------------------------------------------------------------------------
// 3. Phantom: PyPI
// ---------------------------------------------------------------------------

const pypiPhantomReq = "no-such-pypi-pkg-zzz==1.0.0\n";
const pypiPhantomRes = await scanPhantomDeps(
  new Map([["requirements.txt", pypiPhantomReq]]),
  parseRequirements(pypiPhantomReq, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, []) },
);
check(
  "phantom pypi: nonexistent name flagged high",
  has(pypiPhantomRes.issues, "supply-phantom-") && pypiPhantomRes.issues[0].severity === "high" && /PyPI/.test(pypiPhantomRes.issues[0].title),
  pypiPhantomRes.issues.map((f) => f.title).join("; "),
);

const pypiNewReq = "fresh-pypi-pkg-zzz==0.1.0\n";
const pypiNewRes = await scanPhantomDeps(
  new Map([["requirements.txt", pypiNewReq]]),
  parseRequirements(pypiNewReq, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("fresh-pypi-pkg-zzz")]: pypiNew("2026-12-03T00:00:00Z") }, []) },
);
check(
  "new pypi: package first uploaded 3 days ago flagged medium",
  has(pypiNewRes.issues, "supply-new-package-") && pypiNewRes.issues[0].severity === "medium" && /3 days ago/.test(pypiNewRes.issues[0].title),
  pypiNewRes.issues.map((f) => f.title).join("; "),
);

const pypiOldReq = "requests==2.32.0\n";
const pypiOldRes = await scanPhantomDeps(
  new Map([["requirements.txt", pypiOldReq]]),
  parseRequirements(pypiOldReq, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("requests")]: pypiOld() }, []) },
);
check("phantom pypi: existing old package is clean", pypiOldRes.issues.length === 0 && pypiOldRes.checked === 1, pypiOldRes.issues.map((f) => f.title).join("; "));

// ---------------------------------------------------------------------------
// 4. Phantom: fail open, dedup, caps, ecosystem gate
// ---------------------------------------------------------------------------

const downCalls: string[] = [];
const downRes = await scanPhantomDeps(
  new Map([["package.json", reactPkg]]),
  parsePackageJson(reactPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: "throw" }, downCalls) },
);
check(
  "phantom fail-open: dead registry means no findings and unavailable",
  downRes.issues.length === 0 && downRes.unavailable === true && downRes.checked === 0 && downRes.lookupErrors === 1,
  `issues=${downRes.issues.length} unavailable=${downRes.unavailable} errors=${downRes.lookupErrors}`,
);

const mixedPkg = pkgFixture('    "definitely-not-real-pkg-zzz": "^1.0.0",\n    "react": "^19.0.0"');
const mixedCalls: string[] = [];
const mixedRes = await scanPhantomDeps(
  new Map([["package.json", mixedPkg]]),
  parsePackageJson(mixedPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: "throw", [npmUrl("definitely-not-real-pkg-zzz")]: { status: 404, body: {} } }, mixedCalls) },
);
check(
  "phantom partial failure: the 404 still flags while the failed lookup fails open",
  mixedRes.issues.length === 1 && has(mixedRes.issues, "supply-phantom-") && mixedRes.lookupErrors === 1 && mixedRes.unavailable === false && mixedRes.checked === 1,
  `issues=${mixedRes.issues.length} errors=${mixedRes.lookupErrors} checked=${mixedRes.checked}`,
);

const dupPkg = pkgFixture('    "react": "^19.0.0"');
const dupLock = JSON.stringify({ name: "fixture", lockfileVersion: 3, packages: { "": { name: "fixture" }, "node_modules/react": { version: "19.0.0", resolved: "https://registry.npmjs.org/react/-/react-19.0.0.tgz", integrity: "sha512-AAAA" } } });
const dupCalls: string[] = [];
const dupRes = await scanPhantomDeps(
  new Map([
    ["package.json", dupPkg],
    ["package-lock.json", dupLock],
  ]),
  [...parsePackageJson(dupPkg, "package.json"), ...parsePackageLock(dupLock, "package-lock.json")],
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmOld() }, dupCalls) },
);
check("phantom dedup: same name in manifest and lockfile is one lookup", dupCalls.length === 1 && dupRes.total === 1, `calls=${dupCalls.length} total=${dupRes.total}`);

const manyDeps: Dependency[] = Array.from({ length: 5 }, (_, i) => dep(`pkg-${i}-zzz`, "npm", "1.0.0", "package.json"));
const capRes = await scanPhantomDeps(new Map(), manyDeps, { ...BASE_OPTS, maxNames: 2, fetchRegistry: stubFetcher({}, []) });
check("phantom cap: maxNames bounds the lookups and reports it", capRes.checked === 2 && capRes.total === 5 && capRes.capped === true, `checked=${capRes.checked} total=${capRes.total} capped=${capRes.capped}`);

const otherEcoRes = await scanPhantomDeps(new Map(), [dep("serde", "crates", "1.0.0", "Cargo.toml"), dep("rails", "ruby", "7.0.0", "Gemfile.lock")], {
  ...BASE_OPTS,
  fetchRegistry: stubFetcher({}, []),
});
check("phantom ecosystem gate: crates and ruby deps are never looked up", otherEcoRes.total === 0 && otherEcoRes.checked === 0, `total=${otherEcoRes.total}`);

// ---------------------------------------------------------------------------
// 5. Pwned: CONFIRMED, shipped campaign data
// ---------------------------------------------------------------------------

check(
  "pwned data: 15 campaigns, 71 packages, 109 versions, no maintainer entries yet",
  PWNED_CAMPAIGNS.length === 15 &&
    PWNED_CAMPAIGNS.reduce((n, c) => n + c.packages.length, 0) === 71 &&
    PWNED_CAMPAIGNS.reduce((n, c) => n + c.packages.reduce((m, p) => m + p.versions.length, 0), 0) === 109 &&
    PWNED_CAMPAIGNS.every((c) => c.compromisedMaintainers.length === 0),
  `campaigns=${PWNED_CAMPAIGNS.length}`,
);

const eventPkg = pkgFixture('    "event-stream": "3.3.6"');
const eventFindings = scanPwnedDeps(new Map([["package.json", eventPkg]]), parsePackageJson(eventPkg, "package.json"));
const eventHit = byId(eventFindings, "supply-pwned-confirmed-");
check(
  "pwned confirmed: event-stream 3.3.6 flagged critical",
  eventFindings.length === 1 &&
    eventHit !== undefined &&
    eventHit.severity === "critical" &&
    eventHit.category === "supply" &&
    eventHit.file === "package.json" &&
    eventHit.line === 4 &&
    /EXTRA-2018-0001/.test(eventHit.detail) &&
    /Copay/.test(eventHit.detail),
  eventFindings.map((f) => `${f.title}@${f.line}`).join("; "),
);

const eventCleanPkg = pkgFixture('    "event-stream": "3.3.5"');
check(
  "pwned confirmed: event-stream 3.3.5 is clean",
  scanPwnedDeps(new Map([["package.json", eventCleanPkg]]), parsePackageJson(eventCleanPkg, "package.json")).length === 0,
);

const eventRangePkg = pkgFixture('    "event-stream": "^3.3.6"');
check(
  "pwned confirmed: a range cannot confirm the version, so it never matches",
  scanPwnedDeps(new Map([["package.json", eventRangePkg]]), parsePackageJson(eventRangePkg, "package.json")).length === 0,
);

const ctxReq = "ctx==0.2.2\n";
const ctxFindings = scanPwnedDeps(new Map([["requirements.txt", ctxReq]]), parseRequirements(ctxReq, "requirements.txt"));
check(
  "pwned confirmed: ctx 0.2.2 (PyPI) flagged critical",
  has(ctxFindings, "supply-pwned-confirmed-") && ctxFindings[0].severity === "critical" && /EXTRA-2022-0001/.test(ctxFindings[0].detail),
  ctxFindings.map((f) => f.title).join("; "),
);

const shaiPkg = pkgFixture('    "@ctrl/tinycolor": "4.1.2",\n    "@crowdstrike/commitlint": "8.1.2"');
const shaiFindings = scanPwnedDeps(new Map([["package.json", shaiPkg]]), parsePackageJson(shaiPkg, "package.json"));
check(
  "pwned confirmed: Shai-Hulud expansion names flag (tinycolor + crowdstrike)",
  shaiFindings.length === 2 && shaiFindings.every((f) => f.severity === "critical" && /EXTRA-2025-0002/.test(f.detail)),
  shaiFindings.map((f) => f.title).join("; "),
);

const miniPkg = pkgFixture('    "intercom-client": "7.0.5"');
const miniFindings = scanPwnedDeps(new Map([["package.json", miniPkg]]), parsePackageJson(miniPkg, "package.json"));
check(
  "pwned confirmed: intercom-client 7.0.5 (Mini Shai-Hulud follow-on) flagged critical",
  has(miniFindings, "supply-pwned-confirmed-") && /EXTRA-2026-0002/.test(miniFindings[0].detail),
  miniFindings.map((f) => f.title).join("; "),
);

const lightningReq = "lightning==2.6.3\n";
const lightningFindings = scanPwnedDeps(new Map([["requirements.txt", lightningReq]]), parseRequirements(lightningReq, "requirements.txt"));
check(
  "pwned confirmed: lightning 2.6.3 matches via the per-package PyPI override, not npm",
  has(lightningFindings, "supply-pwned-confirmed-") && /EXTRA-2026-0002/.test(lightningFindings[0].detail),
  lightningFindings.map((f) => f.title).join("; "),
);

const workflow = "jobs:\n  build:\n    steps:\n      - uses: tj-actions/changed-files@v45\n";
const actionFindings = scanPwnedDeps(
  new Map([[".github/workflows/ci.yml", workflow]]),
  [dep("tj-actions/changed-files", "actions", "v45", ".github/workflows/ci.yml")],
);
check(
  "pwned confirmed: tj-actions/changed-files v45 (workflow action) flagged critical",
  has(actionFindings, "supply-pwned-confirmed-") && actionFindings[0].severity === "critical" && /EXTRA-2025-0001/.test(actionFindings[0].detail),
  actionFindings.map((f) => f.title).join("; "),
);

const xzFindings = scanPwnedDeps(new Map(), [dep("xz", "npm", "5.6.0", "package.json")]);
check("pwned ecosystem gate: xz 5.6.0 never matches (Linux campaign, no lockfile ecosystem)", xzFindings.length === 0, xzFindings.map((f) => f.title).join("; "));

// ---------------------------------------------------------------------------
// 6. Pwned: SUSPECT, test-local campaign fixture
// ---------------------------------------------------------------------------

// The shipped data file carries no compromised_maintainers entries
// (upstream ships none either), so the SUSPECT tier is exercised
// with a small local fixture in the exact extras.json shape.
const suspectCampaign: PwnedCampaign = {
  id: "EXTRA-TEST-0001",
  name: "Test maintainer compromise",
  ecosystem: "npm",
  summary: "Test fixture only: maintainer test-maintainer was compromised and republished packages in the window.",
  references: ["https://example.invalid/test-fixture"],
  packages: [{ name: "already-confirmed-pkg", versions: ["1.0.0"] }],
  compromisedMaintainers: [
    {
      handle: "test-maintainer",
      packages: ["victim-pkg", "already-confirmed-pkg"],
      compromisedAfter: "2026-01-01T00:00:00Z",
      compromisedUntil: "2026-01-02T00:00:00Z",
    },
  ],
  exposureWindow: ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"],
};

const suspectFindings = scanPwnedDeps(
  new Map(),
  [dep("victim-pkg", "npm", "9.9.9", "package.json")],
  [suspectCampaign],
);
const suspectHit = byId(suspectFindings, "supply-pwned-suspect-");
check(
  "pwned suspect: name under a compromised maintainer flagged high",
  suspectFindings.length === 1 &&
    suspectHit !== undefined &&
    suspectHit.severity === "high" &&
    suspectHit.category === "supply" &&
    /test-maintainer/.test(suspectHit.detail) &&
    /cannot be confirmed/.test(suspectHit.detail),
  suspectFindings.map((f) => f.title).join("; "),
);

const suspectCleanFindings = scanPwnedDeps(new Map(), [dep("other-pkg", "npm", "1.0.0", "package.json")], [suspectCampaign]);
check("pwned suspect: a name no compromised maintainer published is clean", suspectCleanFindings.length === 0, suspectCleanFindings.map((f) => f.title).join("; "));

const bothFindings = scanPwnedDeps(new Map(), [dep("already-confirmed-pkg", "npm", "1.0.0", "package.json")], [suspectCampaign]);
check(
  "pwned suspect: a dep already CONFIRMED in the same campaign is not double-reported as SUSPECT",
  bothFindings.length === 1 && has(bothFindings, "supply-pwned-confirmed-") && !has(bothFindings, "supply-pwned-suspect-"),
  bothFindings.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// 7. Combined scan + scoring
// ---------------------------------------------------------------------------

const combinedCalls: string[] = [];
const combined = await scanPhantomPwned(
  new Map([["package.json", eventPkg]]),
  parsePackageJson(eventPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("event-stream")]: npmOld() }, combinedCalls) },
);
check(
  "combined: one call returns the pwned hit and a clean phantom verdict",
  combined.issues.length === 1 && has(combined.issues, "supply-pwned-confirmed-") && combined.phantomChecked === 1 && combined.phantomTotal === 1,
  combined.issues.map((f) => f.title).join("; "),
);

const pwnedCritical: PostureIssue = {
  id: "supply-pwned-confirmed-EXTRA-2018-0001-event-stream",
  title: "Locked event-stream 3.3.6 is a known compromised release",
  severity: "critical",
  detail: "x",
  fix: "x",
  category: "supply",
};
const phantomHigh: PostureIssue = {
  id: "supply-phantom-package-json-no-such-pkg",
  title: "Dependency no-such-pkg does not exist on npm",
  severity: "high",
  detail: "x",
  fix: "x",
  category: "supply",
};
const newMedium: PostureIssue = {
  id: "supply-new-package-package-json-fresh-pkg",
  title: "Dependency fresh-pkg was first published 5 days ago",
  severity: "medium",
  detail: "x",
  fix: "x",
  category: "supply",
};
check(
  "scoring: a pwned CONFIRMED critical deducts 15 with no score change needed",
  computeScore({ secrets: [], vulnerabilities: [], posture: [pwnedCritical], unpinnedCount: 0 }).score === 85,
);
check(
  "scoring: a PHANTOM high deducts 10 and a NEW medium deducts 5 on the existing scale",
  computeScore({ secrets: [], vulnerabilities: [], posture: [phantomHigh, newMedium], unpinnedCount: 0 }).score === 85,
);

// ---------------------------------------------------------------------------
// 8. Other
// ---------------------------------------------------------------------------

const allHits = [...phantomRes.issues, ...freshRes.issues, ...pypiPhantomRes.issues, ...pypiNewRes.issues, ...eventFindings, ...ctxFindings, ...shaiFindings, ...suspectFindings];
check(
  "other: no em dash in any finding copy",
  allHits.length > 0 && allHits.every((f) => !/\u2014/.test(f.title + f.detail + f.fix)),
  allHits.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// Self-scan: the new detectors must stay quiet on GitSecure's own
// manifests (with an all-old stub: every name exists and is old),
// and the new files must be clean of em dashes and literal secrets.
// ---------------------------------------------------------------------------

const ownPkg = readFileSync(fileURLToPath(new URL("../package.json", import.meta.url)), "utf8");
const ownLock = readFileSync(fileURLToPath(new URL("../package-lock.json", import.meta.url)), "utf8");
const ownDeps = [...parsePackageJson(ownPkg, "package.json"), ...parsePackageLock(ownLock, "package-lock.json")];
const ownPhantom = await scanPhantomPwned(
  new Map([
    ["package.json", ownPkg],
    ["package-lock.json", ownLock],
  ]),
  ownDeps,
  {
    ...BASE_OPTS,
    fetchRegistry: async (url: string): Promise<RegistryResponse> => ({ status: 200, json: async () => ({ time: { created: OLD }, releases: { "1.0.0": [{ upload_time_iso_8601: OLD }] } }) }),
  },
);
check("self-scan: GitSecure's own manifests are clean", ownPhantom.issues.length === 0, ownPhantom.issues.map((f) => `${f.title} (${f.file})`).join("; "));
check("self-scan: own deps were all looked up, none capped", ownPhantom.phantomChecked === ownPhantom.phantomTotal && !ownPhantom.phantomCapped, `checked=${ownPhantom.phantomChecked} total=${ownPhantom.phantomTotal}`);

for (const rel of ["../src/lib/phantom-pwned.ts", "../src/lib/data/pwned-campaigns.ts"]) {
  const src = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  check(`self-scan: ${rel} has no em dash`, !/\u2014/.test(src));
}

const selfTest = readFileSync(fileURLToPath(new URL(import.meta.url)), "utf8");
check("self-scan: this test file has no em dash", !/\u2014/.test(selfTest));
const selfSecrets = scanTextForSecrets({ path: "scripts/test-phase22b-phantom-pwned.ts", content: selfTest, commit: "HEAD" });
check("self-scan: this test file holds no literal secret-pattern value", selfSecrets.length === 0, selfSecrets.map((f) => `${f.title}@${f.line}`).join("; "));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
}

main();
