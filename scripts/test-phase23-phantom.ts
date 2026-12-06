// Phantom deps, Phase 23: min-age cooling-off gate, bare Python
// imports, and the refreshed pwned campaign data. All registry
// lookups run through a stub fetcher, never the live registries.
// Fixtures are plain manifest text, never a literal secret-pattern
// string.
// Run: npx tsx scripts/test-phase23-phantom.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  scanPhantomDeps,
  scanPhantomPwned,
  collectBarePythonImports,
  parsePythonImports,
  PHANTOM_MIN_AGE_DAYS,
  type RegistryFetcher,
  type RegistryResponse,
} from "../src/lib/phantom-pwned";
import { PWNED_CAMPAIGNS } from "../src/lib/data/pwned-campaigns";
import { PYTHON_STDLIB_MODULES, IMPORT_ALIASES } from "../src/lib/data/python-imports";
import { parsePackageJson, parsePackageLock, parseRequirements } from "../src/lib/frameworks";
import { scanTextForSecrets } from "../src/lib/secrets";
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

// --- Stub registry fetcher, same shape as the Phase 22b suite.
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
/** npm registry doc: created plus one time entry per version. */
const npmDoc = (created: string, versions: Record<string, string>): StubEntry => ({
  status: 200,
  body: { time: { created, ...versions } },
});
/** PyPI JSON doc: releases keyed by version, each with file uploads. */
const pypiDoc = (releases: Record<string, string[]>): StubEntry => ({
  status: 200,
  body: { releases: Object.fromEntries(Object.entries(releases).map(([v, stamps]) => [v, stamps.map((s) => ({ upload_time_iso_8601: s }))] )) },
});

const BASE_OPTS = { now: NOW, budgetMs: 60_000, deadlineMs: null as number | null };

async function main() {
// ---------------------------------------------------------------------------
// 1. Min-age gate: npm
// ---------------------------------------------------------------------------

// Old package, freshly published pinned version: min-age fires
// where NEW does not. This is the case that proves the gate is not
// already covered by the 30-day first-release rule.
const freshVersionCalls: string[] = [];
const freshVersionRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-12-04T00:00:00Z" }) }, freshVersionCalls) },
);
const minAgeHit = byId(freshVersionRes.issues, "supply-min-age-");
check(
  "min-age npm: old package with a 2-day-old pinned version flagged high",
  freshVersionRes.issues.length === 1 &&
    minAgeHit !== undefined &&
    minAgeHit.severity === "high" &&
    minAgeHit.category === "supply" &&
    minAgeHit.file === "package-lock.json" &&
    /2 days ago/.test(minAgeHit.title) &&
    /2026-12-04/.test(minAgeHit.detail) &&
    /7 day cooling-off/.test(minAgeHit.detail),
  freshVersionRes.issues.map((f) => f.title).join("; "),
);
check(
  "min-age npm: the same dep is NOT also a NEW finding (first release 2013)",
  !has(freshVersionRes.issues, "supply-new-package-"),
  freshVersionRes.issues.map((f) => f.id).join("; "),
);
check("min-age npm: one lookup, no extra network call for the gate", freshVersionCalls.length === 1 && freshVersionCalls[0] === npmUrl("react"), freshVersionCalls.join(", "));

const hoursRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-12-05T22:00:00Z" }) }, []) },
);
check(
  "min-age npm: a 2-hour-old version reports hours, not days",
  has(hoursRes.issues, "supply-min-age-") && /2 hours ago/.test(hoursRes.issues[0].title),
  hoursRes.issues.map((f) => f.title).join("; "),
);

const boundaryRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-11-29T00:00:00Z" }) }, []) },
);
check("min-age npm: a version published exactly 7 days ago is clean (age < threshold, not <=)", boundaryRes.issues.length === 0, boundaryRes.issues.map((f) => f.title).join("; "));

const oldVersionRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-11-20T00:00:00Z" }) }, []) },
);
check("min-age npm: a 16-day-old pinned version is clean", oldVersionRes.issues.length === 0, oldVersionRes.issues.map((f) => f.title).join("; "));

const gateOffRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-12-04T00:00:00Z" }) }, []) },
);
check("min-age npm: the gate is off by default (no minAgeDays, no finding)", gateOffRes.issues.length === 0, gateOffRes.issues.map((f) => f.title).join("; "));

const rangePkg = ['{', '  "name": "fixture",', '  "dependencies": {', '    "react": "^19.0.0"', "  }", "}"].join("\n");
const rangeRes = await scanPhantomDeps(
  new Map([["package.json", rangePkg]]),
  parsePackageJson(rangePkg, "package.json"),
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-12-04T00:00:00Z" }) }, []) },
);
check("min-age npm: a range version is never gated (no exact version)", rangeRes.issues.length === 0, rangeRes.issues.map((f) => f.title).join("; "));

const missingTimeRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "18.0.0": "2020-01-01T00:00:00Z" }) }, []) },
);
check(
  "min-age npm: a version absent from the registry time map fails open",
  missingTimeRes.issues.length === 0 && missingTimeRes.checked === 1 && missingTimeRes.lookupErrors === 0,
  `issues=${missingTimeRes.issues.length} checked=${missingTimeRes.checked} errors=${missingTimeRes.lookupErrors}`,
);

const downRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: "throw" }, []) },
);
check(
  "min-age npm: a dead registry fails open (no finding, one lookup error)",
  downRes.issues.length === 0 && downRes.lookupErrors === 1 && downRes.unavailable === true,
  `issues=${downRes.issues.length} errors=${downRes.lookupErrors}`,
);

const futureRes = await scanPhantomDeps(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2027-01-01T00:00:00Z" }) }, []) },
);
check("min-age npm: a future-dated publish time (clock skew) is not flagged", futureRes.issues.length === 0, futureRes.issues.map((f) => f.title).join("; "));

const cratesRes = await scanPhantomDeps(
  new Map(),
  [dep("serde", "crates", "1.0.0", "Cargo.lock")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({}, []) },
);
check("min-age ecosystem gate: crates deps are never gated or looked up", cratesRes.total === 0 && cratesRes.checked === 0, `total=${cratesRes.total}`);

check("min-age constant: the recommended window is 7 days (upstream README example)", PHANTOM_MIN_AGE_DAYS === 7, `PHANTOM_MIN_AGE_DAYS=${PHANTOM_MIN_AGE_DAYS}`);

// ---------------------------------------------------------------------------
// 2. Min-age gate: PyPI
// ---------------------------------------------------------------------------

const pypiMinAgeRes = await scanPhantomDeps(
  new Map(),
  [dep("requests", "pypi", "2.32.0", "requirements.txt")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [pypiUrl("requests")]: pypiDoc({ "1.0.0": [OLD], "2.32.0": ["2026-12-05T00:00:00Z", "2026-12-05T01:00:00Z"] }) }, []) },
);
check(
  "min-age pypi: a 24-hour-old pinned version flagged high, earliest file upload wins",
  has(pypiMinAgeRes.issues, "supply-min-age-") &&
    pypiMinAgeRes.issues[0].severity === "high" &&
    /24 hours ago/.test(pypiMinAgeRes.issues[0].title) &&
    !has(pypiMinAgeRes.issues, "supply-new-package-"),
  pypiMinAgeRes.issues.map((f) => f.title).join("; "),
);

const pypiMissingRes = await scanPhantomDeps(
  new Map(),
  [dep("requests", "pypi", "2.32.0", "requirements.txt")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [pypiUrl("requests")]: pypiDoc({ "1.0.0": [OLD] }) }, []) },
);
check("min-age pypi: a version with no release entry fails open", pypiMissingRes.issues.length === 0 && pypiMissingRes.checked === 1, `issues=${pypiMissingRes.issues.length}`);

// Combined entry point carries the gate through.
const combinedRes = await scanPhantomPwned(
  new Map(),
  [dep("react", "npm", "19.0.0", "package-lock.json")],
  { ...BASE_OPTS, minAgeDays: 7, fetchRegistry: stubFetcher({ [npmUrl("react")]: npmDoc("2013-05-29T00:00:00Z", { "19.0.0": "2026-12-04T00:00:00Z" }) }, []) },
);
check(
  "min-age combined: scanPhantomPwned surfaces the gate finding",
  combinedRes.issues.length === 1 && has(combinedRes.issues, "supply-min-age-"),
  combinedRes.issues.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// 3. Bare Python imports: parsing
// ---------------------------------------------------------------------------

const parsed = parsePythonImports(
  [
    "import requests",
    "import os, sys",
    "import numpy as np",
    "import sklearn.metrics",
    "from bs4 import BeautifulSoup",
    "from . import local",
    "from .utils import helper",
    "from ..shared import thing",
    "from requests import (",
    "    get, post,",
    ")",
    "# import commented-out-pkg",
    '"""',
    "import docstring-pkg",
    '"""',
    "import cv2  # trailing comment",
  ].join("\n"),
);
const parsedNames = parsed.map((p) => p.topModule);
check(
  "bare imports parse: plain, multi, aliased, dotted, and from-imports collected",
  ["requests", "os", "sys", "numpy", "sklearn", "bs4", "cv2"].every((n) => parsedNames.includes(n)),
  parsedNames.join(", "),
);
check(
  "bare imports parse: relative imports, comments, and docstring lines are skipped",
  !parsedNames.includes("local") && !parsedNames.includes("utils") && !parsedNames.includes("shared") && !parsedNames.includes("commented-out-pkg") && !parsedNames.includes("docstring-pkg"),
  parsedNames.join(", "),
);
check(
  "bare imports parse: line numbers point at the import statement",
  parsed.find((p) => p.topModule === "cv2")?.line === 16 && parsed.find((p) => p.topModule === "bs4")?.line === 5,
  parsed.map((p) => `${p.topModule}@${p.line}`).join(", "),
);

// ---------------------------------------------------------------------------
// 4. Bare Python imports: mapping, stdlib, local, and manifest exclusion
// ---------------------------------------------------------------------------

check("bare imports data: stdlib snapshot holds 300 names from CPython 3.12.3", PYTHON_STDLIB_MODULES.size === 300, `size=${PYTHON_STDLIB_MODULES.size}`);
check(
  "bare imports data: stdlib covers the usual suspects",
  ["os", "sys", "json", "re", "pathlib", "collections", "typing", "urllib", "sqlite3", "unittest"].every((n) => PYTHON_STDLIB_MODULES.has(n)),
);
check(
  "bare imports data: alias table covers the common renames",
  IMPORT_ALIASES["cv2"] === "opencv-python" &&
    IMPORT_ALIASES["PIL"] === "Pillow" &&
    IMPORT_ALIASES["sklearn"] === "scikit-learn" &&
    IMPORT_ALIASES["yaml"] === "PyYAML" &&
    IMPORT_ALIASES["bs4"] === "beautifulsoup4",
);

const importFiles = new Map<string, string>([
  ["requirements.txt", "requests==2.32.0\n"],
  [
    "app.py",
    [
      "import requests",
      "import os",
      "import cv2",
      "import nosuchpkgzzz",
      "from PIL import Image",
      "import _private_mod",
      "import myapp",
      "import util",
      "import sklearn",
    ].join("\n"),
  ],
  ["myapp/__init__.py", ""],
  ["util.py", ""],
  ["venv/ignored.py", "import also-ignored-pkg-zzz"],
]);
const collected = collectBarePythonImports(importFiles, new Set(["requests"]));
const collectedNames = collected.map((c) => c.packageName);
check(
  "bare imports collect: aliased names map to distributions (cv2, PIL, sklearn)",
  collectedNames.includes("opencv-python") && collectedNames.includes("Pillow") && collectedNames.includes("scikit-learn"),
  collectedNames.join(", "),
);
check(
  "bare imports collect: stdlib, private, local, and manifest-declared names are excluded",
  !collectedNames.includes("os") &&
    !collectedNames.includes("_private_mod") &&
    !collectedNames.includes("myapp") &&
    !collectedNames.includes("util") &&
    !collectedNames.includes("requests"),
  collectedNames.join(", "),
);
check(
  "bare imports collect: vendored trees (venv/) are not scanned",
  !collectedNames.includes("also-ignored-pkg-zzz"),
  collectedNames.join(", "),
);
check(
  "bare imports collect: the phantom candidate survives with its import site",
  collected.some((c) => c.packageName === "nosuchpkgzzz" && c.topModule === "nosuchpkgzzz" && c.sourceFile === "app.py" && c.line === 4 && !c.aliased),
  collected.map((c) => `${c.packageName}@${c.sourceFile}:${c.line}`).join("; "),
);
check(
  "bare imports collect: an aliased import records both names",
  collected.some((c) => c.packageName === "opencv-python" && c.topModule === "cv2" && c.aliased),
  collected.map((c) => `${c.topModule}->${c.packageName}`).join("; "),
);

// ---------------------------------------------------------------------------
// 5. Bare Python imports: end-to-end phantom and NEW findings
// ---------------------------------------------------------------------------

const bareCalls: string[] = [];
const bareRes = await scanPhantomDeps(
  importFiles,
  parseRequirements("requests==2.32.0\n", "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("requests")]: pypiDoc({ "2.32.0": [OLD] }) }, bareCalls) },
);
const barePhantom = byId(bareRes.issues, "supply-phantom-");
check(
  "bare imports e2e: a nonexistent bare import is a PHANTOM high at the import line",
  bareRes.issues.some((f) => f.id.startsWith("supply-phantom-") && f.file === "app.py" && f.line === 4 && f.severity === "high" && /no manifest or lockfile/.test(f.detail)),
  bareRes.issues.map((f) => `${f.title}@${f.file}:${f.line}`).join("; "),
);
check(
  "bare imports e2e: the aliased cv2 import is looked up as opencv-python, not cv2",
  bareCalls.includes(pypiUrl("opencv-python")) && !bareCalls.includes(pypiUrl("cv2")),
  bareCalls.join(", "),
);
check(
  "bare imports e2e: a manifest-declared import is not looked up twice",
  bareCalls.filter((u) => u === pypiUrl("requests")).length === 1,
  bareCalls.join(", "),
);
check(
  "bare imports e2e: bare imports share the same cap and counts as declared deps",
  bareRes.total === 5 && bareRes.checked === 5,
  `total=${bareRes.total} checked=${bareRes.checked} calls=${bareCalls.length}`,
);

const bareNewFiles = new Map<string, string>([["worker.py", "import freshpypipkgzzz\n"]]);
const bareNewRes = await scanPhantomDeps(
  bareNewFiles,
  [],
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("freshpypipkgzzz")]: pypiDoc({ "0.1.0": [RECENT] }) }, []) },
);
check(
  "bare imports e2e: a brand-new bare import is a NEW medium",
  has(bareNewRes.issues, "supply-new-package-") && bareNewRes.issues[0].severity === "medium" && bareNewRes.issues[0].file === "worker.py" && bareNewRes.issues[0].line === 1,
  bareNewRes.issues.map((f) => `${f.title}@${f.file}:${f.line}`).join("; "),
);

const dupImportFiles = new Map<string, string>([
  ["a.py", "import nosuchpkgzzz\n"],
  ["b.py", "import nosuchpkgzzz\n"],
]);
const dupImportCalls: string[] = [];
const dupImportRes = await scanPhantomDeps(dupImportFiles, [], { ...BASE_OPTS, fetchRegistry: stubFetcher({}, dupImportCalls) });
check(
  "bare imports e2e: the same import in two files is one lookup and one finding",
  dupImportCalls.length === 1 && dupImportRes.issues.length === 1 && dupImportRes.issues[0].file === "a.py",
  `calls=${dupImportCalls.length} issues=${dupImportRes.issues.length}`,
);

const bareFailOpenRes = await scanPhantomDeps(
  new Map([["app.py", "import nosuchpkgzzz\n"]]),
  [],
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("nosuchpkgzzz")]: "throw" }, []) },
);
check(
  "bare imports e2e: a dead registry fails open for bare imports too",
  bareFailOpenRes.issues.length === 0 && bareFailOpenRes.lookupErrors === 1,
  `issues=${bareFailOpenRes.issues.length} errors=${bareFailOpenRes.lookupErrors}`,
);

// ---------------------------------------------------------------------------
// 6. Refreshed campaign data: the Phase 23 live re-read changed nothing
// ---------------------------------------------------------------------------

const KNOWN_IDS = [
  "EXTRA-2018-0001",
  "EXTRA-2018-0002",
  "EXTRA-2021-0001",
  "EXTRA-2021-0002",
  "EXTRA-2021-0003",
  "EXTRA-2022-0001",
  "EXTRA-2022-0002",
  "EXTRA-2022-0003",
  "EXTRA-2023-0001",
  "EXTRA-2024-0001",
  "EXTRA-2024-0002",
  "EXTRA-2025-0001",
  "EXTRA-2025-0002",
  "EXTRA-2026-0001",
  "EXTRA-2026-0002",
];
check(
  "pwned refresh: still 15 campaigns, 71 packages, 109 versions, no maintainer entries",
  PWNED_CAMPAIGNS.length === 15 &&
    PWNED_CAMPAIGNS.reduce((n, c) => n + c.packages.length, 0) === 71 &&
    PWNED_CAMPAIGNS.reduce((n, c) => n + c.packages.reduce((m, p) => m + p.versions.length, 0), 0) === 109 &&
    PWNED_CAMPAIGNS.every((c) => c.compromisedMaintainers.length === 0),
  `campaigns=${PWNED_CAMPAIGNS.length}`,
);
check(
  "pwned refresh: the campaign id set is exactly the 15 already ported (no new campaign)",
  KNOWN_IDS.length === PWNED_CAMPAIGNS.length && KNOWN_IDS.every((id) => PWNED_CAMPAIGNS.some((c) => c.id === id)),
  PWNED_CAMPAIGNS.map((c) => c.id).join(", "),
);
const shai = PWNED_CAMPAIGNS.find((c) => c.id === "EXTRA-2025-0002");
check(
  "pwned refresh: Shai-Hulud expansion kept (48 names: 2 feed pins plus 46 consensus)",
  shai !== undefined && shai.packages.length === 48 && shai.packages.some((p) => p.name === "@ctrl/tinycolor" && p.versions.includes("4.1.2")),
  `packages=${shai?.packages.length}`,
);
check(
  "pwned refresh: Palo Alto conflict versions still not ported",
  shai !== undefined &&
    !shai.packages.some((p) => p.name === "@ctrl/tinycolor" && p.versions.includes("4.0.4")) &&
    !shai.packages.some((p) => p.name === "@ctrl/magnet-link" && p.versions.includes("4.0.2")),
  shai?.packages.filter((p) => p.name === "@ctrl/tinycolor" || p.name === "@ctrl/magnet-link").map((p) => `${p.name}@${p.versions.join(",")}`).join("; ") ?? "",
);

// ---------------------------------------------------------------------------
// 7. Other: no em dashes, no literal secrets
// ---------------------------------------------------------------------------

const allHits = [...freshVersionRes.issues, ...hoursRes.issues, ...pypiMinAgeRes.issues, ...bareRes.issues, ...bareNewRes.issues];
check(
  "other: no em dash in any new finding copy",
  allHits.length > 0 && allHits.every((f) => !/\u2014/.test(f.title + f.detail + f.fix)),
  allHits.map((f) => f.title).join("; "),
);

for (const rel of ["../src/lib/phantom-pwned.ts", "../src/lib/data/pwned-campaigns.ts", "../src/lib/data/python-imports.ts"]) {
  const src = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  check(`self-scan: ${rel} has no em dash`, !/\u2014/.test(src));
}

const selfTest = readFileSync(fileURLToPath(new URL(import.meta.url)), "utf8");
check("self-scan: this test file has no em dash", !/\u2014/.test(selfTest));
const selfSecrets = scanTextForSecrets({ path: "scripts/test-phase23-phantom.ts", content: selfTest, commit: "HEAD" });
check("self-scan: this test file holds no literal secret-pattern value", selfSecrets.length === 0, selfSecrets.map((f) => `${f.title}@${f.line}`).join("; "));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
}

main();
