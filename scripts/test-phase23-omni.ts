// Omni-audit, dependency-confusion half (Phase 23): planted hits
// and clean cases for every check. All registry lookups run
// through a stub fetcher, never the live registries. Fixtures are
// plain manifest and config text, never a literal secret-pattern
// string: credential values below are short placeholders that
// carry no real secret shape.
// Run: npx tsx scripts/test-phase23-omni.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanLiveConfusion, scanRegistryConfig, scanOmniAudit, type RegistryFetcher, type RegistryResponse } from "../src/lib/omni-audit";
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
// dedup and eligibility are observable.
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
const exists200: StubEntry = { status: 200, body: {} };

const BASE_OPTS = { budgetMs: 60_000, deadlineMs: null as number | null };

async function main() {
// ---------------------------------------------------------------------------
// 1. Live confusion: npm, non-registry spec
// ---------------------------------------------------------------------------

const gitPkg = pkgFixture('    "@internal/widget": "git+https://github.com/acme/widget.git"');
const gitCalls: string[] = [];
const gitRes = await scanLiveConfusion(
  new Map([["package.json", gitPkg]]),
  parsePackageJson(gitPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("@internal/widget")]: exists200 }, gitCalls) },
);
const gitHit = byId(gitRes.issues, "supply-confusion-live-");
check(
  "live npm: git dep whose name exists publicly is a confirmed high",
  gitRes.issues.length === 1 &&
    gitHit !== undefined &&
    gitHit.severity === "high" &&
    gitHit.category === "supply" &&
    gitHit.file === "package.json" &&
    gitHit.line === 4 &&
    /also exists on the public npm registry/.test(gitHit.title) &&
    /non-registry source/.test(gitHit.detail),
  gitRes.issues.map((f) => `${f.title}@${f.line}`).join("; "),
);
check("live npm: one lookup for one eligible name", gitCalls.length === 1 && gitCalls[0] === npmUrl("@internal/widget"), gitCalls.join(", "));
check("live npm: the 200 answer counts as a checked name", gitRes.checked === 1 && gitRes.total === 1 && gitRes.lookupErrors === 0, `checked=${gitRes.checked} total=${gitRes.total}`);

const gitCleanRes = await scanLiveConfusion(
  new Map([["package.json", gitPkg]]),
  parsePackageJson(gitPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, []) },
);
check("live npm: git dep whose name does not exist publicly stays clean", gitCleanRes.issues.length === 0 && gitCleanRes.checked === 1, gitCleanRes.issues.map((f) => f.title).join("; "));

const rangePkg = pkgFixture('    "react": "^19.0.0",\n    "lodash": "~4.17.0"');
const rangeCalls: string[] = [];
const rangeRes = await scanLiveConfusion(
  new Map([["package.json", rangePkg]]),
  parsePackageJson(rangePkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, rangeCalls) },
);
check("live npm: plain registry ranges are not eligible and cause no lookups", rangeRes.issues.length === 0 && rangeRes.total === 0 && rangeCalls.length === 0, `total=${rangeRes.total} calls=${rangeCalls.length}`);

const filePkg = pkgFixture('    "local-lib": "file:../libs/local-lib"');
const fileRes = await scanLiveConfusion(
  new Map([["package.json", filePkg]]),
  parsePackageJson(filePkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("local-lib")]: exists200 }, []) },
);
check(
  "live npm: file dep whose name exists publicly is flagged too",
  fileRes.issues.length === 1 && fileRes.issues[0].severity === "high",
  fileRes.issues.map((f) => f.title).join("; "),
);

const tarballPkg = pkgFixture('    "vendor-pkg": "https://private.example.com/vendor-pkg.tgz"');
const tarballRes = await scanLiveConfusion(
  new Map([["package.json", tarballPkg]]),
  parsePackageJson(tarballPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("vendor-pkg")]: exists200 }, []) },
);
check("live npm: direct tarball URL dep is eligible", tarballRes.issues.length === 1, tarballRes.issues.map((f) => f.title).join("; "));

// ---------------------------------------------------------------------------
// 2. Live confusion: PyPI direct refs
// ---------------------------------------------------------------------------

const reqGit = "internal-tool @ git+https://github.com/acme/internal-tool.git\nrequests==2.32.0\n";
const reqGitCalls: string[] = [];
const reqGitRes = await scanLiveConfusion(
  new Map([["requirements.txt", reqGit]]),
  parseRequirements(reqGit, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("internal-tool")]: exists200 }, reqGitCalls) },
);
check(
  "live pypi: git direct ref whose name exists publicly is a confirmed high",
  reqGitRes.issues.length === 1 &&
    reqGitRes.issues[0].severity === "high" &&
    reqGitRes.issues[0].file === "requirements.txt" &&
    reqGitRes.issues[0].line === 1 &&
    /also exists on the public PyPI registry/.test(reqGitRes.issues[0].title),
  reqGitRes.issues.map((f) => `${f.title}@${f.line}`).join("; "),
);
check("live pypi: only the direct ref is looked up, not the pinned dep", reqGitCalls.length === 1 && reqGitCalls[0] === pypiUrl("internal-tool"), reqGitCalls.join(", "));

const reqGitCleanRes = await scanLiveConfusion(
  new Map([["requirements.txt", reqGit]]),
  parseRequirements(reqGit, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, []) },
);
check("live pypi: direct ref whose name does not exist publicly stays clean", reqGitCleanRes.issues.length === 0 && reqGitCleanRes.checked === 1, reqGitCleanRes.issues.map((f) => f.title).join("; "));

// ---------------------------------------------------------------------------
// 3. Live confusion: pip extra-index-url
// ---------------------------------------------------------------------------

const pipConf = "[global]\nextra-index-url = https://private.example.com/simple\n";
const reqPlain = "internal-lib==1.2.3\nrequests==2.32.0\n";
const extraCalls: string[] = [];
const extraRes = await scanLiveConfusion(
  new Map([
    ["pip.conf", pipConf],
    ["requirements.txt", reqPlain],
  ]),
  parseRequirements(reqPlain, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("internal-lib")]: exists200 }, extraCalls) },
);
check(
  "live pypi extra-index: manifest dep whose name exists publicly is flagged",
  extraRes.issues.length === 1 &&
    extraRes.issues[0].severity === "high" &&
    /extra index/.test(extraRes.issues[0].detail) &&
    extraRes.issues[0].file === "requirements.txt",
  extraRes.issues.map((f) => `${f.title}@${f.line}`).join("; "),
);
check("live pypi extra-index: both manifest deps were looked up", extraCalls.length === 2, extraCalls.join(", "));

const noExtraRes = await scanLiveConfusion(
  new Map([["requirements.txt", reqPlain]]),
  parseRequirements(reqPlain, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [pypiUrl("internal-lib")]: exists200 }, []) },
);
check("live pypi extra-index: no extra index configured means no lookups", noExtraRes.total === 0 && noExtraRes.issues.length === 0, `total=${noExtraRes.total}`);

const extraHttpsOnly = "[global]\nextra-index-url = https://pypi.org/simple\n";
const extraHttpsRes = await scanLiveConfusion(
  new Map([
    ["pip.conf", extraHttpsOnly],
    ["requirements.txt", reqPlain],
  ]),
  parseRequirements(reqPlain, "requirements.txt"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({}, []) },
);
check("live pypi extra-index: an extra index of any host still creates the multi-index shape", extraHttpsRes.total === 2, `total=${extraHttpsRes.total}`);

// ---------------------------------------------------------------------------
// 4. Bounds: dedup, cap, fail open
// ---------------------------------------------------------------------------

const dupPkg = pkgFixture('    "shared-lib": "git+https://github.com/acme/shared-lib.git"');
const dupCalls: string[] = [];
const dupRes = await scanLiveConfusion(
  new Map([["package.json", dupPkg]]),
  [dep("shared-lib", "npm", null, "package.json"), dep("shared-lib", "npm", null, "package-lock.json")],
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("shared-lib")]: exists200 }, dupCalls) },
);
check("bounds: one lookup per distinct name even when it appears twice", dupCalls.length === 1 && dupRes.total === 1, `calls=${dupCalls.length} total=${dupRes.total}`);

const twoPkg = pkgFixture('    "aaa-one": "git+https://github.com/acme/aaa-one.git",\n    "bbb-two": "git+https://github.com/acme/bbb-two.git"');
const capRes = await scanLiveConfusion(
  new Map([["package.json", twoPkg]]),
  parsePackageJson(twoPkg, "package.json"),
  { ...BASE_OPTS, maxNames: 1, fetchRegistry: stubFetcher({}, []) },
);
check("bounds: name cap leaves the second name unchecked and reported", capRes.total === 2 && capRes.capped && capRes.checked === 1, `total=${capRes.total} capped=${capRes.capped} checked=${capRes.checked}`);

const deadCalls: string[] = [];
const deadRes = await scanLiveConfusion(
  new Map([["package.json", gitPkg]]),
  parsePackageJson(gitPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("@internal/widget")]: "throw" }, deadCalls) },
);
check(
  "bounds: a dead network fails open with no finding and unavailable set",
  deadRes.issues.length === 0 && deadRes.lookupErrors === 1 && deadRes.unavailable && deadRes.checked === 0,
  `issues=${deadRes.issues.length} errors=${deadRes.lookupErrors} unavailable=${deadRes.unavailable}`,
);

const oddCalls: string[] = [];
const oddRes = await scanLiveConfusion(
  new Map([["package.json", gitPkg]]),
  parsePackageJson(gitPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("@internal/widget")]: { status: 500, body: {} } }, oddCalls) },
);
check("bounds: a non-200 non-404 registry answer fails open, never flags", oddRes.issues.length === 0 && oddRes.lookupErrors === 1 && oddRes.unavailable, `issues=${oddRes.issues.length} errors=${oddRes.lookupErrors} unavailable=${oddRes.unavailable}`);

// ---------------------------------------------------------------------------
// 5. Registry config audit: .npmrc
// ---------------------------------------------------------------------------

const npmrcBad = [
  "registry=http://registry.example.com/",
  "@corp:registry=https://private.example.com/npm/",
  "strict-ssl=false",
  "//private.example.com/:_authToken=abc123tokenvalue",
  "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
  "",
].join("\n");
const npmrcBadIssues = scanRegistryConfig(new Map([[".npmrc", npmrcBad]]));
check(
  "npmrc: http registry flagged high with the line number",
  has(npmrcBadIssues, "supply-npmrc-http-registry-") && byId(npmrcBadIssues, "supply-npmrc-http-registry-")?.line === 1,
  npmrcBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);
check(
  "npmrc: strict-ssl=false flagged high",
  has(npmrcBadIssues, "supply-npmrc-strict-ssl-") && byId(npmrcBadIssues, "supply-npmrc-strict-ssl-")?.line === 3,
  npmrcBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);
check(
  "npmrc: literal auth token flagged medium, env var reference is clean",
  has(npmrcBadIssues, "supply-npmrc-token-") &&
    byId(npmrcBadIssues, "supply-npmrc-token-")?.severity === "medium" &&
    byId(npmrcBadIssues, "supply-npmrc-token-")?.line === 4 &&
    !npmrcBadIssues.some((f) => f.line === 5),
  npmrcBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);
check(
  "npmrc: https private registry is legitimate and not a finding",
  !npmrcBadIssues.some((f) => f.id.includes("http-registry") && f.line === 2),
  npmrcBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);
check(
  "npmrc: no finding repeats the literal token value",
  npmrcBadIssues.every((f) => !f.detail.includes("abc123tokenvalue") && !f.fix.includes("abc123tokenvalue")),
  npmrcBadIssues.map((f) => f.detail).join(" | "),
);

const npmrcCreds = "registry=https://bob:hunter2pw@private.example.com/npm/\n";
const npmrcCredIssues = scanRegistryConfig(new Map([[".npmrc", npmrcCreds]]));
check(
  "npmrc: credentials in a registry URL flagged high and redacted in the detail",
  has(npmrcCredIssues, "supply-npmrc-credentials-") &&
    npmrcCredIssues.some((f) => /bob:\*\*\*@private\.example\.com/.test(f.detail) && !f.detail.includes("hunter2pw")),
  npmrcCredIssues.map((f) => f.detail).join("; "),
);

const npmrcPw = "//private.example.com/:_password=dGVzdHBhc3N3b3Jk\n";
const npmrcPwIssues = scanRegistryConfig(new Map([[".npmrc", npmrcPw]]));
check(
  "npmrc: embedded _password flagged high without repeating the value",
  has(npmrcPwIssues, "supply-npmrc-credentials-") && npmrcPwIssues.every((f) => !f.detail.includes("dGVzdHBhc3N3b3Jk")),
  npmrcPwIssues.map((f) => f.title).join("; "),
);

const npmrcClean = "registry=https://registry.npmjs.org/\nstrict-ssl=true\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n";
check("npmrc: clean https config with env var token has no findings", scanRegistryConfig(new Map([[".npmrc", npmrcClean]])).length === 0, "");

// ---------------------------------------------------------------------------
// 6. Registry config audit: pip.conf, setup.cfg, pyproject.toml
// ---------------------------------------------------------------------------

const pipBad = [
  "[global]",
  "index-url = http://private.example.com/simple",
  "trusted-host = private.example.com",
  "",
  "[install]",
  "extra-index-url = https://other.example.com/simple",
  "",
].join("\n");
const pipBadIssues = scanRegistryConfig(new Map([["pip.conf", pipBad]]));
check(
  "pip: http index-url flagged high with the line number",
  has(pipBadIssues, "supply-pip-http-index-") && byId(pipBadIssues, "supply-pip-http-index-")?.line === 2,
  pipBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);
check(
  "pip: trusted-host flagged high",
  has(pipBadIssues, "supply-pip-trusted-host-") && byId(pipBadIssues, "supply-pip-trusted-host-")?.line === 3,
  pipBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);
check(
  "pip: https extra index is legitimate and not a finding",
  !pipBadIssues.some((f) => f.line === 6),
  pipBadIssues.map((f) => `${f.id}@${f.line}`).join("; "),
);

const pipCreds = "[global]\nindex-url = https://bob:hunter2pw@private.example.com/simple\n";
const pipCredIssues = scanRegistryConfig(new Map([[".pip.conf", pipCreds]]));
check(
  "pip: credentials in an index URL flagged high and redacted",
  has(pipCredIssues, "supply-pip-credentials-") &&
    pipCredIssues.some((f) => /bob:\*\*\*@private\.example\.com/.test(f.detail) && !f.detail.includes("hunter2pw")),
  pipCredIssues.map((f) => f.detail).join("; "),
);

const setupCfg = "[easy_install]\nindex_url = http://legacy.example.com/simple\n";
check(
  "pip: setup.cfg easy_install http index-url flagged",
  has(scanRegistryConfig(new Map([["setup.cfg", setupCfg]])), "supply-pip-http-index-"),
  "",
);

const pyprojectPip = '[tool.pip]\ntrusted-host = "internal.example.com"\n';
check(
  "pip: pyproject [tool.pip] trusted-host flagged",
  has(scanRegistryConfig(new Map([["pyproject.toml", pyprojectPip]])), "supply-pip-trusted-host-"),
  "",
);

const pyprojectOther = '[tool.poetry]\nname = "demo"\n';
check("pip: pyproject without a [tool.pip] section has no findings", scanRegistryConfig(new Map([["pyproject.toml", pyprojectOther]])).length === 0, "");

const pipClean = "[global]\nindex-url = https://pypi.org/simple\n";
check("pip: clean https config has no findings", scanRegistryConfig(new Map([["pip.conf", pipClean]])).length === 0, "");

const pipUnparseable = "[global]\nthis line has no separator at all\nindex-url = https://pypi.org/simple\n";
check("pip: unparseable lines fail open and are skipped", scanRegistryConfig(new Map([["pip.conf", pipUnparseable]])).length === 0, "");

// ---------------------------------------------------------------------------
// 7. Combined scan + scoring
// ---------------------------------------------------------------------------

const combined = await scanOmniAudit(
  new Map([
    ["package.json", gitPkg],
    [".npmrc", npmrcBad],
  ]),
  parsePackageJson(gitPkg, "package.json"),
  { ...BASE_OPTS, fetchRegistry: stubFetcher({ [npmUrl("@internal/widget")]: exists200 }, []) },
);
check(
  "combined: one call returns the live hit plus the config findings",
  has(combined.issues, "supply-confusion-live-") &&
    has(combined.issues, "supply-npmrc-http-registry-") &&
    has(combined.issues, "supply-npmrc-strict-ssl-") &&
    has(combined.issues, "supply-npmrc-token-") &&
    combined.confusionChecked === 1 &&
    combined.confusionTotal === 1,
  combined.issues.map((f) => f.id).join("; "),
);

const liveHigh: PostureIssue = {
  id: "supply-confusion-live-package-json-widget",
  title: "Dependency widget is fetched privately but also exists on the public npm registry",
  severity: "high",
  detail: "x",
  fix: "x",
  category: "supply",
};
check(
  "scoring: a live-confusion high deducts 10 on the existing scale",
  computeScore({ secrets: [], vulnerabilities: [], posture: [liveHigh], unpinnedCount: 0 }).score === 90,
  `score=${computeScore({ secrets: [], vulnerabilities: [], posture: [liveHigh], unpinnedCount: 0 }).score}`,
);

// ---------------------------------------------------------------------------
// 8. Other
// ---------------------------------------------------------------------------

const allHits = [...gitRes.issues, ...reqGitRes.issues, ...extraRes.issues, ...npmrcBadIssues, ...npmrcCredIssues, ...npmrcPwIssues, ...pipBadIssues, ...pipCredIssues];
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
const ownOmni = await scanOmniAudit(
  new Map([
    ["package.json", ownPkg],
    ["package-lock.json", ownLock],
  ]),
  ownDeps,
  {
    ...BASE_OPTS,
    fetchRegistry: async (url: string): Promise<RegistryResponse> => ({ status: 200, json: async () => ({}) }),
  },
);
check("self-scan: GitSecure's own manifests are clean", ownOmni.issues.length === 0, ownOmni.issues.map((f) => `${f.title} (${f.file})`).join("; "));
check("self-scan: own deps were all looked up, none capped", ownOmni.confusionChecked === ownOmni.confusionTotal && !ownOmni.confusionCapped, `checked=${ownOmni.confusionChecked} total=${ownOmni.confusionTotal}`);
check("self-scan: GitSecure's own repo has no .npmrc or pip config findings", scanRegistryConfig(new Map([["package.json", ownPkg]])).length === 0, "");

for (const rel of ["../src/lib/omni-audit.ts"]) {
  const src = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  check(`self-scan: ${rel} has no em dash`, !/\u2014/.test(src));
}

const selfTest = readFileSync(fileURLToPath(new URL(import.meta.url)), "utf8");
check("self-scan: this test file has no em dash", !/\u2014/.test(selfTest));
const selfSecrets = scanTextForSecrets({ path: "scripts/test-phase23-omni.ts", content: selfTest, commit: "HEAD" });
check("self-scan: this test file holds no literal secret-pattern value", selfSecrets.length === 0, selfSecrets.map((f) => `${f.title}@${f.line}`).join("; "));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
}

main();
