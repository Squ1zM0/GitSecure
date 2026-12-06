// Supply chain risk detectors (Phase 22): planted hits and clean
// cases for every check. Fixtures are plain manifest text, never a
// literal secret-pattern string. Run: npx tsx scripts/test-phase22-supply.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanSupplyRisks } from "../src/lib/supply-risks";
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

// A 40-char hex string assembled at runtime, never written literally.
const FAKE_SHA = "ab12".repeat(10);

const has = (list: PostureIssue[], id: string): boolean =>
  list.some((f) => f.id.startsWith(`supply-${id}-`));

function scanFiles(entries: [string, string][], deps: Dependency[] = [], prevLock: string | null = null): PostureIssue[] {
  return scanSupplyRisks(new Map(entries), deps, prevLock);
}

function pkgFixture(deps: string, extra = ""): string {
  return ["{", '  "name": "fixture",', '  "dependencies": {', deps, "  }", extra, "}"].filter((l) => l !== "").join("\n");
}

// ---------------------------------------------------------------------------
// 1. Typosquatting
// ---------------------------------------------------------------------------

const typoPkg = pkgFixture('    "reac": "^19.0.0"');
const typoFindings = scanFiles([["package.json", typoPkg]], parsePackageJson(typoPkg, "package.json"));
check(
  "typosquat: reac one edit from react flagged",
  has(typoFindings, "typosquat") &&
    typoFindings[0].severity === "high" &&
    typoFindings[0].category === "supply" &&
    typoFindings[0].file === "package.json" &&
    typoFindings[0].line === 4 &&
    /react/.test(typoFindings[0].detail),
  typoFindings.map((f) => `${f.title}@${f.line}`).join("; "),
);

const exactPkg = pkgFixture('    "react": "^19.0.0"');
check("typosquat: exact popular name is clean", scanFiles([["package.json", exactPkg]], parsePackageJson(exactPkg, "package.json")).length === 0);

const pypiTypo = "requestz==2.32.0\n";
const pypiTypoFindings = scanFiles([["requirements.txt", pypiTypo]], parseRequirements(pypiTypo, "requirements.txt"));
check(
  "typosquat: requestz one edit from requests flagged",
  has(pypiTypoFindings, "typosquat") && pypiTypoFindings[0].severity === "high" && /requests/.test(pypiTypoFindings[0].detail),
  pypiTypoFindings.map((f) => f.title).join("; "),
);

const pypiExact = "requests==2.32.0\n";
check("typosquat: exact PyPI popular name is clean", scanFiles([["requirements.txt", pypiExact]], parseRequirements(pypiExact, "requirements.txt")).length === 0);

const longTypoPkg = pkgFixture('    "typescrpit": "^5.0.0"');
const longTypoFindings = scanFiles([["package.json", longTypoPkg]], parsePackageJson(longTypoPkg, "package.json"));
check(
  "typosquat: typescrpit two edits from typescript flagged",
  has(longTypoFindings, "typosquat") && /typescript/.test(longTypoFindings[0].detail),
  longTypoFindings.map((f) => f.title).join("; "),
);

const shortTwoPkg = pkgFixture('    "lods": "^4.17.21"');
check(
  "typosquat: lods two edits from lodash is clean (short names need one edit)",
  scanFiles([["package.json", shortTwoPkg]], parsePackageJson(shortTwoPkg, "package.json")).length === 0,
);

const tinyPkg = pkgFixture('    "abc": "^1.0.0"');
check("typosquat: three letter name is never flagged", scanFiles([["package.json", tinyPkg]], parsePackageJson(tinyPkg, "package.json")).length === 0);

const scopedTypoPkg = pkgFixture('    "@types/nod": "^26.0.0"');
const scopedTypoFindings = scanFiles([["package.json", scopedTypoPkg]], parsePackageJson(scopedTypoPkg, "package.json"));
check(
  "typosquat: @types/nod one edit from @types/node flagged",
  has(scopedTypoFindings, "typosquat") && /@types\/node/.test(scopedTypoFindings[0].detail),
  scopedTypoFindings.map((f) => f.title).join("; "),
);

const underscoreReq = "typing_extensions==4.0.0\n";
check(
  "typosquat: typing_extensions normalises to typing-extensions and is clean",
  scanFiles([["requirements.txt", underscoreReq]], parseRequirements(underscoreReq, "requirements.txt")).length === 0,
);

// ---------------------------------------------------------------------------
// 2. Dependency confusion (static approximation)
// ---------------------------------------------------------------------------

const confusionPkg = pkgFixture('    "react": "git+https://github.com/example/react.git#main"');
const confusionFindings = scanFiles([["package.json", confusionPkg]], parsePackageJson(confusionPkg, "package.json"));
check(
  "confusion: popular name on a git source flagged",
  has(confusionFindings, "confusion") && confusionFindings.find((f) => f.id.startsWith("supply-confusion-"))?.severity === "high",
  confusionFindings.map((f) => f.title).join("; "),
);
check(
  "confusion: same dep is also an unpinned git dep (branch ref)",
  has(confusionFindings, "unpinned-git"),
  confusionFindings.map((f) => f.title).join("; "),
);

const privateGitPkg = pkgFixture('    "my-widget": "git+https://github.com/acme/widget.git#main"');
const privateGitFindings = scanFiles([["package.json", privateGitPkg]], parsePackageJson(privateGitPkg, "package.json"));
check(
  "confusion: private name on a git source is clean for confusion",
  !has(privateGitFindings, "confusion") && has(privateGitFindings, "unpinned-git"),
  privateGitFindings.map((f) => f.title).join("; "),
);

const fileDepPkg = pkgFixture('    "lodash": "file:../lodash"');
check(
  "confusion: popular name on a file path source flagged",
  has(scanFiles([["package.json", fileDepPkg]], parsePackageJson(fileDepPkg, "package.json")), "confusion"),
);

const registryPkg = pkgFixture('    "lodash": "^4.17.21"');
check("confusion: registry range is clean", scanFiles([["package.json", registryPkg]], parsePackageJson(registryPkg, "package.json")).length === 0);

const pypiConfusion = "requests @ git+https://github.com/example/requests.git\n";
const pypiConfusionFindings = scanFiles([["requirements.txt", pypiConfusion]], parseRequirements(pypiConfusion, "requirements.txt"));
check(
  "confusion: PyPI direct reference to a popular name flagged",
  has(pypiConfusionFindings, "confusion"),
  pypiConfusionFindings.map((f) => f.title).join("; "),
);

const pypiPrivateRef = "my-lib @ git+https://github.com/acme/my-lib.git\n";
const pypiPrivateFindings = scanFiles([["requirements.txt", pypiPrivateRef]], parseRequirements(pypiPrivateRef, "requirements.txt"));
check(
  "confusion: PyPI direct reference to a private name is clean for confusion",
  !has(pypiPrivateFindings, "confusion") && has(pypiPrivateFindings, "unpinned-git"),
  pypiPrivateFindings.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// 3. Unpinned git dependencies
// ---------------------------------------------------------------------------

const gitBranchPkg = pkgFixture('    "widget": "git+https://github.com/acme/widget.git#main"');
const gitBranchFindings = scanFiles([["package.json", gitBranchPkg]], parsePackageJson(gitBranchPkg, "package.json"));
check(
  "unpinned git: branch ref flagged",
  has(gitBranchFindings, "unpinned-git") &&
    gitBranchFindings.find((f) => f.id.startsWith("supply-unpinned-git-"))?.severity === "medium" &&
    /main/.test(gitBranchFindings.find((f) => f.id.startsWith("supply-unpinned-git-"))?.detail ?? ""),
  gitBranchFindings.map((f) => f.title).join("; "),
);

const gitNoRefPkg = pkgFixture('    "widget": "git+https://github.com/acme/widget.git"');
check(
  "unpinned git: no ref flagged",
  has(scanFiles([["package.json", gitNoRefPkg]], parsePackageJson(gitNoRefPkg, "package.json")), "unpinned-git"),
);

const gitTagPkg = pkgFixture('    "widget": "git+https://github.com/acme/widget.git#v1.2.3"');
check(
  "unpinned git: tag ref flagged (tags move too)",
  has(scanFiles([["package.json", gitTagPkg]], parsePackageJson(gitTagPkg, "package.json")), "unpinned-git"),
);

const gitShaPkg = pkgFixture(`    "widget": "git+https://github.com/acme/widget.git#${FAKE_SHA}"`);
check(
  "unpinned git: full 40-char SHA is clean",
  scanFiles([["package.json", gitShaPkg]], parsePackageJson(gitShaPkg, "package.json")).length === 0,
);

const gitShorthandPkg = pkgFixture('    "widget": "github:acme/widget#main"');
check(
  "unpinned git: github shorthand branch flagged",
  has(scanFiles([["package.json", gitShorthandPkg]], parsePackageJson(gitShorthandPkg, "package.json")), "unpinned-git"),
);

const gitShorthandShaPkg = pkgFixture(`    "widget": "github:acme/widget#${FAKE_SHA}"`);
check(
  "unpinned git: github shorthand SHA is clean",
  scanFiles([["package.json", gitShorthandShaPkg]], parsePackageJson(gitShorthandShaPkg, "package.json")).length === 0,
);

// ---------------------------------------------------------------------------
// 4. Lockfile drift
// ---------------------------------------------------------------------------

const driftManifest = [
  "{",
  '  "name": "fixture",',
  '  "dependencies": {',
  '    "lodash": "^4.17.21",',
  '    "chalk": "^5.3.0"',
  "  },",
  '  "devDependencies": {',
  '    "vitest": "^3.0.0"',
  "  }",
  "}",
].join("\n");
const driftLock = [
  "{",
  '  "name": "fixture",',
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "": {',
  '      "name": "fixture",',
  '      "dependencies": { "lodash": "^4.17.21", "chalk": "^5.3.0" },',
  '      "devDependencies": { "vitest": "^3.0.0" }',
  "    },",
  '    "node_modules/lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
const driftFindings = scanFiles(
  [
    ["package.json", driftManifest],
    ["package-lock.json", driftLock],
  ],
  [...parsePackageJson(driftManifest, "package.json"), ...parsePackageLock(driftLock, "package-lock.json")],
);
check(
  "drift: deps missing from the lockfile flagged (chalk and vitest)",
  has(driftFindings, "drift-missing") && driftFindings.filter((f) => f.id.startsWith("supply-drift-missing-")).length === 2,
  driftFindings.map((f) => f.title).join("; "),
);
check(
  "drift: missing findings point at the manifest line",
  driftFindings.filter((f) => f.id.startsWith("supply-drift-missing-")).every((f) => f.file === "package.json" && f.line !== undefined),
  driftFindings.map((f) => `${f.file}@${f.line}`).join("; "),
);

const mismatchManifest = pkgFixture('    "lodash": "^4.17.21"');
const mismatchLock = [
  "{",
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "node_modules/lodash": {',
  '      "version": "3.10.1",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-3.10.1.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
const mismatchFindings = scanFiles(
  [
    ["package.json", mismatchManifest],
    ["package-lock.json", mismatchLock],
  ],
  [...parsePackageJson(mismatchManifest, "package.json"), ...parsePackageLock(mismatchLock, "package-lock.json")],
);
check(
  "drift: locked version outside the declared range flagged",
  has(mismatchFindings, "drift-mismatch") && mismatchFindings.length === 1 && mismatchFindings[0].severity === "medium",
  mismatchFindings.map((f) => f.title).join("; "),
);

const cleanManifest = pkgFixture('    "lodash": "^4.17.21"');
const cleanLock = [
  "{",
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "node_modules/lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
check(
  "drift: matching lockfile is clean",
  scanFiles(
    [
      ["package.json", cleanManifest],
      ["package-lock.json", cleanLock],
    ],
    [...parsePackageJson(cleanManifest, "package.json"), ...parsePackageLock(cleanLock, "package-lock.json")],
  ).length === 0,
);

const zeroMajorManifest = pkgFixture('    "three": "^0.180.0"');
const zeroMajorLock = [
  "{",
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "node_modules/three": {',
  '      "version": "0.181.0",',
  '      "resolved": "https://registry.npmjs.org/three/-/three-0.181.0.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
check(
  "drift: caret on a 0.x range does not allow the next minor",
  has(
    scanFiles(
      [
        ["package.json", zeroMajorManifest],
        ["package-lock.json", zeroMajorLock],
      ],
      [...parsePackageJson(zeroMajorManifest, "package.json"), ...parsePackageLock(zeroMajorLock, "package-lock.json")],
    ),
    "drift-mismatch",
  ),
);

const wildcardManifest = pkgFixture('    "lodash": "*"');
check(
  "drift: star range cannot be judged and is clean",
  scanFiles(
    [
      ["package.json", wildcardManifest],
      ["package-lock.json", cleanLock],
    ],
    [...parsePackageJson(wildcardManifest, "package.json"), ...parsePackageLock(cleanLock, "package-lock.json")],
  ).length === 0,
);

check("drift: manifest with no lockfile is clean", scanFiles([["package.json", cleanManifest]], parsePackageJson(cleanManifest, "package.json")).length === 0);

// ---------------------------------------------------------------------------
// 5. Missing integrity hashes
// ---------------------------------------------------------------------------

const integrityLock = [
  "{",
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "node_modules/lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    },",
  '    "node_modules/chalk": {',
  '      "version": "5.3.0",',
  '      "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz"',
  "    },",
  '    "node_modules/debug": {',
  '      "version": "4.3.4",',
  '      "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz"',
  "    },",
  '    "node_modules/local": {',
  '      "version": "1.0.0",',
  '      "resolved": "file:../local"',
  "    }",
  "  }",
  "}",
].join("\n");
const integrityManifest = pkgFixture('    "lodash": "^4.17.21",\n    "chalk": "^5.3.0"');
const integrityFindings = scanFiles(
  [
    ["package.json", integrityManifest],
    ["package-lock.json", integrityLock],
  ],
  [...parsePackageJson(integrityManifest, "package.json"), ...parsePackageLock(integrityLock, "package-lock.json")],
);
check(
  "integrity: one finding per lockfile naming the count",
  has(integrityFindings, "missing-integrity") &&
    integrityFindings.filter((f) => f.id.startsWith("supply-missing-integrity-")).length === 1 &&
    integrityFindings[0].severity === "medium" &&
    /2/.test(integrityFindings[0].detail) &&
    /chalk/.test(integrityFindings[0].detail) &&
    /debug/.test(integrityFindings[0].detail),
  integrityFindings.map((f) => `${f.title} - ${f.detail}`).join("; "),
);

const integrityCleanLock = [
  "{",
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "node_modules/lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
check(
  "integrity: lockfile with hashes everywhere is clean",
  scanFiles(
    [
      ["package.json", cleanManifest],
      ["package-lock.json", integrityCleanLock],
    ],
    [...parsePackageJson(cleanManifest, "package.json"), ...parsePackageLock(integrityCleanLock, "package-lock.json")],
  ).length === 0,
);

const v1Lock = [
  "{",
  '  "lockfileVersion": 1,',
  '  "dependencies": {',
  '    "lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"',
  "    }",
  "  }",
  "}",
].join("\n");
check(
  "integrity: lockfile v1 shape is covered",
  has(
    scanFiles(
      [
        ["package.json", cleanManifest],
        ["package-lock.json", v1Lock],
      ],
      [...parsePackageJson(cleanManifest, "package.json"), ...parsePackageLock(v1Lock, "package-lock.json")],
    ),
    "missing-integrity",
  ),
);

// ---------------------------------------------------------------------------
// 6. Submodules
// ---------------------------------------------------------------------------

const gitmodules = [
  '[submodule "vendor/lib"]',
  "	path = vendor/lib",
  "	url = http://github.com/example/lib.git",
  '[submodule "vendor/other"]',
  "	path = vendor/other",
  "	url = https://codeberg.org/example/other.git",
  '[submodule "vendor/broken"]',
  "	path = vendor/broken",
  '[submodule "vendor/good"]',
  "	path = vendor/good",
  "	url = https://github.com/example/good.git",
  '[submodule "vendor/ssh"]',
  "	path = vendor/ssh",
  "	url = git@github.com:example/ssh.git",
  "",
].join("\n");
const submoduleFindings = scanFiles([[".gitmodules", gitmodules]]);
check(
  "submodule: http URL flagged medium",
  submoduleFindings.filter((f) => f.id.endsWith("-http")).length === 1 &&
    submoduleFindings.find((f) => f.id.endsWith("-http"))?.severity === "medium" &&
    submoduleFindings.find((f) => f.id.endsWith("-http"))?.line === 3,
  submoduleFindings.map((f) => `${f.title}@${f.line}`).join("; "),
);
check(
  "submodule: unknown host flagged low",
  submoduleFindings.filter((f) => f.id.endsWith("-host")).length === 1 &&
    submoduleFindings.find((f) => f.id.endsWith("-host"))?.severity === "low" &&
    /codeberg\.org/.test(submoduleFindings.find((f) => f.id.endsWith("-host"))?.detail ?? ""),
  submoduleFindings.map((f) => f.title).join("; "),
);
check(
  "submodule: entry with no URL flagged low",
  submoduleFindings.filter((f) => f.id.endsWith("-nourl")).length === 1 &&
    submoduleFindings.find((f) => f.id.endsWith("-nourl"))?.severity === "low",
  submoduleFindings.map((f) => f.title).join("; "),
);
check(
  "submodule: https github and ssh github are clean",
  submoduleFindings.length === 3,
  submoduleFindings.map((f) => f.title).join("; "),
);

const gitProtocolModules = [
  '[submodule "vendor/lib"]',
  "	path = vendor/lib",
  "	url = git://github.com/example/lib.git",
  "",
].join("\n");
check(
  "submodule: git protocol URL flagged like http",
  scanFiles([[".gitmodules", gitProtocolModules]]).filter((f) => f.id.endsWith("-http")).length === 1,
);

const relativeModules = [
  '[submodule "vendor/shared"]',
  "	path = vendor/shared",
  "	url = ../libs/shared.git",
  "",
].join("\n");
check("submodule: relative URL is clean", scanFiles([[".gitmodules", relativeModules]]).length === 0);

// ---------------------------------------------------------------------------
// 7. depdrift rules: install-script on a newly added package, and
// non-default-registry
// ---------------------------------------------------------------------------

function lockWith(entries: string): string {
  return ["{", '  "lockfileVersion": 3,', '  "packages": {', entries, "  }", "}"].join("\n");
}
const hash = `"integrity": "sha512-${"a".repeat(20)}"`;
const prevDriftLock = lockWith(
  [
    '    "node_modules/lodash": {',
    '      "version": "4.17.21",',
    '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
    `      ${hash}`,
    "    }",
  ].join("\n"),
);
const newDriftLock = lockWith(
  [
    '    "node_modules/lodash": {',
    '      "version": "4.17.21",',
    '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
    `      ${hash}`,
    "    },",
    '    "node_modules/evil-pkg": {',
    '      "version": "1.0.0",',
    '      "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz",',
    `      ${hash},`,
    '      "hasInstallScript": true',
    "    }",
  ].join("\n"),
);
const installScriptFindings = scanFiles(
  [["package-lock.json", newDriftLock]],
  parsePackageLock(newDriftLock, "package-lock.json"),
  prevDriftLock,
);
check(
  "install-script: newly added package with an install script flagged",
  has(installScriptFindings, "install-script") &&
    installScriptFindings.length === 1 &&
    installScriptFindings[0].severity === "high" &&
    installScriptFindings[0].file === "package-lock.json" &&
    installScriptFindings[0].line === 9 &&
    /evil-pkg/.test(installScriptFindings[0].detail),
  installScriptFindings.map((f) => `${f.title}@${f.line}`).join("; "),
);

const establishedLock = lockWith(
  [
    '    "node_modules/evil-pkg": {',
    '      "version": "1.0.0",',
    '      "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz",',
    `      ${hash},`,
    '      "hasInstallScript": true',
    "    }",
  ].join("\n"),
);
check(
  "install-script: package already in the previous lockfile is clean",
  scanFiles([["package-lock.json", newDriftLock]], parsePackageLock(newDriftLock, "package-lock.json"), establishedLock).length === 0,
);

const bumpedLock = lockWith(
  [
    '    "node_modules/evil-pkg": {',
    '      "version": "2.0.0",',
    '      "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-2.0.0.tgz",',
    `      ${hash},`,
    '      "hasInstallScript": true',
    "    }",
  ].join("\n"),
);
check(
  "install-script: version bump of an established package is clean (not new)",
  scanFiles([["package-lock.json", bumpedLock]], parsePackageLock(bumpedLock, "package-lock.json"), establishedLock).length === 0,
);

const plainNewLock = lockWith(
  [
    '    "node_modules/lodash": {',
    '      "version": "4.17.21",',
    '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
    `      ${hash}`,
    "    },",
    '    "node_modules/plain-pkg": {',
    '      "version": "1.0.0",',
    '      "resolved": "https://registry.npmjs.org/plain-pkg/-/plain-pkg-1.0.0.tgz",',
    `      ${hash}`,
    "    }",
  ].join("\n"),
);
check(
  "install-script: newly added package without an install script is clean",
  scanFiles([["package-lock.json", plainNewLock]], parsePackageLock(plainNewLock, "package-lock.json"), prevDriftLock).length === 0,
);

check(
  "install-script: no previous lockfile means the rule is skipped",
  scanFiles([["package-lock.json", newDriftLock]], parsePackageLock(newDriftLock, "package-lock.json")).length === 0,
);

check(
  "install-script: unparseable previous lockfile means the rule is skipped",
  scanFiles([["package-lock.json", newDriftLock]], parsePackageLock(newDriftLock, "package-lock.json"), "not json").length === 0,
);

const v1PrevLock = [
  "{",
  '  "lockfileVersion": 1,',
  '  "dependencies": {',
  '    "lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
const v1NewLock = [
  "{",
  '  "lockfileVersion": 1,',
  '  "dependencies": {',
  '    "lodash": {',
  '      "version": "4.17.21",',
  '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    },",
  '    "evil-pkg": {',
  '      "version": "1.0.0",',
  '      "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz",',
  `      "integrity": "sha512-${"a".repeat(20)}"`,
  "    }",
  "  }",
  "}",
].join("\n");
check(
  "install-script: lockfile v1 has no install-script field, so the rule cannot run",
  scanFiles([["package-lock.json", v1NewLock]], parsePackageLock(v1NewLock, "package-lock.json"), v1PrevLock).length === 0,
);

const privateRegistryLock = lockWith(
  [
    '    "node_modules/lodash": {',
    '      "version": "4.17.21",',
    '      "resolved": "https://private.example.com/lodash/-/lodash-4.17.21.tgz",',
    `      ${hash}`,
    "    },",
    '    "node_modules/chalk": {',
    '      "version": "5.3.0",',
    '      "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz",',
    `      ${hash}`,
    "    }",
  ].join("\n"),
);
const registryFindings = scanFiles(
  [["package-lock.json", privateRegistryLock]],
  parsePackageLock(privateRegistryLock, "package-lock.json"),
);
check(
  "non-default-registry: package resolved from a private host flagged",
  has(registryFindings, "non-default-registry") &&
    registryFindings.length === 1 &&
    registryFindings[0].severity === "medium" &&
    /private\.example\.com/.test(registryFindings[0].detail) &&
    /lodash/.test(registryFindings[0].detail),
  registryFindings.map((f) => `${f.title} - ${f.detail}`).join("; "),
);

const yarnRegistryLock = lockWith(
  [
    '    "node_modules/lodash": {',
    '      "version": "4.17.21",',
    '      "resolved": "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz",',
    `      ${hash}`,
    "    }",
  ].join("\n"),
);
check(
  "non-default-registry: registry.yarnpkg.com is a default registry and is clean",
  scanFiles([["package-lock.json", yarnRegistryLock]], parsePackageLock(yarnRegistryLock, "package-lock.json")).length === 0,
);

const twoHostLock = lockWith(
  [
    '    "node_modules/lodash": {',
    '      "version": "4.17.21",',
    '      "resolved": "https://private.example.com/lodash/-/lodash-4.17.21.tgz",',
    `      ${hash}`,
    "    },",
    '    "node_modules/chalk": {',
    '      "version": "5.3.0",',
    '      "resolved": "https://mirror.example.org/chalk/-/chalk-5.3.0.tgz",',
    `      ${hash}`,
    "    },",
    '    "node_modules/local": {',
    '      "version": "1.0.0",',
    '      "resolved": "file:../local"',
    "    }",
  ].join("\n"),
);
const twoHostFindings = scanFiles([["package-lock.json", twoHostLock]], parsePackageLock(twoHostLock, "package-lock.json"));
check(
  "non-default-registry: one finding per offending host, file URLs skipped",
  twoHostFindings.filter((f) => f.id.startsWith("supply-non-default-registry-")).length === 2,
  twoHostFindings.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// 8. Other
// ---------------------------------------------------------------------------

check("other: empty input has no findings", scanSupplyRisks(new Map(), []).length === 0);
check("other: non-manifest file has no findings", scanFiles([["app.js", "const x = 1;"]]).length === 0);

const allHits = [...typoFindings, ...pypiTypoFindings, ...confusionFindings, ...gitBranchFindings, ...mismatchFindings, ...integrityFindings, ...submoduleFindings, ...installScriptFindings, ...registryFindings, ...twoHostFindings];
check(
  "other: no em dash in any finding copy",
  allHits.length > 0 && allHits.every((f) => !/\u2014/.test(f.title + f.detail + f.fix)),
  allHits.map((f) => f.title).join("; "),
);

// ---------------------------------------------------------------------------
// Self-scan: this detector must stay quiet on GitSecure's own manifests,
// on its own source, and on this test file.
// ---------------------------------------------------------------------------

const ownPkg = readFileSync(fileURLToPath(new URL("../package.json", import.meta.url)), "utf8");
const ownLock = readFileSync(fileURLToPath(new URL("../package-lock.json", import.meta.url)), "utf8");
const ownFindings = scanFiles(
  [
    ["package.json", ownPkg],
    ["package-lock.json", ownLock],
  ],
  [...parsePackageJson(ownPkg, "package.json"), ...parsePackageLock(ownLock, "package-lock.json")],
);
check("self-scan: GitSecure's own manifests are clean", ownFindings.length === 0, ownFindings.map((f) => `${f.title} (${f.file})`).join("; "));

const selfSource = readFileSync(fileURLToPath(new URL("../src/lib/supply-risks.ts", import.meta.url)), "utf8");
check("self-scan: supply-risks source produces no findings on itself", scanFiles([["src/lib/supply-risks.ts", selfSource]]).length === 0);
check("self-scan: supply-risks source has no em dash", !/\u2014/.test(selfSource));

const selfTest = readFileSync(fileURLToPath(new URL(import.meta.url)), "utf8");
check("self-scan: this test file has no em dash", !/\u2014/.test(selfTest));
const selfSecrets = scanTextForSecrets({ path: "scripts/test-phase22-supply.ts", content: selfTest, commit: "HEAD" });
check("self-scan: this test file holds no literal secret-pattern value", selfSecrets.length === 0, selfSecrets.map((f) => `${f.title}@${f.line}`).join("; "));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
