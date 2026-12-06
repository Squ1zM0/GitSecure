// Lockfile drift beyond npm (Phase 23): pnpm-lock.yaml, yarn.lock,
// Cargo.lock, Gemfile.lock, composer.lock, and poetry.lock, each
// paired with its manifest in the same directory. Fixture driven,
// no network. Run: npx tsx scripts/test-phase23-drift.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanSupplyRisks } from "../src/lib/supply-risks";
import { scanTextForSecrets } from "../src/lib/secrets";
import type { PostureIssue } from "../src/lib/types";

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

function scanFiles(entries: [string, string][]): PostureIssue[] {
  return scanSupplyRisks(new Map(entries), []);
}

const has = (list: PostureIssue[], id: string): boolean =>
  list.some((f) => f.id.startsWith(`supply-${id}-`));
const driftOnly = (list: PostureIssue[]): PostureIssue[] =>
  list.filter((f) => f.id.startsWith("supply-drift-"));
const titles = (list: PostureIssue[]): string => list.map((f) => f.title).join("; ");

function pkgFixture(deps: string): string {
  return ["{", '  "name": "fixture",', '  "dependencies": {', deps, "  }", "}"].join("\n");
}

// ---------------------------------------------------------------------------
// 1. pnpm-lock.yaml
// ---------------------------------------------------------------------------

const pnpmManifest = pkgFixture('    "lodash": "^4.17.21",\n    "chalk": "^5.3.0"');
const pnpmLock = [
  "lockfileVersion: '9.0'",
  "",
  "settings:",
  "  autoInstallPeers: true",
  "",
  "importers:",
  "  .:",
  "    dependencies:",
  "      lodash:",
  "        specifier: ^4.17.21",
  "        version: 4.17.20",
  "      chalk:",
  "        specifier: ^5.3.0",
  "        version: 5.3.0",
  "",
  "packages:",
  "  lodash@4.17.20:",
  "    resolution: {integrity: sha512-abc}",
  "  chalk@5.3.0:",
  "    resolution: {integrity: sha512-def}",
  "",
  "snapshots:",
  "  lodash@4.17.20: {}",
  "  chalk@5.3.0: {}",
  "",
].join("\n");
const pnpmFindings = driftOnly(scanFiles([["package.json", pnpmManifest], ["pnpm-lock.yaml", pnpmLock]]));
check(
  "pnpm: locked version outside the declared range flagged",
  pnpmFindings.filter((f) => f.id.startsWith("supply-drift-mismatch-")).length === 1 &&
    pnpmFindings[0].severity === "medium" &&
    /pnpm-lock\.yaml/.test(pnpmFindings[0].detail) &&
    /4\.17\.20/.test(pnpmFindings[0].detail),
  titles(pnpmFindings),
);

const pnpmCleanLock = pnpmLock.replaceAll("4.17.20", "4.17.21");
check(
  "pnpm: matching lockfile is clean",
  scanFiles([["package.json", pnpmManifest], ["pnpm-lock.yaml", pnpmCleanLock]]).length === 0,
);

const pnpmMissingLock = [
  "lockfileVersion: '9.0'",
  "",
  "packages:",
  "  lodash@4.17.21:",
  "    resolution: {integrity: sha512-abc}",
  "",
].join("\n");
const pnpmMissingFindings = driftOnly(scanFiles([["package.json", pnpmManifest], ["pnpm-lock.yaml", pnpmMissingLock]]));
check(
  "pnpm: dep missing from the lockfile flagged",
  pnpmMissingFindings.filter((f) => f.id.startsWith("supply-drift-missing-")).length === 1 &&
    /chalk/.test(pnpmMissingFindings[0].title),
  titles(pnpmMissingFindings),
);

check(
  "pnpm: garbage without a lockfileVersion marker fails open",
  scanFiles([["package.json", pnpmManifest], ["pnpm-lock.yaml", "this is not a lockfile\n"]]).length === 0,
);

check(
  "pnpm: manifest with no lockfile is clean",
  scanFiles([["package.json", pnpmManifest]]).length === 0,
);

check(
  "pnpm: lockfile with no manifest next to it is clean",
  scanFiles([["pnpm-lock.yaml", pnpmLock]]).length === 0,
);

const pnpmPeerManifest = pkgFixture('    "lodash": "^4.17.21"');
const pnpmPeerLock = [
  "lockfileVersion: '9.0'",
  "",
  "packages:",
  "  lodash@4.17.21(react@19.0.0):",
  "    resolution: {integrity: sha512-abc}",
  "",
].join("\n");
check(
  "pnpm: peer suffixed key yields the plain locked version",
  scanFiles([["package.json", pnpmPeerManifest], ["pnpm-lock.yaml", pnpmPeerLock]]).length === 0,
);

const pnpmScopedManifest = pkgFixture('    "@types/node": "^20.0.0"');
const pnpmScopedLock = [
  "lockfileVersion: '9.0'",
  "",
  "packages:",
  "  /@types/node@20.11.0:",
  "    resolution: {integrity: sha512-abc}",
  "",
].join("\n");
check(
  "pnpm: scoped package with a leading slash key is clean",
  scanFiles([["package.json", pnpmScopedManifest], ["pnpm-lock.yaml", pnpmScopedLock]]).length === 0,
);

const pnpmAliasManifest = pkgFixture('    "my-lodash": "^4.17.21"');
const pnpmAliasLock = [
  "lockfileVersion: '9.0'",
  "",
  "packages:",
  "  my-lodash@npm:lodash@4.17.21:",
  "    resolution: {integrity: sha512-abc}",
  "",
].join("\n");
check(
  "pnpm: aliased entry locks the alias at the aliased version",
  scanFiles([["package.json", pnpmAliasManifest], ["pnpm-lock.yaml", pnpmAliasLock]]).length === 0,
);

// ---------------------------------------------------------------------------
// 2. yarn.lock (v1 and Berry)
// ---------------------------------------------------------------------------

const yarnManifest = pkgFixture('    "lodash": "^4.17.21"');
const yarnLockV1 = [
  "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.",
  "# yarn lockfile v1",
  "",
  "",
  'lodash@^4.17.21:',
  '  version "4.17.20"',
  '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#abc"',
  '  integrity sha512-abc',
  "",
].join("\n");
const yarnFindings = driftOnly(scanFiles([["package.json", yarnManifest], ["yarn.lock", yarnLockV1]]));
check(
  "yarn v1: locked version outside the declared range flagged",
  yarnFindings.filter((f) => f.id.startsWith("supply-drift-mismatch-")).length === 1 &&
    yarnFindings[0].severity === "medium" &&
    /yarn\.lock/.test(yarnFindings[0].detail),
  titles(yarnFindings),
);

const yarnCleanLock = yarnLockV1.replace("4.17.20", "4.17.21");
check(
  "yarn v1: matching lockfile is clean",
  scanFiles([["package.json", yarnManifest], ["yarn.lock", yarnCleanLock]]).length === 0,
);

const yarnMultiLock = [
  "# yarn lockfile v1",
  "",
  '"lodash@^4.17.0", "lodash@^4.17.21":',
  '  version "4.17.21"',
  '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"',
  "",
  'lodash@^3.10.0:',
  '  version "3.10.1"',
  '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-3.10.1.tgz#def"',
  "",
].join("\n");
check(
  "yarn v1: one name resolved twice is clean when any version satisfies the range",
  scanFiles([["package.json", yarnManifest], ["yarn.lock", yarnMultiLock]]).length === 0,
);

const yarnMultiMismatchManifest = pkgFixture('    "lodash": "^4.17.21"');
const yarnMultiMismatchLock = [
  "# yarn lockfile v1",
  "",
  'lodash@^3.10.0:',
  '  version "3.10.1"',
  '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-3.10.1.tgz#def"',
  "",
  'lodash@^2.4.0:',
  '  version "2.4.2"',
  '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-2.4.2.tgz#ghi"',
  "",
].join("\n");
check(
  "yarn v1: one name resolved twice is a mismatch when no version satisfies the range",
  driftOnly(scanFiles([["package.json", yarnMultiMismatchManifest], ["yarn.lock", yarnMultiMismatchLock]])).filter((f) =>
    f.id.startsWith("supply-drift-mismatch-"),
  ).length === 1,
);

const yarnBerryLock = [
  "# This file is generated by running \"yarn install\" inside your project.",
  "# Manual changes might be lost - proceed with caution!",
  "",
  "__metadata:",
  "  version: 6",
  "  cacheKey: 8",
  "",
  '"lodash@npm:^4.17.21":',
  "  version: 4.17.20",
  "  resolution: lodash@npm:4.17.20",
  "  checksum: abc",
  "",
].join("\n");
check(
  "yarn Berry: npm protocol key with an out of range version flagged",
  has(scanFiles([["package.json", yarnManifest], ["yarn.lock", yarnBerryLock]]), "drift-mismatch"),
);

const yarnBerryCleanLock = yarnBerryLock.replace("4.17.20", "4.17.21");
check(
  "yarn Berry: matching lockfile is clean",
  scanFiles([["package.json", yarnManifest], ["yarn.lock", yarnBerryCleanLock]]).length === 0,
);

check(
  "yarn: garbage with no entry header fails open",
  scanFiles([["package.json", yarnManifest], ["yarn.lock", "this is not a lockfile\n"]]).length === 0,
);

check(
  "yarn: manifest with no lockfile is clean",
  scanFiles([["package.json", yarnManifest]]).length === 0,
);

const yarnScopedManifest = pkgFixture('    "@types/node": "^20.0.0"');
const yarnScopedLock = [
  "# yarn lockfile v1",
  "",
  '"@types/node@^20.0.0":',
  '  version "20.11.0"',
  '  resolved "https://registry.yarnpkg.com/@types/node/-/node-20.11.0.tgz#abc"',
  "",
].join("\n");
check(
  "yarn v1: scoped package is clean",
  scanFiles([["package.json", yarnScopedManifest], ["yarn.lock", yarnScopedLock]]).length === 0,
);

// ---------------------------------------------------------------------------
// 3. Cargo.lock
// ---------------------------------------------------------------------------

const cargoManifest = [
  "[package]",
  'name = "fixture"',
  'version = "0.1.0"',
  "",
  "[dependencies]",
  'serde = "^1.0.0"',
  'tokio = "1.2"',
  "",
].join("\n");
const cargoLock = [
  "# This file is automatically @generated by Cargo.",
  "# It is not intended for manual editing.",
  "version = 3",
  "",
  "[[package]]",
  'name = "fixture"',
  'version = "0.1.0"',
  "",
  "[[package]]",
  'name = "serde"',
  'version = "1.0.200"',
  "",
  "[[package]]",
  'name = "tokio"',
  'version = "1.2.0"',
  "",
].join("\n");
check(
  "cargo: matching lockfile is clean",
  scanFiles([["Cargo.toml", cargoManifest], ["Cargo.lock", cargoLock]]).length === 0,
);

const cargoMismatchLock = cargoLock.replace('"1.0.200"', '"0.9.0"');
const cargoMismatchFindings = driftOnly(scanFiles([["Cargo.toml", cargoManifest], ["Cargo.lock", cargoMismatchLock]]));
check(
  "cargo: locked version outside the declared range flagged",
  cargoMismatchFindings.filter((f) => f.id.startsWith("supply-drift-mismatch-")).length === 1 &&
    /serde/.test(cargoMismatchFindings[0].title) &&
    /Cargo\.lock/.test(cargoMismatchFindings[0].detail),
  titles(cargoMismatchFindings),
);

const cargoBareLock = cargoLock.replace('"1.2.0"', '"1.9.0"');
check(
  "cargo: a bare 1.2 means caret, so a locked 1.9.0 is clean",
  scanFiles([["Cargo.toml", cargoManifest], ["Cargo.lock", cargoBareLock]]).length === 0,
);

const cargoBareMismatchLock = cargoLock.replace('"1.2.0"', '"2.0.0"');
check(
  "cargo: a bare 1.2 with a locked 2.0.0 is a mismatch",
  has(scanFiles([["Cargo.toml", cargoManifest], ["Cargo.lock", cargoBareMismatchLock]]), "drift-mismatch"),
);

const cargoTildeManifest = [
  "[dependencies]",
  'serde = "~1.0.0"',
  "",
].join("\n");
const cargoTildeLock = [
  "[[package]]",
  'name = "serde"',
  'version = "1.1.0"',
  "",
].join("\n");
check(
  "cargo: tilde does not allow the next minor",
  has(scanFiles([["Cargo.toml", cargoTildeManifest], ["Cargo.lock", cargoTildeLock]]), "drift-mismatch"),
);

const cargoMissingLock = [
  "[[package]]",
  'name = "serde"',
  'version = "1.0.200"',
  "",
].join("\n");
check(
  "cargo: dep missing from the lockfile flagged",
  driftOnly(scanFiles([["Cargo.toml", cargoManifest], ["Cargo.lock", cargoMissingLock]])).filter((f) =>
    f.id.startsWith("supply-drift-missing-"),
  ).length === 1,
);

check(
  "cargo: garbage without a package block fails open",
  scanFiles([["Cargo.toml", cargoManifest], ["Cargo.lock", "not a lockfile\n"]]).length === 0,
);

check(
  "cargo: manifest with no lockfile is clean",
  scanFiles([["Cargo.toml", cargoManifest]]).length === 0,
);

check(
  "cargo: lockfile with no manifest next to it is clean",
  scanFiles([["Cargo.lock", cargoLock]]).length === 0,
);

const cargoPathManifest = [
  "[dependencies]",
  'my-crate = { path = "../my-crate" }',
  'serde_json = "^1.0.0"',
  "",
].join("\n");
const cargoPathLock = [
  "[[package]]",
  'name = "my-crate"',
  'version = "0.1.0"',
  "",
  "[[package]]",
  'name = "serde-json"',
  'version = "1.0.140"',
  "",
].join("\n");
check(
  "cargo: path dep with no version is clean when locked, and underscore matches dash in the lockfile",
  scanFiles([["Cargo.toml", cargoPathManifest], ["Cargo.lock", cargoPathLock]]).length === 0,
);

// ---------------------------------------------------------------------------
// 4. Gemfile.lock
// ---------------------------------------------------------------------------

const gemManifest = ["source \"https://rubygems.org\"", "", "gem \"rails\", \"~> 7.1.0\"", "gem \"rack\", \"~> 3.0\"", ""].join("\n");
const gemLock = [
  "GEM",
  "  remote: https://rubygems.org/",
  "  specs:",
  "    rack (3.0.9)",
  "    rails (7.1.3)",
  "",
  "PLATFORMS",
  "  ruby",
  "",
  "DEPENDENCIES",
  "  rack (~> 3.0)",
  "  rails (~> 7.1.0)",
  "",
].join("\n");
check(
  "gem: matching lockfile is clean",
  scanFiles([["Gemfile", gemManifest], ["Gemfile.lock", gemLock]]).length === 0,
);

const gemMismatchLock = gemLock.replace("rails (7.1.3)", "rails (7.2.0)");
const gemMismatchFindings = driftOnly(scanFiles([["Gemfile", gemManifest], ["Gemfile.lock", gemMismatchLock]]));
check(
  "gem: pessimistic ~> 7.1.0 does not allow 7.2.0",
  gemMismatchFindings.filter((f) => f.id.startsWith("supply-drift-mismatch-")).length === 1 &&
    /rails/.test(gemMismatchFindings[0].title) &&
    /Gemfile\.lock/.test(gemMismatchFindings[0].detail),
  titles(gemMismatchFindings),
);

const gemTwoPartManifest = ["source \"https://rubygems.org\"", "", "gem \"rails\", \"~> 7.1\"", ""].join("\n");
const gemTwoPartLock = gemLock.replace("rails (7.1.3)", "rails (7.9.0)");
check(
  "gem: pessimistic ~> 7.1 allows a locked 7.9.0 (below the next major)",
  scanFiles([["Gemfile", gemTwoPartManifest], ["Gemfile.lock", gemTwoPartLock]]).length === 0,
);

const gemTwoPartMismatchLock = gemLock.replace("rails (7.1.3)", "rails (8.0.0)");
check(
  "gem: pessimistic ~> 7.1 does not allow 8.0.0",
  has(scanFiles([["Gemfile", gemTwoPartManifest], ["Gemfile.lock", gemTwoPartMismatchLock]]), "drift-mismatch"),
);

const gemZeroManifest = ["source \"https://rubygems.org\"", "", "gem \"rack\", \"~> 0.2\"", ""].join("\n");
const gemZeroLock = [
  "GEM",
  "  remote: https://rubygems.org/",
  "  specs:",
  "    rack (0.9.0)",
  "",
].join("\n");
check(
  "gem: pessimistic ~> 0.2 allows a locked 0.9.0 (below 1.0.0)",
  scanFiles([["Gemfile", gemZeroManifest], ["Gemfile.lock", gemZeroLock]]).length === 0,
);

const gemMissingLock = [
  "GEM",
  "  remote: https://rubygems.org/",
  "  specs:",
  "    rails (7.1.3)",
  "",
].join("\n");
check(
  "gem: dep missing from the lockfile flagged",
  driftOnly(scanFiles([["Gemfile", gemManifest], ["Gemfile.lock", gemMissingLock]])).filter((f) =>
    f.id.startsWith("supply-drift-missing-"),
  ).length === 1,
);

check(
  "gem: garbage without a specs section fails open",
  scanFiles([["Gemfile", gemManifest], ["Gemfile.lock", "not a lockfile\n"]]).length === 0,
);

check(
  "gem: manifest with no lockfile is clean",
  scanFiles([["Gemfile", gemManifest]]).length === 0,
);

const gemNoVersionManifest = ["source \"https://rubygems.org\"", "", "gem \"rails\"", ""].join("\n");
check(
  "gem: gem with no version is clean when it is locked",
  scanFiles([["Gemfile", gemNoVersionManifest], ["Gemfile.lock", gemLock]]).length === 0,
);

// ---------------------------------------------------------------------------
// 5. composer.lock
// ---------------------------------------------------------------------------

const composerManifest = [
  "{",
  '  "require": {',
  '    "php": "^8.1",',
  '    "laravel/framework": "^11.0"',
  "  },",
  '  "require-dev": {',
  '    "phpunit/phpunit": "~10.5"',
  "  }",
  "}",
].join("\n");
const composerLock = [
  "{",
  '  "packages": [',
  "    {",
  '      "name": "laravel/framework",',
  '      "version": "v11.9.0"',
  "    }",
  "  ],",
  '  "packages-dev": [',
  "    {",
  '      "name": "phpunit/phpunit",',
  '      "version": "10.5.20"',
  "    }",
  "  ]",
  "}",
].join("\n");
check(
  "composer: matching lockfile is clean, and the php platform dep is skipped",
  scanFiles([["composer.json", composerManifest], ["composer.lock", composerLock]]).length === 0,
);

const composerMismatchLock = composerLock.replace('"v11.9.0"', '"v12.0.0"');
const composerMismatchFindings = driftOnly(
  scanFiles([["composer.json", composerManifest], ["composer.lock", composerMismatchLock]]),
);
check(
  "composer: locked version outside the declared range flagged",
  composerMismatchFindings.filter((f) => f.id.startsWith("supply-drift-mismatch-")).length === 1 &&
    /laravel\/framework/.test(composerMismatchFindings[0].title) &&
    /composer\.lock/.test(composerMismatchFindings[0].detail),
  titles(composerMismatchFindings),
);

const composerTildeManifest = [
  "{",
  '  "require": {',
  '    "laravel/framework": "~11.2"',
  "  }",
  "}",
].join("\n");
const composerTildeLock = composerLock;
check(
  "composer: tilde ~11.2 allows a locked 11.9.0 (below the next major)",
  scanFiles([["composer.json", composerTildeManifest], ["composer.lock", composerTildeLock]]).length === 0,
);

const composerTildeMismatchLock = composerLock.replace('"v11.9.0"', '"v12.0.0"');
check(
  "composer: tilde ~11.2 does not allow 12.0.0",
  has(scanFiles([["composer.json", composerTildeManifest], ["composer.lock", composerTildeMismatchLock]]), "drift-mismatch"),
);

const composerTildePatchManifest = [
  "{",
  '  "require": {',
  '    "laravel/framework": "~11.2.3"',
  "  }",
  "}",
].join("\n");
const composerTildePatchLock = composerLock.replace('"v11.9.0"', '"v11.3.0"');
check(
  "composer: tilde ~11.2.3 does not allow 11.3.0",
  has(scanFiles([["composer.json", composerTildePatchManifest], ["composer.lock", composerTildePatchLock]]), "drift-mismatch"),
);

const composerMissingLock = [
  "{",
  '  "packages": [],',
  '  "packages-dev": [',
  "    {",
  '      "name": "phpunit/phpunit",',
  '      "version": "10.5.20"',
  "    }",
  "  ]",
  "}",
].join("\n");
check(
  "composer: dep missing from the lockfile flagged",
  driftOnly(scanFiles([["composer.json", composerManifest], ["composer.lock", composerMissingLock]])).filter((f) =>
    f.id.startsWith("supply-drift-missing-"),
  ).length === 1,
);

check(
  "composer: invalid JSON lockfile fails open",
  scanFiles([["composer.json", composerManifest], ["composer.lock", "{ not json"]]).length === 0,
);

check(
  "composer: manifest with no lockfile is clean",
  scanFiles([["composer.json", composerManifest]]).length === 0,
);

// ---------------------------------------------------------------------------
// 6. poetry.lock
// ---------------------------------------------------------------------------

const poetryManifest = [
  "[tool.poetry]",
  'name = "fixture"',
  'version = "0.1.0"',
  "",
  "[tool.poetry.dependencies]",
  'python = "^3.11"',
  'django = "^5.0"',
  'requests = "~2.32.0"',
  "",
  "[tool.poetry.group.dev.dependencies]",
  'pytest = "^8.0.0"',
  "",
].join("\n");
const poetryLock = [
  "[[package]]",
  'name = "django"',
  'version = "5.2.17"',
  "",
  "[[package]]",
  'name = "requests"',
  'version = "2.32.3"',
  "",
  "[[package]]",
  'name = "pytest"',
  'version = "8.3.4"',
  "",
].join("\n");
check(
  "poetry: matching lockfile is clean, and the python entry is skipped",
  scanFiles([["pyproject.toml", poetryManifest], ["poetry.lock", poetryLock]]).length === 0,
);

const poetryMismatchLock = poetryLock.replace('"5.2.17"', '"4.2.0"');
const poetryMismatchFindings = driftOnly(
  scanFiles([["pyproject.toml", poetryManifest], ["poetry.lock", poetryMismatchLock]]),
);
check(
  "poetry: locked version outside the declared range flagged",
  poetryMismatchFindings.filter((f) => f.id.startsWith("supply-drift-mismatch-")).length === 1 &&
    /django/.test(poetryMismatchFindings[0].title) &&
    /poetry\.lock/.test(poetryMismatchFindings[0].detail),
  titles(poetryMismatchFindings),
);

const poetryExactManifest = [
  "[tool.poetry.dependencies]",
  'python = "^3.11"',
  'django = "==5.2.17"',
  "",
].join("\n");
check(
  "poetry: exact == pin is clean at the pinned version",
  scanFiles([["pyproject.toml", poetryExactManifest], ["poetry.lock", poetryLock]]).length === 0,
);

const poetryExactMismatchLock = poetryLock.replace('"5.2.17"', '"5.2.18"');
check(
  "poetry: exact == pin flags a different locked version",
  has(scanFiles([["pyproject.toml", poetryExactManifest], ["poetry.lock", poetryExactMismatchLock]]), "drift-mismatch"),
);

const poetryTildeMismatchLock = poetryLock.replace('"2.32.3"', '"2.33.0"');
check(
  "poetry: tilde ~2.32.0 does not allow 2.33.0",
  has(scanFiles([["pyproject.toml", poetryManifest], ["poetry.lock", poetryTildeMismatchLock]]), "drift-mismatch"),
);

const poetryMissingLock = [
  "[[package]]",
  'name = "django"',
  'version = "5.2.17"',
  "",
].join("\n");
const poetryMissingFindings = driftOnly(
  scanFiles([["pyproject.toml", poetryManifest], ["poetry.lock", poetryMissingLock]]),
);
check(
  "poetry: deps missing from the lockfile flagged (requests and pytest)",
  poetryMissingFindings.filter((f) => f.id.startsWith("supply-drift-missing-")).length === 2,
  titles(poetryMissingFindings),
);

check(
  "poetry: garbage without a package block fails open",
  scanFiles([["pyproject.toml", poetryManifest], ["poetry.lock", "not a lockfile\n"]]).length === 0,
);

check(
  "poetry: manifest with no lockfile is clean",
  scanFiles([["pyproject.toml", poetryManifest]]).length === 0,
);

const poetryCaseManifest = [
  "[tool.poetry.dependencies]",
  'python = "^3.11"',
  'Django = "^5.0"',
  "",
].join("\n");
check(
  "poetry: Django in the manifest matches django in the lockfile",
  scanFiles([["pyproject.toml", poetryCaseManifest], ["poetry.lock", poetryLock]]).length === 0,
);

// ---------------------------------------------------------------------------
// 7. npm regression: package-lock.json behavior is unchanged
// ---------------------------------------------------------------------------

const npmManifest = pkgFixture('    "lodash": "^4.17.21"');
const npmLock = [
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
const npmFindings = scanFiles([
  ["package.json", npmManifest],
  ["package-lock.json", npmLock],
]);
check(
  "npm regression: mismatch finding keeps the original id, title, detail, and severity",
  npmFindings.length === 1 &&
    npmFindings[0].id === "supply-drift-mismatch-package-json-lodash" &&
    npmFindings[0].title === "Locked version of lodash does not match its declared range" &&
    npmFindings[0].detail ===
      "lodash is declared as ^4.17.21 in package.json but locked at 3.10.1 in package-lock.json, which does not satisfy the range." &&
    npmFindings[0].fix === "Regenerate the lockfile so the locked version of lodash matches its declared range." &&
    npmFindings[0].severity === "medium" &&
    npmFindings[0].category === "supply" &&
    npmFindings[0].file === "package.json" &&
    npmFindings[0].line === 4,
  npmFindings.map((f) => `${f.id} - ${f.detail}`).join("; "),
);

const npmCleanLock = npmLock.replace("3.10.1", "4.17.21");
check(
  "npm regression: matching lockfile is clean",
  scanFiles([
    ["package.json", npmManifest],
    ["package-lock.json", npmCleanLock],
  ]).length === 0,
);

// ---------------------------------------------------------------------------
// 8. Cross format: two lockfiles, dir scoping, id separation
// ---------------------------------------------------------------------------

const bothManifest = pkgFixture('    "lodash": "^4.17.21"');
const pnpmOnlyChalkLock = [
  "lockfileVersion: '9.0'",
  "",
  "packages:",
  "  chalk@5.3.0:",
  "    resolution: {integrity: sha512-def}",
  "",
].join("\n");
const bothFindings = driftOnly(
  scanFiles([
    ["package.json", bothManifest],
    ["package-lock.json", npmCleanLock],
    ["pnpm-lock.yaml", pnpmOnlyChalkLock],
  ]),
);
check(
  "cross format: clean in package-lock but missing from pnpm-lock yields only the pnpm finding, with the lockfile in the id",
  bothFindings.length === 1 &&
    bothFindings[0].id === "supply-drift-missing-package-json-pnpm-lock-yaml-lodash" &&
    /pnpm-lock\.yaml/.test(bothFindings[0].detail),
  bothFindings.map((f) => `${f.id} - ${f.detail}`).join("; "),
);

const nestedManifest = pkgFixture('    "lodash": "^4.17.21"');
const nestedLock = [
  "lockfileVersion: '9.0'",
  "",
  "packages:",
  "  lodash@4.17.20:",
  "    resolution: {integrity: sha512-abc}",
  "",
].join("\n");
check(
  "dir scoping: a lockfile next to a nested manifest is checked",
  has(
    scanFiles([
      ["apps/web/package.json", nestedManifest],
      ["apps/web/pnpm-lock.yaml", nestedLock],
    ]),
    "drift-mismatch",
  ),
);

check(
  "dir scoping: a lockfile only at the root does not check a nested manifest",
  scanFiles([
    ["apps/web/package.json", nestedManifest],
    ["pnpm-lock.yaml", nestedLock],
  ]).length === 0,
);

const allHits = [
  ...pnpmFindings,
  ...yarnFindings,
  ...cargoMismatchFindings,
  ...gemMismatchFindings,
  ...composerMismatchFindings,
  ...poetryMismatchFindings,
  ...poetryMissingFindings,
  ...npmFindings,
  ...bothFindings,
];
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
const ownFindings = scanFiles([
  ["package.json", ownPkg],
  ["package-lock.json", ownLock],
]);
check("self-scan: GitSecure's own manifests are clean", ownFindings.length === 0, ownFindings.map((f) => `${f.title} (${f.file})`).join("; "));

// The committed tier2 fixtures are deliberately slim lockfiles (the
// full vulnerable versions live in the generated fixtures for the
// OSV tests), so their manifests must declare only what the slim
// lockfiles lock. If a manifest line is added back without its
// lock entry, the live self-scan drops below 100/A.
const tier2Dir = "../tests/fixtures/fake-repo-tier2/";
const tier2Gem = scanFiles([
  [tier2Dir + "Gemfile", readFileSync(fileURLToPath(new URL(tier2Dir + "Gemfile", import.meta.url)), "utf8")],
  [tier2Dir + "Gemfile.lock", readFileSync(fileURLToPath(new URL(tier2Dir + "Gemfile.lock", import.meta.url)), "utf8")],
]);
check("self-scan: committed tier2 Gemfile matches its lockfile", tier2Gem.length === 0, tier2Gem.map((f) => f.title).join("; "));
const tier2Composer = scanFiles([
  [tier2Dir + "composer.json", readFileSync(fileURLToPath(new URL(tier2Dir + "composer.json", import.meta.url)), "utf8")],
  [tier2Dir + "composer.lock", readFileSync(fileURLToPath(new URL(tier2Dir + "composer.lock", import.meta.url)), "utf8")],
]);
check("self-scan: committed tier2 composer.json matches its lockfile", tier2Composer.length === 0, tier2Composer.map((f) => f.title).join("; "));

const selfSource = readFileSync(fileURLToPath(new URL("../src/lib/supply-risks.ts", import.meta.url)), "utf8");
check("self-scan: supply-risks source produces no findings on itself", scanFiles([["src/lib/supply-risks.ts", selfSource]]).length === 0);
check("self-scan: supply-risks source has no em dash", !/\u2014/.test(selfSource));

const selfTest = readFileSync(fileURLToPath(new URL(import.meta.url)), "utf8");
check("self-scan: this test file has no em dash", !/\u2014/.test(selfTest));
const selfSecrets = scanTextForSecrets({ path: "scripts/test-phase23-drift.ts", content: selfTest, commit: "HEAD" });
check("self-scan: this test file holds no literal secret-pattern value", selfSecrets.length === 0, selfSecrets.map((f) => `${f.title}@${f.line}`).join("; "));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
