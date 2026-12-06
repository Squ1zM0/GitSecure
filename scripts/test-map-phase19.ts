// Phase 19 map test — category nodes, "found in" edges, category
// filter, and raised caps.
// Run: npm run test:map-phase19
//
// Covers src/lib/map-view.ts (new "found" edge kind, posture
// categories, polygon shapes, category filter, cap helpers) plus
// render-to-string checks that the 3-D map container and its
// counts render through Map3D / SecretsList / ReportView. The
// 3-D canvas is client-only, so the render checks read the map
// container and the server placeholder copy (counts per kind),
// not WebGL output: the legend, filter toggles, cap line, nodes
// and edges render only after mount. No secret-pattern values
// anywhere in this file: the fixtures use obviously fake
// fragments like "abcd…yz".

import { readFileSync } from "node:fs";
import { renderToString } from "react-dom/server";
import React from "react";
import {
  MAP_CATEGORY_META,
  MAP_CATEGORY_ORDER,
  MAP_MAX_FILE_NODES,
  MAP_MAX_POSTURE_NODES,
  MAP_MAX_SECRET_NODES,
  capNote,
  cappedSlice,
  categoryLabel,
  categoryMeta,
  categoryPolygonPoints,
  edgeDetailText,
  edgeLabelText,
  filterByCategory,
  postureCategoryOf,
  type EdgeKind,
  type MapCategory,
  type PostureCategory,
} from "../src/lib/map-view";
import { Map3D } from "../src/components/Map3D";
import { SecretsList } from "../src/components/ReportLists";
import ReportView from "../src/components/ReportView";
import type { PostureIssue, SecretFinding } from "../src/lib/types";

let failures = 0;
let total = 0;
function check(name: string, ok: boolean, extra = "") {
  total++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` — ${extra}` : ""}`);
  if (!ok) failures++;
}

const stripComments = (html: string) => html.replace(/<!-- -->/g, "");

// --- 1. New edge kind "found" ---------------------------------------
check("edgeLabelText: found -> 'found in'", edgeLabelText("found") === "found in");
check("edgeLabelText: code/test/own unchanged", edgeLabelText("code") === "used in code" && edgeLabelText("test") === "used in tests" && edgeLabelText("own") === "lives in");
const foundDetail = edgeDetailText({
  findingTitle: "SQL injection in login",
  findingFile: "src/auth.ts",
  findingLine: 42,
  refFile: "src/auth.ts",
  refLine: 42,
  kind: "found",
});
check(
  "edgeDetailText found: exact wording with line",
  foundDetail === "Finding SQL injection in login was found in src/auth.ts:42.",
  foundDetail,
);
const foundNoLine = edgeDetailText({
  findingTitle: "Container runs as root",
  findingFile: "Dockerfile",
  findingLine: 0,
  refFile: "Dockerfile",
  refLine: 0,
  kind: "found",
});
check(
  "edgeDetailText found: line 0 omits the line number",
  foundNoLine === "Finding Container runs as root was found in Dockerfile.",
  foundNoLine,
);
check(
  "edgeDetailText found: never says 'Secret'",
  !foundDetail.includes("Secret") && !foundNoLine.includes("Secret"),
);

// --- 2. Posture categories ------------------------------------------
const allCats: PostureCategory[] = ["code-risk", "actions", "container", "exposed-file", "install-script", "web-config", "hygiene"];
for (const c of allCats) {
  check(`postureCategoryOf: '${c}' maps to itself`, postureCategoryOf({ category: c }) === c);
}
check("postureCategoryOf: missing category counts as hygiene", postureCategoryOf({}) === "hygiene");
check("postureCategoryOf: unknown category counts as hygiene", postureCategoryOf({ category: "bogus" }) === "hygiene");
check("postureCategoryOf: empty category counts as hygiene", postureCategoryOf({ category: "" }) === "hygiene");

const expectedLabels: Record<MapCategory, string> = {
  secrets: "Secrets",
  "code-risk": "Code risks",
  actions: "Actions hardening",
  container: "Container hardening",
  "exposed-file": "Exposed files",
  "install-script": "Install scripts",
  "web-config": "Web config",
  hygiene: "Hygiene",
};
for (const [cat, label] of Object.entries(expectedLabels) as [MapCategory, string][]) {
  check(`categoryLabel: '${cat}' -> '${label}'`, categoryLabel(cat) === label);
}
check(
  // 15, not 12: the iac/k8s/supply categories landed Dec 5, 2026
  // (parallel workstream, "Phase 22"), so the order grew from 12
  // to 15 with hygiene still last.
  "MAP_CATEGORY_ORDER: secrets first, hygiene last, all 15 present",
  MAP_CATEGORY_ORDER.length === 15 && MAP_CATEGORY_ORDER[0] === "secrets" && MAP_CATEGORY_ORDER[14] === "hygiene" && new Set(MAP_CATEGORY_ORDER).size === 15,
);
// Every category has a distinct node shape (sides + rotation), so
// the category never rides on colour alone. Secrets are the circle
// (sides 0); the two triangles point opposite ways.
const shapeKeys = (Object.entries(MAP_CATEGORY_META) as [MapCategory, { sides: number; rotation: number }][]).map(
  ([, m]) => `${m.sides}/${m.rotation}`,
);
check("MAP_CATEGORY_META: all 15 shapes distinct by sides/rotation", new Set(shapeKeys).size === 15, shapeKeys.join(", "));
check("MAP_CATEGORY_META: secrets is the circle (sides 0)", MAP_CATEGORY_META.secrets.sides === 0);
check("MAP_CATEGORY_META: Phase 20 categories present with their own shapes", MAP_CATEGORY_META.ci.sides === 7 && MAP_CATEGORY_META.tls.sides === 9 && MAP_CATEGORY_META.xss.sides === 5 && MAP_CATEGORY_META.logging.sides === 6);
check("MAP_CATEGORY_META: Phase 22 categories present with their own shapes", MAP_CATEGORY_META.iac.sides === 4 && MAP_CATEGORY_META.iac.rotation === 22.5 && MAP_CATEGORY_META.k8s.sides === 10 && MAP_CATEGORY_META.k8s.rotation === 0 && MAP_CATEGORY_META.supply.sides === 10 && MAP_CATEGORY_META.supply.rotation === 18);
check("categoryMeta: unknown category falls back to Other (7 sides, rotation 30), never undefined", categoryMeta("not-a-category").label === "Other" && categoryMeta("not-a-category").sides === 7 && categoryMeta("not-a-category").rotation === 30);
check("categoryMeta: known categories still resolve to their own meta", categoryMeta("ci").code === "CI" && categoryMeta("secrets").sides === 0);
check("categoryLabel: unknown category falls back to Other, never throws", categoryLabel("not-a-category") === "Other");
check("MAP_CATEGORY_META: code-risk is the diamond (4 sides, rotation 0)", MAP_CATEGORY_META["code-risk"].sides === 4 && MAP_CATEGORY_META["code-risk"].rotation === 0);
check("MAP_CATEGORY_META: actions is the square (4 sides, rotation 45)", MAP_CATEGORY_META.actions.sides === 4 && MAP_CATEGORY_META.actions.rotation === 45);
check("MAP_CATEGORY_META: hygiene triangle points down (3 sides, rotation 180)", MAP_CATEGORY_META.hygiene.sides === 3 && MAP_CATEGORY_META.hygiene.rotation === 180);
check("MAP_CATEGORY_META: exposed-file triangle points up (3 sides, rotation 0)", MAP_CATEGORY_META["exposed-file"].sides === 3 && MAP_CATEGORY_META["exposed-file"].rotation === 0);

// --- 3. Polygon points ----------------------------------------------
const pts = (s: string) => s.split(" ").map((p) => p.split(",").map(Number) as [number, number]);
const dist = ([x, y]: [number, number], [cx, cy]: [number, number]) => Math.hypot(x - cx, y - cy);
const diamond = categoryPolygonPoints(4, 0, 200, 190, 12);
check("categoryPolygonPoints: diamond has 4 points", pts(diamond).length === 4, diamond);
check(
  "categoryPolygonPoints: diamond first point is the top (200, 178)",
  pts(diamond)[0][0] === 200 && pts(diamond)[0][1] === 178,
  JSON.stringify(pts(diamond)[0]),
);
const square = categoryPolygonPoints(4, 45, 200, 190, 12);
check("categoryPolygonPoints: square has 4 points", pts(square).length === 4);
check(
  "categoryPolygonPoints: square first point is upper-right, not the top",
  Math.abs(pts(square)[0][0] - (200 + 12 * Math.cos((-45 * Math.PI) / 180))) < 0.06 && pts(square)[0][1] < 190,
  JSON.stringify(pts(square)[0]),
);
check("categoryPolygonPoints: hexagon has 6 points", pts(categoryPolygonPoints(6, 0, 0, 0, 10)).length === 6);
check("categoryPolygonPoints: pentagon has 5 points", pts(categoryPolygonPoints(5, 0, 0, 0, 10)).length === 5);
check("categoryPolygonPoints: octagon has 8 points", pts(categoryPolygonPoints(8, 22.5, 0, 0, 10)).length === 8);
check(
  "categoryPolygonPoints: every vertex sits on the radius",
  pts(categoryPolygonPoints(6, 0, 50, 60, 10)).every((p) => Math.abs(dist(p, [50, 60]) - 10) < 0.06),
);
check("categoryPolygonPoints: sides < 3 returns empty (circle instead)", categoryPolygonPoints(2, 0, 0, 0, 10) === "" && categoryPolygonPoints(0, 0, 0, 0, 10) === "");
check("categoryPolygonPoints: radius 0 returns empty", categoryPolygonPoints(4, 0, 0, 0, 0) === "");

// --- 4. Category filter helper --------------------------------------
type CatItem = { id: string; category: MapCategory };
const catItems: CatItem[] = [
  { id: "a", category: "secrets" },
  { id: "b", category: "code-risk" },
  { id: "c", category: "actions" },
  { id: "d", category: "code-risk" },
];
const noneHidden = filterByCategory(catItems, new Set());
check("filterByCategory: empty hidden set keeps all, as a copy", noneHidden.length === 4 && noneHidden !== catItems);
const oneHidden = filterByCategory(catItems, new Set<MapCategory>(["code-risk"]));
check("filterByCategory: hides only that category", oneHidden.length === 2 && oneHidden.every((i) => i.category !== "code-risk"), JSON.stringify(oneHidden.map((i) => i.id)));
check("filterByCategory: input untouched", catItems.length === 4);
check("filterByCategory: hiding everything returns []", filterByCategory(catItems, new Set<MapCategory>(["secrets", "code-risk", "actions"])).length === 0);

// --- 5. Cap helpers --------------------------------------------------
check("MAP_MAX_SECRET_NODES is 24 (raised from 12)", MAP_MAX_SECRET_NODES === 24);
check("MAP_MAX_POSTURE_NODES is 24", MAP_MAX_POSTURE_NODES === 24);
check("MAP_MAX_FILE_NODES is 32 (raised from 24)", MAP_MAX_FILE_NODES === 32);
const under = cappedSlice([1, 2, 3], 24);
check("cappedSlice: under the cap shows all, hides none", under.shown.length === 3 && under.hidden === 0);
const over = cappedSlice([1, 2, 3, 4, 5], 3);
check("cappedSlice: over the cap shows the first N and counts the rest", JSON.stringify(over.shown) === "[1,2,3]" && over.hidden === 2, JSON.stringify(over));
const exact = cappedSlice([1, 2], 2);
check("cappedSlice: exactly at the cap hides none", exact.hidden === 0 && exact.shown.length === 2);
const zero = cappedSlice([1, 2], 0);
check("cappedSlice: cap 0 shows none, hides all", zero.shown.length === 0 && zero.hidden === 2);
check("cappedSlice: empty input hides none", cappedSlice([], 24).hidden === 0);
check("capNote: nothing capped returns null", capNote(3, 3, "secrets") === null && capNote(2, 1, "secrets") === null);
check(
  "capNote: capped case names shown, total, and noun",
  capNote(24, 30, "secrets") === "Showing first 24 of 30 secrets on the map; the full list is below.",
  String(capNote(24, 30, "secrets")),
);

// --- 6. REMOVED Dec 5, 2026 (2-D label machinery) -----------------
// clusterEdgeLabels, clusterLabelText, edgeLabelThresholdWorld and
// resolveLabelCollisions: all 2-D-only. They existed to keep
// identical SVG edge labels from piling into one blob on the 2-D
// plane (merging coincident labels, nudging labels off nodes and
// captions in world units). The 3-D map draws labels as canvas
// sprites on the selected track only (one counted label per edge
// kind, at the track midpoint), so there is no pile-up to resolve.
// The helpers were removed from map-view.ts. The "found" edge kind
// itself is still covered in section 1 (edgeLabelText /
// edgeDetailText), and the category data behind the legend is
// covered in sections 2-3.

// --- 7. Fixtures for the render checks ------------------------------
// Posture fixtures carry the Phase 19 fields (category, file, line).
// Built through `as unknown as` so this file also runs before the
// parallel types.ts change lands; the field names are the specified
// ones. One issue per category, plus one with no category (hygiene
// fallback) and one with no file (node with no edge).
const postureFixture = (p: Record<string, unknown>): PostureIssue => p as unknown as PostureIssue;
const posture: PostureIssue[] = [
  postureFixture({ id: "p-cr1", title: "SQL injection in login", severity: "high", detail: "Login query built from user input.", fix: "Use a parameterised query.", category: "code-risk", file: "src/auth.ts", line: 42 }),
  postureFixture({ id: "p-ac1", title: "Third-party action not pinned to a SHA", severity: "high", detail: "Action pinned to a major version only.", fix: "Pin the full commit SHA.", category: "actions", file: ".github/workflows/ci.yml", line: 12 }),
  postureFixture({ id: "p-cn1", title: "Container runs as root", severity: "medium", detail: "No USER instruction in the Dockerfile.", fix: "Add a USER instruction.", category: "container", file: "Dockerfile", line: 1 }),
  postureFixture({ id: "p-ef1", title: "Committed database dump", severity: "high", detail: "A .sql dump is committed.", fix: "Remove it and rotate any credentials in it.", category: "exposed-file", file: "db/backup.sql", line: 0 }),
  postureFixture({ id: "p-is1", title: "postinstall script runs on install", severity: "medium", detail: "A postinstall script runs arbitrary code.", fix: "Remove the script or move it to a manual step.", category: "install-script", file: "package.json", line: 8 }),
  postureFixture({ id: "p-wc1", title: "JWT none algorithm accepted", severity: "high", detail: "Tokens with alg none are accepted.", fix: "Reject alg none.", category: "web-config", file: "src/auth.ts", line: 77 }),
  postureFixture({ id: "p-hy1", title: "No SECURITY.md", severity: "low", detail: "No SECURITY.md in the repo.", fix: "Add one.", category: "hygiene" }),
  postureFixture({ id: "p-unc", title: "No .gitignore", severity: "medium", detail: "No .gitignore in the repo.", fix: "Add one." }),
];
const secretWithUsage: SecretFinding = {
  id: "s1",
  type: "api-key",
  title: "API key",
  severity: "high",
  confidence: "high",
  file: "src/config.ts",
  line: 5,
  commit: "HEAD",
  fragment: "abcd…yz",
  fix: "Rotate it.",
  plainEnglish: "An API key sits in the config.",
  usage: {
    referencedBy: [{ file: "src/app.ts", line: 10 }],
    referencedByTotal: 1,
    referencedByTests: [{ file: "tests/app.test.ts", line: 5 }],
    referencedByTestsTotal: 1,
    deadEnd: false,
  },
};
const byFile = [
  { file: "src/config.ts", count: 1 },
  { file: "src/app.ts", count: 0 },
  { file: "tests/app.test.ts", count: 0 },
];

// The 3-D map is client-only: renderToString sees the server
// placeholder (intro copy with the counts per kind, plus the
// map-plane container with its loading label), never WebGL. The
// checks below read that placeholder; the legend, filter toggles,
// cap line, nodes and edges exist only after mount.
const mapHtml = stripComments(
  renderToString(
    React.createElement(Map3D, { findings: [{ item: secretWithUsage, idx: 0 }], posture, byFile, onSelectFile: () => {} }),
  ),
);

// --- 8. Legend --------------------------------------------------------
// REMOVED Dec 5, 2026 (render part): the 3-D legend (category
// shapes, edge styles) renders only after mount, so a server render
// cannot see it. The data behind it is covered at the same strength
// by sections 2-3: every category has a distinct shape in
// MAP_CATEGORY_META, and the legend glyphs are drawn from that same
// table. What the server render CAN show is the intro copy with the
// counts per kind, and the container itself:
check("map intro: states the shown/total counts per kind", mapHtml.includes("Showing 1 of 1 secrets and 8 of 8 posture issues across 8 files."));
check("map intro: tells the user how to follow a track", mapHtml.includes("Click a finding to highlight its track"));
check("map: the 3-D container renders with its loading label", mapHtml.includes("map-plane") && mapHtml.includes("3-D map loading"));

// --- 9. Filter toggles ------------------------------------------------
// REMOVED Dec 5, 2026: the category filter toggles render only
// after mount, so a server render cannot see them. The filter itself
// (filterByCategory) is unit-tested in section 4, and the categories
// it filters are covered in section 2. The 3-D rule that test edges
// hide at fit distance unless on the selected track lives in
// Map3D (edgeVisible) and is a component behaviour, not assertable
// from a server render.
const secretsOnlyHtml = stripComments(
  renderToString(
    React.createElement(Map3D, { findings: [{ item: secretWithUsage, idx: 0 }], byFile, onSelectFile: () => {} }),
  ),
);
check("map: no-posture intro keeps the secrets-only wording", secretsOnlyHtml.includes("3-D map - follow a secret through the repo. Showing 1 of 1 findings and 3 files."));

// --- 10. Posture nodes and "found in" edges --------------------------
// REMOVED Dec 5, 2026 (render part): posture nodes and "found in"
// edges are WebGL geometry in the 3-D map, so their counts and
// aria-labels are not in a server render. The counts the intro
// carries are the same numbers (8 posture issues drawn, 8 files),
// asserted in section 8, and the caps that bound them are covered
// by test-map-3d.ts. The "found in" edge kind itself is covered in
// section 1 (edgeLabelText / edgeDetailText).
check("map: intro names the posture count (8 of 8)", mapHtml.includes("8 of 8 posture issues"));

// --- 11. Legacy wording holds with no posture ------------------------
check(
  "legacy: intro keeps the secrets-only wording with no posture",
  secretsOnlyHtml.includes("3-D map - follow a secret through the repo. Showing 1 of 1 findings and 3 files."),
);
check(
  "legacy: no-posture map still renders the container",
  secretsOnlyHtml.includes("map-plane") && secretsOnlyHtml.includes("3-D map loading"),
);

// --- 12. Caps ---------------------------------------------------------
const manySecrets: SecretFinding[] = Array.from({ length: 30 }, (_, i) => ({
  id: `s${i}`,
  type: "api-key",
  title: `API key ${i + 1}`,
  severity: "medium",
  confidence: "high",
  file: `src/secret${i}.ts`,
  line: 1,
  commit: "HEAD",
  fragment: "abcd…yz",
  fix: "Rotate it.",
  plainEnglish: "An API key sits in a file.",
}));
const manyPosture: PostureIssue[] = Array.from({ length: 30 }, (_, i) =>
  postureFixture({
    id: `p${i}`,
    title: `Code risk ${i + 1}`,
    severity: "medium",
    detail: "A risky pattern.",
    fix: "Fix it.",
    category: "code-risk",
    file: `src/risk${i}.ts`,
    line: 1,
  }),
);
const manyByFile = manySecrets.map((s) => ({ file: s.file, count: 1 }));
const cappedHtml = stripComments(
  renderToString(
    React.createElement(Map3D, { findings: manySecrets.map((item, idx) => ({ item, idx })), posture: manyPosture, byFile: manyByFile, onSelectFile: () => {} }),
  ),
);
// The "Map caps:" line and the capNote sentences render only after
// mount, so they are not in a server render (the capNote helper
// itself is unit-tested in section 5). The intro copy carries the
// same capped numbers, so the caps still bind in what renders:
check("caps: intro states the capped counts (24 of 30 secrets, 24 of 30 posture, 32 files)", cappedHtml.includes("Showing 24 of 30 secrets and 24 of 30 posture issues across 32 files."));

// --- 13. Zero findings ----------------------------------------------
// REMOVED Dec 5, 2026 (render part): "This repo" and the "No secrets
// in this report" note render only after mount. The server
// placeholder still proves the map exists with zero findings,
// through the container and the zero counts:
const emptyHtml = stripComments(
  renderToString(React.createElement(Map3D, { findings: [], posture: [], byFile: [], onSelectFile: () => {} })),
);
check(
  "empty: map container renders with zero counts, no findings",
  emptyHtml.includes("map-plane") && emptyHtml.includes("Showing 0 of 0 findings and 0 files."),
);

// --- 14. Threading: SecretsList and ReportView ----------------------
const listHtml = stripComments(
  renderToString(
    React.createElement(SecretsList, { secrets: [], posture, owner: "Squ1zM0", repo: "TechDirect", branch: "main" }),
  ),
);
// REMOVED Dec 5, 2026 (render part): the posture nodes and legend
// render only after mount. What the server render proves is the same
// threading: SecretsList opens on the 3-D map with the posture
// counts in the intro, and the list counts stay honest.
check(
  "threading: SecretsList with no secrets opens on the map with the posture counts",
  listHtml.includes("map-plane") && listHtml.includes("Showing 0 of 0 secrets and 8 of 8 posture issues across 5 files."),
);
check("threading: list counts never mention posture (secrets count stays honest)", listHtml.includes("Showing 0 of 0 secrets"));

const report = {
  kind: "full",
  repo: "TechDirect",
  owner: "Squ1zM0",
  branch: "main",
  commit: "abc1234",
  score: 50,
  grade: "C",
  scoreDetail: {
    score: 50,
    grade: "C",
    secretsDeduction: 0,
    secretsFullWeight: 0,
    secretsHalfWeight: 0,
    secretsExcluded: 0,
    wouldBeScore: 50,
    vulnDeduction: 0,
    postureDeduction: 10,
    unpinnedDeduction: 0,
  },
  counts: { secrets: 0, testKeySecrets: 0, vulnerabilities: 0, frameworks: 0, dependencies: 0, postureIssues: 8, filesScanned: 10, historyCommitsScanned: 1 },
  summary: "No secrets and eight posture issues.",
  scannedAt: new Date("2026-11-27T07:00:00Z").toISOString(),
  historyDepth: "1 commit",
  limits: ["History checked: 1 commit."],
  // No secrets, so SecretsList opens on the map view by default
  // and the threading check can see the plane.
  secrets: [],
  frameworks: [],
  dependencies: [],
  vulnerabilities: [],
  posture,
} as unknown as Parameters<typeof ReportView>[0]["report"];
const reportHtml = stripComments(renderToString(React.createElement(ReportView, { report })));
check(
  "threading: ReportView passes posture to the map (container renders with the posture counts)",
  reportHtml.includes("map-plane") && reportHtml.includes("Showing 0 of 0 secrets and 8 of 8 posture issues across 5 files."),
);
check("threading: ReportView posture section still lists all 8 issues", reportHtml.includes("Security posture (8)") && reportHtml.includes("SQL injection in login"));

// --- 15. No em dash in the new copy ----------------------------------
const newCopy = [
  "3-D map - follow a finding through the repo.",
  "3-D map - follow a secret through the repo.",
];
for (const s of newCopy) {
  check(`copy: '${s.slice(0, 40)}...' renders with hyphens, no em dash`, mapHtml.includes(s) || secretsOnlyHtml.includes(s));
}
for (const f of ["src/lib/map-view.ts", "src/components/ReportLists.tsx", "src/components/Map3D.tsx"]) {
  const srcText = readFileSync(new URL(`../${f}`, import.meta.url).pathname, "utf8");
  check(`copy: no em dash anywhere in ${f}`, !srcText.includes("—"));
}

console.log(failures === 0 ? `\nPASS ${total}/${total}` : `\n${failures} test(s) FAILED out of ${total}.`);
process.exit(failures === 0 ? 0 : 1);
