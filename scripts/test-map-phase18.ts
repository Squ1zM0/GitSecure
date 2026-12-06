// Phase 18 map-view test - the shared map model.
// Run: npm run test:map-phase18
//
// Originally covered src/lib/map-view.ts as the pure view-transform
// model for the 2-D map: fitView, zoomAt / zoomByFactor, panBy,
// zoomToNode, clampView, world<->screen round-trip,
// viewTransformString, ringLayout, resolveNodePositions, togglePin,
// edgeLabelText / edgeDetailText, neighboursOf, traverseStep /
// traverseBack, clusterEdgeLabels, edgeLabelThresholdWorld,
// clusterLabelText, resolveLabelCollisions.
//
// Dec 5, 2026: the 3-D map replaced the 2-D plane, and the 2-D-only
// helpers were removed from map-view.ts with it. The sections below
// that tested them are removed, with the reason at each removal
// point. What stays is the shared behaviour the 3-D map still uses:
// edge copy (edgeLabelText / edgeDetailText), traversal
// (neighboursOf, traverseStep / traverseBack). The sector layout
// lives in test-map-ordering.ts, the 3-D lift in test-map-3d.ts.
// No secret-pattern values anywhere in this file: the edge-detail
// absence check uses the obviously fake string
// "FAKE-SECRET-VALUE-1234", which is not a credential format.

import {
  edgeLabelText,
  edgeDetailText,
  neighboursOf,
  traverseStep,
  traverseBack,
} from "../src/lib/map-view";
import type { EdgeKind } from "../src/lib/map-view";

let failures = 0;
let total = 0;
function check(name: string, ok: boolean, extra = "") {
  total++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
  if (!ok) failures++;
}

// --- 0-12. REMOVED Dec 5, 2026 (2-D view-transform math) ----------
// fitView, zoomAt, zoomByFactor, panBy, clampView, zoomToNode,
// worldToScreen / screenToWorld, viewTransformString, ringLayout,
// resolveNodePositions, togglePin: all 2-D-only. The 3-D map has no
// 2-D view transform (no k, no x/y translate, no SVG <g>); the
// camera orbits the pivot on a sphere instead (orbitToCamera,
// clampDistance in src/lib/map-3d.ts, covered by test-map-3d.ts),
// nodes are never dragged, and pinning is meaningless when nothing
// moves unless dragged. The helpers were removed from map-view.ts,
// so these assertions have nothing to call. The MIN_ZOOM / MAX_ZOOM
// / WORLD_W / WORLD_H constants went with them.

// --- 13. edgeLabelText ---
check("edgeLabelText: code -> 'used in code'", edgeLabelText("code") === "used in code");
check("edgeLabelText: test -> 'used in tests'", edgeLabelText("test") === "used in tests");
check("edgeLabelText: own -> 'lives in'", edgeLabelText("own") === "lives in");

// --- 14. edgeDetailText ---
const detailArgs = {
  findingTitle: "Test API key",
  findingFile: "src/config.ts",
  findingLine: 12,
  refFile: "src/service.ts",
  refLine: 34,
};
const fakeSecret = "FAKE-SECRET-VALUE-1234";
const codeDetail = edgeDetailText({ ...detailArgs, kind: "code" });
check(
  "edgeDetailText code: exact wording",
  codeDetail === "Secret Test API key lives in src/config.ts:12 and is read by src/service.ts:34. Rotating it means updating that file too.",
  codeDetail,
);
const testDetail = edgeDetailText({ ...detailArgs, kind: "test" });
check(
  "edgeDetailText test: exact wording",
  testDetail === "Secret Test API key lives in src/config.ts:12 and is read by src/service.ts:34 in a test - it proves the value is exercised, not that production uses it.",
  testDetail,
);
const ownDetail = edgeDetailText({ ...detailArgs, kind: "own" });
check(
  "edgeDetailText own: exact wording, uses refFile/refLine",
  ownDetail === "Secret Test API key lives in src/service.ts:34 - this is the file the secret itself sits in.",
  ownDetail,
);
check("edgeDetailText own: does not mention the finding file", !ownDetail.includes(detailArgs.findingFile));
for (const [kind, text] of [["code", codeDetail], ["test", testDetail], ["own", ownDetail]] as [EdgeKind, string][]) {
  check(`edgeDetailText ${kind}: contains title, both files, both lines`, text.includes("Test API key") && text.includes("src/config.ts") === (kind !== "own") && text.includes("src/service.ts") && (kind === "own" || text.includes(":12")) && text.includes(":34"));
  check(`edgeDetailText ${kind}: never contains a secret value`, !text.includes(fakeSecret));
}

// --- 15. neighboursOf ---
const edges = [
  { fromId: "repo", toId: "a", kind: "own" as EdgeKind },
  { fromId: "a", toId: "b", kind: "code" as EdgeKind },
  { fromId: "c", toId: "a", kind: "test" as EdgeKind },
  { fromId: "a", toId: "b", kind: "test" as EdgeKind }, // duplicate neighbour, second kind
  { fromId: "b", toId: "d", kind: "code" as EdgeKind },
];
const nbA = neighboursOf("a", edges);
check("neighboursOf: both directions (outgoing b, incoming c)", nbA.some((n) => n.id === "b") && nbA.some((n) => n.id === "c"));
check("neighboursOf: dedupes by id, keeps first kind (b is code)", nbA.filter((n) => n.id === "b").length === 1 && nbA.find((n) => n.id === "b")?.kind === "code", JSON.stringify(nbA));
check("neighboursOf: repo edge counts as a neighbour of a (repo is a node here)", nbA.some((n) => n.id === "repo"));
check("neighboursOf: 'repo' has no neighbours", neighboursOf("repo", edges).length === 0);
check("neighboursOf: unknown node has no neighbours", neighboursOf("zzz", edges).length === 0);
check("neighboursOf: leaf node sees its incoming neighbour", JSON.stringify(neighboursOf("d", edges)) === JSON.stringify([{ id: "b", kind: "code" }]), JSON.stringify(neighboursOf("d", edges)));

// --- 16. traverseStep / traverseBack ---
const path = ["repo", "a"];
const stepped = traverseStep(path, "b");
check("traverseStep: appends", JSON.stringify(stepped) === JSON.stringify(["repo", "a", "b"]));
check("traverseStep: does not mutate the input path", JSON.stringify(path) === JSON.stringify(["repo", "a"]));
const backtrack = traverseStep(path, "a");
check("traverseStep: immediate backtrack duplicate returns path unchanged", backtrack === path && backtrack.length === 2);
check("traverseBack: pops the last element", JSON.stringify(traverseBack(["repo", "a", "b"])) === JSON.stringify(["repo", "a"]));
const single = ["repo"];
check("traverseBack: never empties a 1-element path", traverseBack(single) === single && traverseBack(single).length === 1);
check("traverseBack: empty path returns unchanged", traverseBack([]).length === 0);

// --- 17. (never existed) --------------------------------------------

// --- 18-20. REMOVED Dec 5, 2026 (2-D label machinery) -------------
// clusterEdgeLabels, edgeLabelThresholdWorld, clusterLabelText,
// resolveLabelCollisions: all 2-D-only. They existed to keep
// identical SVG edge labels from piling into one blob on the 2-D
// plane (merging coincident labels into one counted label,
// nudging labels off nodes and captions in world units). The 3-D
// map draws labels as canvas sprites on the selected track only
// (one counted label per edge kind, at the track midpoint), so
// there is no pile-up to resolve and no world-unit threshold to
// compute. The helpers were removed from map-view.ts. The edge
// copy they formatted (edgeLabelText) is still covered in
// section 13 above, and the 3-D label rule (one label per kind on
// the selected track) is a component behaviour, not a pure
// function, so it has no unit test here.

// --- 21. No literal secret-pattern values in this file ---
import { readFileSync } from "node:fs";
const self = readFileSync(new URL(import.meta.url).pathname, "utf8");
const leaked = ["AKIA" + "IOSFODNN7EXAMPLE", "ghp_" + "FAKE".repeat(8) + "1234", "sk_test_" + "FAKE".repeat(6) + "12"].some((s) => self.includes(s));
check("No literal secret-pattern values in this file", !leaked);

console.log(failures === 0 ? `\nPASS ${total}/${total}` : `\n${failures} test(s) FAILED out of ${total}.`);
process.exit(failures === 0 ? 0 : 1);
