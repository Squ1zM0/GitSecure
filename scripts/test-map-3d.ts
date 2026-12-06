// 3-D map test - the pure math in src/lib/map-3d.ts.
// Run: npm run test:map-3d
//
// Covers liftTo3D (sector angle and ring radius survive the lift,
// heights are by node kind), centroid (the pivot is the mean of the
// actual nodes, off-origin on an asymmetric report), orbitToCamera
// and orbitFromSwipe (a swipe changes azimuth/polar and leaves the
// pivot fixed), projectToScreen (the pivot lands at the viewport
// centre), pickNode (nearest node within the threshold, nothing
// outside it), traversal (neighboursOf plus traverseStep grow the
// breadcrumb), and the rendering caps (24 secrets, 24 posture, 32
// files). No secret-pattern values anywhere: fixture findings are
// named __SECRET_n__ placeholders, never literal secret values.

import { readFileSync } from "node:fs";
import {
  MAP3D_HEIGHTS,
  MAP3D_PICK_THRESHOLD_PX,
  boundingSphere,
  centroid,
  clampDistance,
  clampPolar,
  faceNodeAzimuth,
  initialCameraDistance,
  liftPositions,
  liftTo3D,
  lerpOrbit,
  orbitFromSwipe,
  orbitToCamera,
  pickNode,
  projectToScreen,
  sectorAngle,
  sectorRadius,
  shortestAngleDelta,
  cappedSlice,
  neighboursOf,
  traverseBack,
  traverseStep,
  MAP_MAX_FILE_NODES,
  MAP_MAX_POSTURE_NODES,
  MAP_MAX_SECRET_NODES,
} from "../src/lib/map-3d";
import { computeSectorLayout, type SectorLayoutParent } from "../src/lib/map-view";

let failures = 0;
let total = 0;
function check(name: string, ok: boolean, extra = "") {
  total++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
  if (!ok) failures++;
}

const approx = (a: number, b: number, eps = 1e-9) => Math.abs(a - b) <= eps;

// Fixture: three findings (__SECRET_1__ to __SECRET_3__) and two
// posture issues sharing files, laid out by computeSectorLayout so
// the lift reads real sector positions, not hand-placed ones.
const parents: SectorLayoutParent[] = [
  { id: "finding:__SECRET_1__", radius: 225, ownFile: "a.ts", refs: ["b.ts"] },
  { id: "finding:__SECRET_2__", radius: 225, ownFile: "a.ts", refs: ["c.ts"] },
  { id: "finding:__SECRET_3__", radius: 225, ownFile: "c.ts", refs: [] },
  { id: "posture:0", radius: 185, ownFile: "b.ts", refs: [] },
  { id: "posture:1", radius: 185, ownFile: "", refs: [] },
];
const fileIds = ["a.ts", "b.ts", "c.ts"];
const centre = { x: 240, y: 240 };
const { positions } = computeSectorLayout(parents, fileIds, centre, 140);
const kindOf = (id: string) => {
  if (id === "repo") return "repo" as const;
  if (id.startsWith("finding:")) return "finding" as const;
  if (id.startsWith("posture:")) return "posture" as const;
  return "file" as const;
};
const lifted = liftPositions(positions, kindOf);

// --- 1. The lift preserves each node's sector angle and ring radius ---
let angleOk = true;
let radiusOk = true;
for (const [id, p2] of positions) {
  const p3 = lifted.get(id)!;
  const theta = sectorAngle(p2);
  const r = sectorRadius(p2);
  if (!approx(Math.atan2(p3.z, p3.x), theta) && !(r < 1e-9)) angleOk = false;
  if (!approx(Math.hypot(p3.x, p3.z), r)) radiusOk = false;
}
check("lift: sector angle survives (atan2 of x/z matches the 2-D angle)", angleOk);
check("lift: ring radius survives (horizontal distance matches the 2-D radius)", radiusOk);
check(
  "lift: findings sit on the 225 ring, posture on 185, files on 140",
  approx(Math.hypot(lifted.get("finding:__SECRET_1__")!.x, lifted.get("finding:__SECRET_1__")!.z), 225) &&
    approx(Math.hypot(lifted.get("posture:0")!.x, lifted.get("posture:0")!.z), 185) &&
    approx(Math.hypot(lifted.get("file:a.ts")!.x, lifted.get("file:a.ts")!.z), 140),
);

// --- 2. Heights are by node kind ---
check("height: findings lift to +45", lifted.get("finding:__SECRET_1__")!.y === 45 && MAP3D_HEIGHTS.finding === 45);
check("height: posture stays at 0", lifted.get("posture:0")!.y === 0 && MAP3D_HEIGHTS.posture === 0);
check("height: files drop to -45", lifted.get("file:a.ts")!.y === -45 && MAP3D_HEIGHTS.file === -45);
check("height: repo sits at the origin", (() => {
  const r = lifted.get("repo")!;
  return r.x === 0 && r.y === 0 && r.z === 0;
})());
check("lift: a lone 2-D point lifts by the same rule", (() => {
  const p = liftTo3D({ x: 240 + 100, y: 240 }, "finding");
  return approx(p.x, 100) && approx(p.z, 0) && p.y === 45;
})());

// --- 3. The pivot is the centroid of the actual nodes ---
const pivot = centroid([...lifted.values()]);
const manual = (() => {
  let x = 0, y = 0, z = 0, n = 0;
  for (const p of lifted.values()) { x += p.x; y += p.y; z += p.z; n++; }
  return { x: x / n, y: y / n, z: z / n };
})();
check("pivot: centroid matches the hand-computed mean", approx(pivot.x, manual.x) && approx(pivot.y, manual.y) && approx(pivot.z, manual.z));
check("pivot: centroid of an empty set is the origin", centroid([]).x === 0 && centroid([]).y === 0 && centroid([]).z === 0);
// Asymmetric fixture: one finding and its file, both on one side.
// The mean of two off-origin points cannot be the origin.
const asym2d = computeSectorLayout(
  [{ id: "finding:__SECRET_1__", radius: 225, ownFile: "a.ts", refs: [] }],
  ["a.ts"],
  centre,
  140,
).positions;
const asym3d = liftPositions(asym2d, kindOf);
const asymPivot = centroid([...asym3d.values()]);
check(
  "pivot: moves off-origin on an asymmetric report",
  Math.hypot(asymPivot.x, asymPivot.y, asymPivot.z) > 1,
  `pivot=(${asymPivot.x.toFixed(1)}, ${asymPivot.y.toFixed(1)}, ${asymPivot.z.toFixed(1)})`,
);

// --- 4. Orbit: a swipe changes azimuth/polar and leaves the pivot fixed ---
const orbit = { azimuth: 0.6, polar: 1.05, distance: 600, pivot };
const swiped = orbitFromSwipe(orbit, 120, -40);
check("orbit: a rightward swipe changes azimuth", swiped.azimuth !== orbit.azimuth, `azimuth ${orbit.azimuth} -> ${swiped.azimuth}`);
check("orbit: a vertical swipe changes polar", swiped.polar !== orbit.polar, `polar ${orbit.polar} -> ${swiped.polar}`);
check(
  "orbit: the swipe leaves distance and pivot fixed",
  swiped.distance === orbit.distance && swiped.pivot.x === pivot.x && swiped.pivot.y === pivot.y && swiped.pivot.z === pivot.z,
);
check("orbit: polar clamps so the view never flips under the floor", clampPolar(-5) === 0.15 * Math.PI && clampPolar(99) === 0.85 * Math.PI);
check(
  "orbit: distance clamps to 0.5x-3x the initial distance",
  clampDistance(10, 600) === 300 && clampDistance(9999, 600) === 1800 && clampDistance(600, 600) === 600,
);
const cam = orbitToCamera(orbit);
check(
  "orbit: the camera sits at the orbit distance from the pivot",
  approx(Math.hypot(cam.position.x - pivot.x, cam.position.y - pivot.y, cam.position.z - pivot.z), 600, 1e-6),
);
check("orbit: the camera looks at the pivot", cam.lookAt.x === pivot.x && cam.lookAt.y === pivot.y && cam.lookAt.z === pivot.z);
check(
  "orbit: facing a node sets azimuth to the node direction",
  approx(faceNodeAzimuth(lifted.get("finding:__SECRET_1__")!, pivot, orbit.azimuth), Math.atan2(lifted.get("finding:__SECRET_1__")!.z - pivot.z, lifted.get("finding:__SECRET_1__")!.x - pivot.x)),
);
check(
  "orbit: facing the repo node keeps the current azimuth",
  faceNodeAzimuth({ x: 0, y: 0, z: 0 }, { x: 0, y: 0, z: 0 }, 0.6) === 0.6,
);
check("orbit: shortest angle delta takes the short way round", approx(shortestAngleDelta(3.1, -3.1), 2 * Math.PI - 6.2, 1e-9) && approx(shortestAngleDelta(0, Math.PI / 2), Math.PI / 2));
check(
  "orbit: lerpOrbit at t=1 lands on the target (short way)",
  (() => {
    const to = { azimuth: -3.1, polar: 0.5, distance: 400, pivot };
    const got = lerpOrbit({ azimuth: 3.1, polar: 1.05, distance: 600, pivot }, to, 1);
    return approx(got.azimuth, 3.1 + shortestAngleDelta(3.1, -3.1)) && got.polar === 0.5 && got.distance === 400;
  })(),
);

// --- 5. Projection puts the pivot at the viewport centre ---
const viewport = { width: 390, height: 420 };
const projectedPivot = projectToScreen(pivot, cam, viewport);
check(
  "projection: the pivot lands at the viewport centre",
  projectedPivot !== null && approx(projectedPivot.x, viewport.width / 2, 1e-6) && approx(projectedPivot.y, viewport.height / 2, 1e-6),
  projectedPivot ? `(${projectedPivot.x.toFixed(1)}, ${projectedPivot.y.toFixed(1)})` : "null",
);
check(
  "projection: a point behind the camera returns null",
  projectToScreen({ x: cam.position.x * 2, y: cam.position.y * 2, z: cam.position.z * 2 }, cam, viewport) === null,
);
check("projection: a zero-size viewport returns null", projectToScreen(pivot, cam, { width: 0, height: 420 }) === null);

// --- 6. pickNode: nearest within the threshold, nothing outside it ---
const nodes = [...lifted.entries()].map(([id, position]) => ({ id, position }));
const target = lifted.get("finding:__SECRET_1__")!;
const targetScreen = projectToScreen(target, cam, viewport)!;
check(
  "pick: a tap on a node selects it",
  pickNode(targetScreen, nodes, cam, viewport) === "finding:__SECRET_1__",
);
check(
  "pick: a tap a few px off still selects the nearest node",
  pickNode({ x: targetScreen.x + 10, y: targetScreen.y + 6 }, nodes, cam, viewport) === "finding:__SECRET_1__",
);
check(
  "pick: a tap beyond the threshold selects nothing (single node, tap past the threshold)",
  pickNode({ x: targetScreen.x + MAP3D_PICK_THRESHOLD_PX + 10, y: targetScreen.y }, [{ id: "finding:__SECRET_1__", position: target }], cam, viewport) === null,
);
check(
  "pick: a tap in empty space far from every node selects nothing",
  (() => {
    const far = { x: viewport.width - 1, y: viewport.height - 1 };
    const picked = pickNode(far, nodes, cam, viewport);
    if (picked === null) return true;
    const p = projectToScreen(lifted.get(picked)!, cam, viewport)!;
    return Math.hypot(p.x - far.x, p.y - far.y) <= MAP3D_PICK_THRESHOLD_PX;
  })(),
);
check("pick: an empty node list selects nothing", pickNode(targetScreen, [], cam, viewport) === null);

// --- 7. Traversal from a selected node reaches a neighbour ---
const edges = [
  { fromId: "finding:__SECRET_1__", toId: "file:a.ts", kind: "own" as const },
  { fromId: "finding:__SECRET_1__", toId: "file:b.ts", kind: "code" as const },
  { fromId: "finding:__SECRET_2__", toId: "file:a.ts", kind: "own" as const },
  { fromId: "posture:0", toId: "file:b.ts", kind: "found" as const },
];
const neighbours = neighboursOf("finding:__SECRET_1__", edges);
check(
  "traversal: neighbours of a finding are its connected files",
  neighbours.length === 2 && neighbours.some((n) => n.id === "file:a.ts") && neighbours.some((n) => n.id === "file:b.ts"),
  neighbours.map((n) => n.id).join(","),
);
check("traversal: the repo node has no neighbours", neighboursOf("repo", edges).length === 0);
const path = traverseStep(["repo", "finding:__SECRET_1__"], neighbours[0].id);
check("traversal: stepping to a neighbour grows the breadcrumb", path.length === 3 && path[2] === neighbours[0].id, path.join(" > "));
check("traversal: stepping back shrinks it", traverseBack(path).length === 2);
check("traversal: back never pops a 1-element path", traverseBack(["repo"]).length === 1);
check("traversal: an immediate backtrack is a no-op", traverseStep(["repo", "finding:__SECRET_1__"], "finding:__SECRET_1__").length === 2);

// --- 8. Bounding sphere and initial distance ---
const sphere = boundingSphere([...lifted.values()]);
check(
  "sphere: centre is the centroid and radius covers every node",
  approx(sphere.centre.x, pivot.x) && [...lifted.values()].every((p) => Math.hypot(p.x - sphere.centre.x, p.y - sphere.centre.y, p.z - sphere.centre.z) <= sphere.radius + 1e-9),
);
const dist = initialCameraDistance(sphere);
check("distance: initial distance fits the sphere with margin", dist > sphere.radius, `radius=${sphere.radius.toFixed(1)} distance=${dist.toFixed(1)}`);
check(
  "distance: a bigger structure needs a bigger distance",
  initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 400 }) > initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 100 }),
);
check(
  "distance: a portrait phone needs a bigger distance than a square viewport (narrower horizontal field)",
  initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 200 }, 50, 1.2, 0.5) > initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 200 }, 50, 1.2, 1),
);
check(
  "distance: a wide viewport fits to the vertical field, same as square",
  initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 200 }, 50, 1.2, 2) === initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 200 }, 50, 1.2, 1),
);
check("distance: a single node still gets a usable distance", initialCameraDistance({ centre: { x: 0, y: 0, z: 0 }, radius: 0 }) >= 100);

// --- 9. Caps hold: at most 24 secrets, 24 posture, 32 files drawn ---
check("caps: secret cap is 24", MAP_MAX_SECRET_NODES === 24);
check("caps: posture cap is 24", MAP_MAX_POSTURE_NODES === 24);
check("caps: file cap is 32", MAP_MAX_FILE_NODES === 32);
check(
  "caps: 30 secrets draw 24",
  cappedSlice(Array.from({ length: 30 }, (_, i) => i), MAP_MAX_SECRET_NODES).shown.length === 24,
);
check(
  "caps: 30 posture issues draw 24",
  cappedSlice(Array.from({ length: 30 }, (_, i) => i), MAP_MAX_POSTURE_NODES).shown.length === 24,
);
check(
  "caps: 40 files draw 32",
  cappedSlice(Array.from({ length: 40 }, (_, i) => i), MAP_MAX_FILE_NODES).shown.length === 32,
);
check("caps: a small list draws whole", cappedSlice([1, 2, 3], MAP_MAX_SECRET_NODES).shown.length === 3);

// --- 10. No literal secret-pattern values in this file ---
const self = readFileSync(new URL(import.meta.url).pathname, "utf8");
const leaked = ["AKIA" + "IOSFODNN7EXAMPLE", "ghp_" + "FAKE".repeat(8) + "1234", "sk_test_" + "FAKE".repeat(6) + "12"].some((s) => self.includes(s));
check("No literal secret-pattern values in this file", !leaked);
check("Placeholders: fixture findings use __SECRET_n__ names", self.includes("__SECRET_1__") && self.includes("__SECRET_2__") && self.includes("__SECRET_3__"));

// --- 11. No em dashes in this file ---
// The em dash is spelled as a unicode escape so the literal never
// appears in this file (the check below reads the file itself).
check("No em dashes in this file", !self.includes("\u2014"));

console.log(failures === 0 ? `\nPASS ${total}/${total}` : `\n${failures} test(s) FAILED out of ${total}.`);
process.exit(failures === 0 ? 0 : 1);
