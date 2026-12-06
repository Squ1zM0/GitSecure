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
  MAP3D_CAMERA_DAMPING_FACTOR,
  MAP3D_CAMERA_DISTANCE_SCALE,
  MAP3D_CAMERA_FAR,
  MAP3D_CAMERA_FRAMING_DIRECTION,
  MAP3D_CAMERA_MAX_DISTANCE,
  MAP3D_CAMERA_MAX_POLAR_ANGLE,
  MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED,
  MAP3D_CAMERA_MIN_DISTANCE,
  MAP3D_CAMERA_NEAR,
  MAP3D_CAMERA_ROTATE_SPEED,
  MAP3D_ENV_BACKGROUND_CSS,
  MAP3D_ENV_BACKGROUND_HEX,
  MAP3D_FOG,
  MAP3D_FOV_DEGREES,
  MAP3D_GRID,
  MAP3D_HEIGHTS,
  MAP3D_PICK_THRESHOLD_PX,
  MAP3D_TAP_MAX_MS,
  MAP3D_TAP_MOVE_THRESHOLD_PX,
  boundingSphere,
  cameraFitDistance,
  cameraTarget,
  centroid,
  clampDistance,
  clampPolar,
  defaultCameraDistance,
  faceNodeAzimuth,
  framingCameraPosition,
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
  worldBounds,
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

// --- 12. Environment: solid background, fog and floor grid match
// the vocal booth 3-D viewer exactly (Dec 5, 2026) ---
check("env: background is solid #17222b", MAP3D_ENV_BACKGROUND_HEX === 0x17222b && MAP3D_ENV_BACKGROUND_CSS === "#17222b");
check(
  "env: fog matches the background colour, near 380, far 20000",
  MAP3D_FOG.color === 0x17222b && MAP3D_FOG.near === 380 && MAP3D_FOG.far === 20000,
);
check(
  "env: grid is 220 units, 55 divisions (4-unit cells)",
  MAP3D_GRID.size === 220 && MAP3D_GRID.divisions === 55,
);
check(
  "env: grid colours are centre #5a6672, grid #2e343b",
  MAP3D_GRID.centerColor === 0x5a6672 && MAP3D_GRID.gridColor === 0x2e343b,
);
check(
  "env: grid sits at y = -1.12, transparent at opacity 0.32",
  MAP3D_GRID.y === -1.12 && MAP3D_GRID.opacity === 0.32,
);
check(
  "env: the container rule carries the solid background",
  readFileSync(new URL("../src/app/globals.css", import.meta.url).pathname, "utf8").includes("background: #17222b"),
);
const map3dSrc = readFileSync(new URL("../src/components/Map3D.tsx", import.meta.url).pathname, "utf8");
check("env: the scene sets fog from MAP3D_FOG", map3dSrc.includes("scene.fog = new THREE.Fog(MAP3D_FOG.color, MAP3D_FOG.near, MAP3D_FOG.far)"));
check("env: the scene builds the grid from MAP3D_GRID", map3dSrc.includes("new THREE.GridHelper(MAP3D_GRID.size, MAP3D_GRID.divisions, MAP3D_GRID.centerColor, MAP3D_GRID.gridColor)"));
check("env: the renderer stays transparent (alpha, no scene.background set)", map3dSrc.includes("alpha: true") && !map3dSrc.includes("scene.background ="));

// --- 13. Orbit camera (Unistrut builder spec, Dec 6, 2026) ---
// One OrbitControls instance orbits the PerspectiveCamera around
// controls.target. Values are the builder's, scaled to the map's
// world units where they are distances (see the scaling comment
// in map-3d.ts): builder bracket span 32 in, map world 480
// units, 15x.
check("camera: field of view is 42 deg", MAP3D_FOV_DEGREES === 42);
check("camera: near plane is 0.1", MAP3D_CAMERA_NEAR === 0.1);
check(
  "camera: far plane is the builder 500 scaled 15x (literal 500 would clip the structure at fit distance)",
  MAP3D_CAMERA_FAR === 7500 && MAP3D_CAMERA_FAR === 500 * MAP3D_CAMERA_DISTANCE_SCALE,
);
check("camera: damping factor is 0.08", MAP3D_CAMERA_DAMPING_FACTOR === 0.08);
check("camera: rotate speed is 0.5", MAP3D_CAMERA_ROTATE_SPEED === 0.5);
check("camera: polar cap is 99 deg (0.55 PI)", approx(MAP3D_CAMERA_MAX_POLAR_ANGLE, Math.PI * 0.55));
check("camera: parked polar cap is 0.98 PI", approx(MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED, Math.PI * 0.98));
check(
  "camera: framing direction is (0.75, 0.55, 0.85)",
  MAP3D_CAMERA_FRAMING_DIRECTION.x === 0.75 && MAP3D_CAMERA_FRAMING_DIRECTION.y === 0.55 && MAP3D_CAMERA_FRAMING_DIRECTION.z === 0.85,
);
check("camera: distance scale is 15x (480-unit world vs 32 in bracket)", MAP3D_CAMERA_DISTANCE_SCALE === 15);
check(
  "camera: dolly limits are the builder 8/160 scaled 15x",
  MAP3D_CAMERA_MIN_DISTANCE === 120 && MAP3D_CAMERA_MAX_DISTANCE === 2400,
);
check(
  "camera: dolly limits bracket the fit distance (close to one node, out to the whole structure)",
  MAP3D_CAMERA_MIN_DISTANCE < 700 && MAP3D_CAMERA_MAX_DISTANCE > 700,
);
check("camera: tap threshold is 8 px / 700 ms", MAP3D_TAP_MOVE_THRESHOLD_PX === 8 && MAP3D_TAP_MAX_MS === 700);
check(
  "camera: target is the bounds centre in x/z and min-y + 0.45 * height in y",
  (() => {
    const t = cameraTarget([...lifted.values()]);
    const b = worldBounds([...lifted.values()]);
    return (
      approx(t.x, (b.min.x + b.max.x) / 2) &&
      approx(t.z, (b.min.z + b.max.z) / 2) &&
      approx(t.y, b.min.y + 0.45 * (b.max.y - b.min.y))
    );
  })(),
);
check(
  "camera: target y is -4.5 when node heights span -45 to +45",
  approx(cameraTarget([...lifted.values()]).y, -4.5),
);
check("camera: target of an empty set is the origin", cameraTarget([]).x === 0 && cameraTarget([]).y === 0 && cameraTarget([]).z === 0);
check(
  "camera: fit distance fits the sphere to the narrower field (portrait needs more)",
  approx(cameraFitDistance(200, 42, 1), (200 / Math.sin((21 * Math.PI) / 180)) * 1.04, 1e-6) &&
    cameraFitDistance(200, 42, 0.5) > cameraFitDistance(200, 42, 1),
);
check(
  "camera: default distance is max(maxDim * 1.55 + 10, fit distance)",
  defaultCameraDistance(100, 450, 42, 1) === 450 * 1.55 + 10 &&
    approx(defaultCameraDistance(400, 100, 42, 1), cameraFitDistance(400, 42, 1)),
);
check(
  "camera: framing position sits on the normalised direction at the distance",
  (() => {
    const p = framingCameraPosition({ x: 0, y: 0, z: 0 }, 100);
    const len = Math.hypot(0.75, 0.55, 0.85);
    return approx(Math.hypot(p.x, p.y, p.z), 100) && approx(p.x, (0.75 / len) * 100) && approx(p.y, (0.55 / len) * 100) && approx(p.z, (0.85 / len) * 100);
  })(),
);
check("camera: the component imports OrbitControls from three examples", map3dSrc.includes('from "three/examples/jsm/controls/OrbitControls.js"'));
check("camera: the component constructs one OrbitControls on the renderer canvas", map3dSrc.includes("new OrbitControls(camera, renderer.domElement)"));
check(
  "camera: damping, rotate speed, dolly limits and polar cap come from the constants",
  map3dSrc.includes("controls.dampingFactor = MAP3D_CAMERA_DAMPING_FACTOR") &&
    map3dSrc.includes("controls.rotateSpeed = MAP3D_CAMERA_ROTATE_SPEED") &&
    map3dSrc.includes("controls.minDistance = MAP3D_CAMERA_MIN_DISTANCE") &&
    map3dSrc.includes("controls.maxDistance = MAP3D_CAMERA_MAX_DISTANCE") &&
    map3dSrc.includes("controls.maxPolarAngle =") &&
    map3dSrc.includes("MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED"),
);
check(
  "camera: no OrbitControls default is overridden (no enablePan/enableZoom/zoomSpeed/panSpeed/mouseButtons/touches/autoRotate/screenSpacePanning)",
  !/controls\.(enablePan|enableZoom|zoomSpeed|panSpeed|mouseButtons|touches|autoRotate|screenSpacePanning)\s*=/.test(map3dSrc),
);
check("camera: controls.update() runs every animation frame (damping glide)", map3dSrc.includes("controls.update()") && map3dSrc.includes("requestAnimationFrame(tick)"));
check("camera: the canvas has touch-action none", map3dSrc.includes('style.touchAction = "none"') && readFileSync(new URL("../src/app/globals.css", import.meta.url).pathname, "utf8").includes(".map-plane canvas { display: block; width: 100%; height: 100%; touch-action: none; }"));
check("camera: the camera uses fov 42, near and far from the constants", map3dSrc.includes("new THREE.PerspectiveCamera(MAP3D_FOV_DEGREES, width / height, MAP3D_CAMERA_NEAR, MAP3D_CAMERA_FAR)"));
check("camera: framing comes from the target and distance formula", map3dSrc.includes("framingCameraPosition(target, distance, MAP3D_CAMERA_FRAMING_DIRECTION)"));
check("camera: no zoom buttons remain (wheel/pinch dolly only, Reset view stays)", !map3dSrc.includes("Zoom in") && !map3dSrc.includes("Zoom out") && map3dSrc.includes("Reset view"));
check("camera: no custom orbit math remains in the component", !map3dSrc.includes("orbitFromSwipe(") && !map3dSrc.includes("orbitToCamera(") && !map3dSrc.includes("lerpOrbit(") && !map3dSrc.includes("clampDistance("));
check("camera: tap uses the 8 px / 700 ms threshold", map3dSrc.includes("MAP3D_TAP_MOVE_THRESHOLD_PX") && map3dSrc.includes("MAP3D_TAP_MAX_MS"));
check("camera: a hold-menu hook is documented where controls would be disabled", map3dSrc.includes("HOLD-MENU HOOK") && map3dSrc.includes("controlsRef.current.enabled = false"));
check("camera: the fit radius is measured from the orbit target, not the node-mean centroid", map3dSrc.includes("Math.hypot(p.x - pivot.x, p.y - pivot.y, p.z - pivot.z)"));
check("camera: the parked polar cap restores on deselect", map3dSrc.includes("MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED") && map3dSrc.includes("MAP3D_CAMERA_MAX_POLAR_ANGLE"));

// --- 14. Scroll trap and full screen (Dec 6, 2026, Freddy;
// full screen reworked the same day to the vocal booth pattern:
// the full screen element is the map CONTAINER, the outer div
// holding the whole map, the way the booth fullscreens its
// viewer card - never the plane alone) ---
// A swipe inside the plane must never move the page, and the
// plane carries a low-key full screen button that Esc exits.
// iPhone Safari has no element Full Screen API (requestFullscreen
// does not exist on a div, document.fullscreenEnabled is false,
// video only), so the button must fall back to a CSS full screen
// there, or it would be a silent no-op on the phone he checks
// the map on.
const globalsCss = readFileSync(new URL("../src/app/globals.css", import.meta.url).pathname, "utf8");
check(
  "scroll: the plane traps touchmove and wheel with non-passive listeners that preventDefault and stopPropagation",
  map3dSrc.includes('el.addEventListener("touchmove", trap, { passive: false })') &&
    map3dSrc.includes('el.addEventListener("wheel", trap, { passive: false })') &&
    map3dSrc.includes("e.preventDefault();") &&
    map3dSrc.includes("e.stopPropagation();"),
);
check(
  "scroll: the trap listeners are removed on cleanup",
  map3dSrc.includes('el.removeEventListener("touchmove", trap)') && map3dSrc.includes('el.removeEventListener("wheel", trap)'),
);
check(
  "scroll: the plane rule carries overscroll-behavior contain so a swipe at a cap cannot chain into a page scroll",
  globalsCss.includes("overscroll-behavior: contain"),
);
check(
  "scroll: touch-action none is still set on the plane and the canvas",
  map3dSrc.includes('style={{ touchAction: "none", position: "relative" }}') &&
    globalsCss.includes(".map-plane canvas { display: block; width: 100%; height: 100%; touch-action: none; }"),
);
check(
  "fullscreen: a low-key button sits inside the plane with a Full screen / Exit full screen label",
  map3dSrc.includes('className="map-fullscreen-btn"') &&
    map3dSrc.includes('aria-label={isFullscreen ? "Exit full screen" : "Full screen"}') &&
    map3dSrc.includes('aria-pressed={isFullscreen}'),
);
check(
  "fullscreen: the button stops pointer events so tapping it never selects or deselects a node",
  map3dSrc.includes("onPointerDown={(e) => e.stopPropagation()}") &&
    map3dSrc.includes("onPointerUp={(e) => e.stopPropagation()}"),
);
check(
  "fullscreen: native requestFullscreen is tried first, with the webkit prefix for older Safari",
  map3dSrc.includes("requestFullscreen") && map3dSrc.includes("webkitRequestFullscreen"),
);
check(
  "fullscreen: a rejected native request falls back to the CSS full screen instead of doing nothing",
  map3dSrc.includes(".catch(() => enterFallbackFullscreen())"),
);
check(
  "fullscreen: the full screen element is the map container, never the plane alone",
  map3dSrc.includes("const containerRef = useRef<HTMLDivElement | null>(null);") &&
    map3dSrc.includes("ref={containerRef}") &&
    map3dSrc.includes("const el = containerRef.current;") &&
    !map3dSrc.includes("map-fullscreen-fallback\" : \"map-plane\"") &&
    !map3dSrc.includes('className={fallbackFullscreen ? "map-plane map-fullscreen-fallback" : "map-plane"}'),
);
check(
  "fullscreen: in full screen the container takes the clean class, which hides every chrome element and lets the plane flex to fill it",
  map3dSrc.includes('"map-container map-fullscreen-clean"') &&
    map3dSrc.includes("map-clean-hide") &&
    globalsCss.includes(".map-container.map-fullscreen-clean > .map-clean-hide { display: none; }") &&
    globalsCss.includes(".map-container.map-fullscreen-clean .map-track-detail { display: none; }") &&
    globalsCss.includes(".map-container.map-fullscreen-clean .map-plane { flex: 1 1 auto; min-height: 0; height: auto; border: none; border-radius: 0; }"),
);
check(
  "fullscreen: the fallback is a fixed full-viewport container at 100dvh with the page scroll locked by a body class (booth pattern)",
  globalsCss.includes(".map-container.map-fullscreen-fallback { position: fixed; inset: 0; z-index: 2147483000; display: flex; flex-direction: column; width: 100%; height: 100dvh; background: #17222b; overflow: hidden; }") &&
    globalsCss.includes("body.map-fs-lock { overflow: hidden; }") &&
    map3dSrc.includes('document.body.classList.add("map-fs-lock")') &&
    map3dSrc.includes('document.body.classList.remove("map-fs-lock")'),
);
check(
  "fullscreen: native :fullscreen fills the screen in CSS too, on the container",
  globalsCss.includes(".map-container:fullscreen, .map-container:-webkit-full-screen { display: flex; flex-direction: column; width: 100%; height: 100%; background: #17222b; }"),
);
check(
  "fullscreen: the booth 450 ms safety net - no fullscreenchange after a native request falls back to the overlay",
  map3dSrc.includes("enteringRef") &&
    map3dSrc.includes("}, 450);") &&
    map3dSrc.includes("if (enteringRef.current && !document.fullscreenElement"),
);
check(
  "fullscreen: Esc exits full screen before deselecting, and the fallback listens for Esc at the document level",
  map3dSrc.includes("if (isFullscreen) {") &&
    map3dSrc.includes("exitFullscreen();") &&
    map3dSrc.includes('document.addEventListener("keydown", onKey, true)'),
);
check(
  "fullscreen: native fullscreenchange keeps the button label in sync when Esc exits native full screen",
  map3dSrc.includes('document.addEventListener("fullscreenchange", onChange)') &&
    map3dSrc.includes("document.fullscreenElement === containerRef.current"),
);
check(
  "fullscreen: the button is low-key (translucent dark, quiet at rest) with a 44 px tap target",
  globalsCss.includes("background: rgba(23, 34, 43, 0.55)") &&
    globalsCss.includes("opacity: 0.55") &&
    globalsCss.includes(".map-fullscreen-btn { position: absolute; top: 10px; right: 10px; z-index: 5;") &&
    globalsCss.includes("width: 44px; height: 44px; min-height: 44px;"),
);
check(
  "fullscreen: the hint tells the user swiping never scrolls the page and Esc leaves full screen",
  map3dSrc.includes("Swiping inside the map never scrolls the page.") && map3dSrc.includes("Esc to deselect or to leave full screen."),
);

console.log(failures === 0 ? `\nPASS ${total}/${total}` : `\n${failures} test(s) FAILED out of ${total}.`);
process.exit(failures === 0 ? 0 : 1);
