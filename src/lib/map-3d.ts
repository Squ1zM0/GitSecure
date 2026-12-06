// 3-D node map math (GitSecure 3-D map, Dec 5, 2026).
//
// Pure functions only - no DOM, no three.js import - so the lift,
// orbit, projection, picking and traversal math can be unit-tested
// without a browser. The component (src/components/Map3D.tsx) owns
// rendering and event wiring and calls into this module.
//
// The 3-D view LIFTS the proven 2-D sector positions into 3-D; it
// never computes a fresh layout, so the sector grouping guarantees
// from computeSectorLayout survive. 2-D world: 480x480, centre
// (240, 240); rings findings 225, posture 185, files 140, repo 0.
//
// Lift rule (three.js y-up): angle theta = atan2(y - 240, x - 240),
// horizontal radius r = distance from the centre, height h by node
// kind (files -45, posture 0, findings +45, repo 0), position
// (r * cos(theta), h, r * sin(theta)). The repo node sits at
// (0, 0, 0).
//
// The pivot is the centroid (mean) of all node positions, computed
// per report from the actual nodes. It is the centre, not a corner,
// and it does not move when a node is selected.
//
// Re-exported from map-view.ts so the component and the tests import
// one module: neighboursOf, traverseStep, traverseBack,
// edgeLabelText, MAP_CATEGORY_META, MAP_CATEGORY_ORDER, cappedSlice.

export {
  MAP_CATEGORY_META,
  MAP_CATEGORY_ORDER,
  MAP_MAX_FILE_NODES,
  MAP_MAX_POSTURE_NODES,
  MAP_MAX_SECRET_NODES,
  cappedSlice,
  categoryMeta,
  edgeLabelText,
  neighboursOf,
  traverseBack,
  traverseStep,
} from "./map-view";
export type { EdgeKind, MapCategory } from "./map-view";

/** A point in 3-D world units (three.js y-up). */
export interface Vec3 {
  x: number;
  y: number;
  z: number;
}

/** Node kinds the lift knows: height is decided by kind. */
export type Map3DNodeKind = "repo" | "finding" | "posture" | "file";

/** Height in world units by node kind (see the lift rule above). */
export const MAP3D_HEIGHTS: Record<Map3DNodeKind, number> = {
  file: -45,
  posture: 0,
  finding: 45,
  repo: 0,
};

/** Centre of the 2-D sector world the lift reads from. */
export const MAP3D_WORLD_CENTRE = { x: 240, y: 240 };

/** Perspective field of view in degrees. */
export const MAP3D_FOV_DEGREES = 50;

/** Polar clamp: the camera never flips under the floor. */
export const MAP3D_POLAR_MIN = 0.15 * Math.PI;
export const MAP3D_POLAR_MAX = 0.85 * Math.PI;

/** Camera distance clamp, as a multiple of the initial distance. */
export const MAP3D_DISTANCE_MIN_FACTOR = 0.5;
export const MAP3D_DISTANCE_MAX_FACTOR = 3;

/** Tap selection radius on screen, in px. */
export const MAP3D_PICK_THRESHOLD_PX = 28;

function clampNumber(v: number, lo: number, hi: number): number {
  return Math.min(Math.max(v, lo), hi);
}

/**
 * Sector angle of a 2-D position, in radians, measured from the
 * world centre: atan2(y - 240, x - 240).
 */
export function sectorAngle(p: { x: number; y: number }): number {
  return Math.atan2(p.y - MAP3D_WORLD_CENTRE.y, p.x - MAP3D_WORLD_CENTRE.x);
}

/** Horizontal distance of a 2-D position from the world centre. */
export function sectorRadius(p: { x: number; y: number }): number {
  return Math.hypot(p.x - MAP3D_WORLD_CENTRE.x, p.y - MAP3D_WORLD_CENTRE.y);
}

/**
 * Lift one 2-D sector position into 3-D: same angle, same ring
 * radius, height by node kind. The repo node (radius 0) lands at
 * the origin.
 */
export function liftTo3D(p: { x: number; y: number }, kind: Map3DNodeKind): Vec3 {
  const theta = sectorAngle(p);
  const r = sectorRadius(p);
  return { x: r * Math.cos(theta), y: MAP3D_HEIGHTS[kind], z: r * Math.sin(theta) };
}

/**
 * Lift a whole position map. kindOf decides the height of each
 * node id; ids it does not recognise lift as files is never
 * assumed - the caller must name every kind, and an unknown id
 * throws so a missing kind is caught in tests, not silently
 * flattened.
 */
export function liftPositions(
  positions: ReadonlyMap<string, { x: number; y: number }>,
  kindOf: (id: string) => Map3DNodeKind,
): Map<string, Vec3> {
  const out = new Map<string, Vec3>();
  for (const [id, p] of positions) out.set(id, liftTo3D(p, kindOf(id)));
  return out;
}

/**
 * Centroid (mean) of all node positions. Empty input returns the
 * origin - the caller always passes at least the repo node, so an
 * empty centroid means an empty map, not a hidden assumption.
 */
export function centroid(points: Iterable<Vec3>): Vec3 {
  let x = 0;
  let y = 0;
  let z = 0;
  let n = 0;
  for (const p of points) {
    x += p.x;
    y += p.y;
    z += p.z;
    n++;
  }
  if (n === 0) return { x: 0, y: 0, z: 0 };
  return { x: x / n, y: y / n, z: z / n };
}

/** Clamp a polar angle so the view never flips under the floor. */
export function clampPolar(polar: number): number {
  return clampNumber(polar, MAP3D_POLAR_MIN, MAP3D_POLAR_MAX);
}

/** Clamp a camera distance to 0.5x-3x the initial distance. */
export function clampDistance(distance: number, initialDistance: number): number {
  return clampNumber(distance, initialDistance * MAP3D_DISTANCE_MIN_FACTOR, initialDistance * MAP3D_DISTANCE_MAX_FACTOR);
}

/**
 * Orbit state: the camera sits on a sphere around the pivot.
 * azimuth is the horizontal angle (radians, measured the same way
 * as a node's sector angle, so a node's theta IS the azimuth that
 * faces it), polar is the angle down from straight above, distance
 * is the sphere radius, pivot is the centroid and never moves.
 */
export interface OrbitState {
  azimuth: number;
  polar: number;
  distance: number;
  pivot: Vec3;
}

/**
 * Camera position and look-at for an orbit state. The camera sits
 * at pivot + distance * (sin(polar) * cos(azimuth), cos(polar),
 * sin(polar) * sin(azimuth)) and always looks at the pivot.
 */
export function orbitToCamera(orbit: OrbitState): { position: Vec3; lookAt: Vec3 } {
  const sp = Math.sin(orbit.polar);
  return {
    position: {
      x: orbit.pivot.x + orbit.distance * sp * Math.cos(orbit.azimuth),
      y: orbit.pivot.y + orbit.distance * Math.cos(orbit.polar),
      z: orbit.pivot.z + orbit.distance * sp * Math.sin(orbit.azimuth),
    },
    lookAt: { ...orbit.pivot },
  };
}

/**
 * One swipe step: horizontal swipe changes azimuth, vertical swipe
 * changes polar (clamped), distance and pivot are untouched. dx/dy
 * are screen px; the 0.005 rad/px rate matches a full 360-degree
 * spin in about a 1250px drag. The sign follows the drag: swiping
 * right turns the structure the same way a rightward drag turns a
 * globe under the finger.
 */
export function orbitFromSwipe(orbit: OrbitState, dx: number, dy: number): OrbitState {
  return {
    azimuth: orbit.azimuth - dx * 0.005,
    polar: clampPolar(orbit.polar + dy * 0.005),
    distance: orbit.distance,
    pivot: orbit.pivot,
  };
}

/**
 * The azimuth that faces a node: the horizontal direction from the
 * pivot to the node, as an angle. When the node sits on the pivot
 * (the repo node, or a node at the centroid) there is no direction,
 * so the current azimuth is kept - selecting the repo node never
 * spins the camera.
 */
export function faceNodeAzimuth(nodePos: Vec3, pivot: Vec3, currentAzimuth: number): number {
  const dx = nodePos.x - pivot.x;
  const dz = nodePos.z - pivot.z;
  if (Math.hypot(dx, dz) < 1e-9) return currentAzimuth;
  return Math.atan2(dz, dx);
}

/**
 * Shortest signed angular step from one azimuth to another, in
 * (-PI, PI]. Used to ease the camera the short way round when a
 * selection faces a node on the far side.
 */
export function shortestAngleDelta(from: number, to: number): number {
  let d = (to - from) % (2 * Math.PI);
  if (d > Math.PI) d -= 2 * Math.PI;
  if (d <= -Math.PI) d += 2 * Math.PI;
  return d;
}

/**
 * Linear interpolation between two orbit states, taking the short
 * way round in azimuth. t = 0 returns `from`, t = 1 returns `to`
 * (with azimuth normalised to the short path, not the raw target).
 */
export function lerpOrbit(from: OrbitState, to: OrbitState, t: number): OrbitState {
  return {
    azimuth: from.azimuth + shortestAngleDelta(from.azimuth, to.azimuth) * t,
    polar: from.polar + (to.polar - from.polar) * t,
    distance: from.distance + (to.distance - from.distance) * t,
    pivot: { ...from.pivot },
  };
}

/** Minimal camera description for projection and picking. */
export interface CameraPose {
  position: Vec3;
  lookAt: Vec3;
}

export interface ViewportSize {
  width: number;
  height: number;
}

function sub(a: Vec3, b: Vec3): Vec3 {
  return { x: a.x - b.x, y: a.y - b.y, z: a.z - b.z };
}

function dot(a: Vec3, b: Vec3): number {
  return a.x * b.x + a.y * b.y + a.z * b.z;
}

function cross(a: Vec3, b: Vec3): Vec3 {
  return { x: a.y * b.z - a.z * b.y, y: a.z * b.x - a.x * b.z, z: a.x * b.y - a.y * b.x };
}

function normalise(v: Vec3): Vec3 {
  const len = Math.hypot(v.x, v.y, v.z) || 1;
  return { x: v.x / len, y: v.y / len, z: v.z / len };
}

/**
 * Project a 3-D point to screen x/y at a viewport size, perspective
 * with the given vertical field of view (default 50 degrees). The
 * screen origin is the top-left corner, y grows downward. A point
 * behind the camera (or exactly on it) returns null - it cannot be
 * drawn or picked.
 */
export function projectToScreen(
  point: Vec3,
  camera: CameraPose,
  viewport: ViewportSize,
  fovDegrees = MAP3D_FOV_DEGREES,
): { x: number; y: number } | null {
  if (!(viewport.width > 0) || !(viewport.height > 0)) return null;
  const forward = normalise(sub(camera.lookAt, camera.position));
  const right = normalise(cross(forward, { x: 0, y: 1, z: 0 }));
  const up = cross(right, forward);
  const v = sub(point, camera.position);
  const zc = dot(v, forward);
  if (!(zc > 0)) return null;
  const tanHalf = Math.tan(((fovDegrees * Math.PI) / 180) / 2);
  const aspect = viewport.width / viewport.height;
  const ndcX = dot(v, right) / (zc * tanHalf * aspect);
  const ndcY = dot(v, up) / (zc * tanHalf);
  return { x: ((ndcX + 1) / 2) * viewport.width, y: ((1 - ndcY) / 2) * viewport.height };
}

/**
 * Tap selection: project every node and return the id of the
 * nearest node whose screen position lies within `thresholdPx` of
 * the tap point. Outside the threshold, or with no nodes in front
 * of the camera, returns null. Ties keep the first node in order.
 */
export function pickNode(
  screenPoint: { x: number; y: number },
  nodes: readonly { id: string; position: Vec3 }[],
  camera: CameraPose,
  viewport: ViewportSize,
  thresholdPx = MAP3D_PICK_THRESHOLD_PX,
  fovDegrees = MAP3D_FOV_DEGREES,
): string | null {
  let bestId: string | null = null;
  let bestDist = thresholdPx;
  for (const node of nodes) {
    const p = projectToScreen(node.position, camera, viewport, fovDegrees);
    if (!p) continue;
    const d = Math.hypot(p.x - screenPoint.x, p.y - screenPoint.y);
    if (d <= bestDist) {
      bestDist = d;
      bestId = node.id;
    }
  }
  return bestId;
}

/**
 * Bounding sphere of the node structure: centre is the centroid,
 * radius is the farthest node from it. The initial camera distance
 * fits this sphere with a margin, so the whole structure is in
 * frame at fit.
 */
export function boundingSphere(points: Iterable<Vec3>): { centre: Vec3; radius: number } {
  const list = [...points];
  const centre = centroid(list);
  let radius = 0;
  for (const p of list) radius = Math.max(radius, Math.hypot(p.x - centre.x, p.y - centre.y, p.z - centre.z));
  return { centre, radius };
}

/**
 * Initial camera distance for a bounding sphere: the distance at
 * which the sphere just fits the field of view, times a margin
 * (default 1.2, so the structure has breathing room). A
 * zero-radius sphere (a single node) still gets a usable distance.
 *
 * The fit is against the NARROWER of the vertical and horizontal
 * fields of view: on a portrait phone (aspect below 1) the
 * horizontal field is narrower, so fitting to the vertical field
 * alone would push the outer nodes off the left and right edges.
 * Pass the viewport aspect (width / height); it defaults to 1, a
 * square viewport, where both fields agree.
 */
export function initialCameraDistance(
  sphere: { centre: Vec3; radius: number },
  fovDegrees = MAP3D_FOV_DEGREES,
  margin = 1.2,
  aspect = 1,
): number {
  const tanHalf = Math.tan(((fovDegrees * Math.PI) / 180) / 2) * Math.min(1, aspect);
  return Math.max(100, ((sphere.radius / tanHalf) * margin) || 100);
}
