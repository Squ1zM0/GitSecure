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
export const MAP3D_FOV_DEGREES = 42;

/**
 * Orbit camera (Unistrut builder camera spec, applied Dec 6, 2026):
 * one THREE.OrbitControls instance orbits the PerspectiveCamera
 * around controls.target. Drag rotates the camera around the
 * target; wheel / pinch dollies; right-drag / two-finger pans.
 * Only the settings below are overridden; enablePan, enableZoom,
 * zoomSpeed, panSpeed, mouseButtons, touches, autoRotate and
 * screenSpacePanning all stay at the OrbitControls defaults.
 */
export const MAP3D_CAMERA_NEAR = 0.1;
/**
 * Far plane: the builder's 500 is in inches for brackets tens of
 * inches across, so it is scaled by the same 15x factor as the
 * dolly limits below (500 x 15 = 7500). The literal 500 would clip
 * the whole structure, which sits about 700 units from the camera
 * at fit and can dolly out to 2400. 7500 clears the farthest
 * camera position (2400) plus the structure radius (about 250)
 * with room to spare.
 */
export const MAP3D_CAMERA_FAR = 7500;
export const MAP3D_CAMERA_DAMPING_FACTOR = 0.08;
export const MAP3D_CAMERA_ROTATE_SPEED = 0.5;
/**
 * Polar cap: 99 deg, so the camera can dip 9 deg below horizontal
 * but never goes under the floor. No minimum polar angle is set
 * (top-down allowed) and no azimuth limits (full 360 deg).
 */
export const MAP3D_CAMERA_MAX_POLAR_ANGLE = Math.PI * 0.55;
/**
 * Parked polar cap: while a single node is selected (detail panel
 * open, the analog of the builder's Fittings view) the cap relaxes
 * so the camera can swing almost fully under the node; it restores
 * to MAP3D_CAMERA_MAX_POLAR_ANGLE on deselect.
 */
export const MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED = Math.PI * 0.98;
/** Default framing direction (normalised at use). */
export const MAP3D_CAMERA_FRAMING_DIRECTION = { x: 0.75, y: 0.55, z: 0.85 };
/**
 * Dolly limits, scaled from the builder's 8/160 inches. The
 * builder's brackets are tens of inches across; take a typical
 * bracket span as 32 inches against the map's 480-unit world, a
 * 15x scale factor, so 8 in becomes 120 world units and 160 in
 * becomes 2400. At 120 the camera sits close enough to fill a
 * good part of the frame with a single node (node radii 9-30);
 * at 2400 the whole 480-unit structure is in frame with room.
 */
export const MAP3D_CAMERA_DISTANCE_SCALE = 15;
export const MAP3D_CAMERA_MIN_DISTANCE = 8 * MAP3D_CAMERA_DISTANCE_SCALE;
export const MAP3D_CAMERA_MAX_DISTANCE = 160 * MAP3D_CAMERA_DISTANCE_SCALE;
/** Tap-vs-drag selection thresholds (builder values). */
export const MAP3D_TAP_MOVE_THRESHOLD_PX = 8;
export const MAP3D_TAP_MAX_MS = 700;

/**
 * 3-D environment background, matching the vocal booth 3-D viewer
 * exactly (Dec 5, 2026): a SOLID colour, not a gradient and not an
 * environment image. The map container behind the canvas carries
 * this colour in both light and dark mode (the 3-D environment is
 * the scene, not the page chrome), and the renderer stays
 * transparent so it shows through. Hex form for three.js, CSS form
 * for the container rule.
 */
export const MAP3D_ENV_BACKGROUND_HEX = 0x17222b;
export const MAP3D_ENV_BACKGROUND_CSS = "#17222b";

/** Scene fog, matching the vocal booth viewer exactly. */
export const MAP3D_FOG = { color: 0x17222b, near: 380, far: 20000 };

/**
 * Floor grid, matching the vocal booth viewer exactly: 220 world
 * units across, 55 divisions (4-unit cells), centre lines
 * #5a6672, grid lines #2e343b, at y = -1.12, transparent at
 * opacity 0.32. Subtle on purpose, so it never fights the nodes.
 */
export const MAP3D_GRID = {
  size: 220,
  divisions: 55,
  centerColor: 0x5a6672,
  gridColor: 0x2e343b,
  opacity: 0.32,
  y: -1.12,
};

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

// --- OrbitControls camera framing ---------------------------------
// The live camera is a THREE.OrbitControls orbit around
// controls.target. The target is the world-bounds centre in x/z
// and 45% up the world height in y: the centroid, the middlemost
// point, the same pivot as the background work. It differs from
// the plain centroid (mean of the node positions) in two ways:
// the centroid's x/z are pulled by how many nodes sit on each
// side, while the bounds centre is the geometric middle whatever
// the counts are, and the centroid's y is the mean node height
// (skewed toward findings at +45 when a report has many of them),
// while the bounds formula always lands at -45 + 0.45 * 90 = -4.5.
// The bounds formula is the one the camera uses.

/** Axis-aligned bounds of a set of node positions. */
export function worldBounds(points: Iterable<Vec3>): {
  min: Vec3;
  max: Vec3;
  maxDim: number;
} {
  let minX = Infinity;
  let minY = Infinity;
  let minZ = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  let maxZ = -Infinity;
  let n = 0;
  for (const p of points) {
    minX = Math.min(minX, p.x);
    minY = Math.min(minY, p.y);
    minZ = Math.min(minZ, p.z);
    maxX = Math.max(maxX, p.x);
    maxY = Math.max(maxY, p.y);
    maxZ = Math.max(maxZ, p.z);
    n++;
  }
  if (n === 0) return { min: { x: 0, y: 0, z: 0 }, max: { x: 0, y: 0, z: 0 }, maxDim: 0 };
  return {
    min: { x: minX, y: minY, z: minZ },
    max: { x: maxX, y: maxY, z: maxZ },
    maxDim: Math.max(maxX - minX, maxY - minY, maxZ - minZ),
  };
}

/**
 * Orbit target for a set of node positions: world-bounds centre
 * in x and z, world min-y plus 0.45 * height in y. Empty input
 * returns the origin.
 */
export function cameraTarget(points: Iterable<Vec3>): Vec3 {
  const list = [...points];
  if (list.length === 0) return { x: 0, y: 0, z: 0 };
  const { min, max } = worldBounds(list);
  return {
    x: (min.x + max.x) / 2,
    y: min.y + 0.45 * (max.y - min.y),
    z: (min.z + max.z) / 2,
  };
}

/**
 * Bounding-sphere fit distance for the orbit camera: the distance
 * at which the sphere just fits the narrower of the vertical and
 * horizontal fields of view, times a 1.04 margin. vFov is
 * MAP3D_FOV_DEGREES (42 deg); the horizontal field follows from
 * the viewport aspect.
 */
export function cameraFitDistance(radius: number, fovDegrees = MAP3D_FOV_DEGREES, aspect = 1): number {
  const vHalf = ((fovDegrees * Math.PI) / 180) / 2;
  const hHalf = Math.atan(Math.tan(vHalf) * aspect);
  const half = Math.min(vHalf, hHalf);
  return (radius / Math.sin(half)) * 1.04;
}

/**
 * Default framing distance: the larger of maxDim * 1.55 + 10 and
 * the bounding-sphere fit distance, so the whole structure is in
 * frame at fit on any aspect.
 */
export function defaultCameraDistance(
  sphereRadius: number,
  maxDim: number,
  fovDegrees = MAP3D_FOV_DEGREES,
  aspect = 1,
): number {
  return Math.max(maxDim * 1.55 + 10, cameraFitDistance(sphereRadius, fovDegrees, aspect));
}

/**
 * Default camera position for a framing: target plus the framing
 * direction (normalised) times the distance.
 */
export function framingCameraPosition(target: Vec3, distance: number, direction = MAP3D_CAMERA_FRAMING_DIRECTION): Vec3 {
  const len = Math.hypot(direction.x, direction.y, direction.z) || 1;
  return {
    x: target.x + (direction.x / len) * distance,
    y: target.y + (direction.y / len) * distance,
    z: target.z + (direction.z / len) * distance,
  };
}
