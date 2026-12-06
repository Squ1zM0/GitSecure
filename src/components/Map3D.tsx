// 3-D node map (GitSecure 3-D map, Dec 5, 2026).
//
// The 3-D view REPLACES the 2-D UsageMap as the default map view.
// Same report data, same props as UsageMap, same selection and
// traversal semantics; only the rendering is new. The 2-D sector
// positions from computeSectorLayout are LIFTED into 3-D (see
// src/lib/map-3d.ts), never re-laid out, so the sector grouping
// guarantees survive.
//
// Interaction, as Freddy described it: drag/swipe spins the
// camera around the pivot (the centroid of the actual nodes,
// which never moves), wheel/pinch dollies the camera, tap
// selects a node (detail panel, same as the 2-D map). Selecting
// a node rotates the camera to face it WITHOUT moving the pivot.
// Traversal (next/previous neighbour, breadcrumb) reuses
// neighboursOf, traverseStep and traverseBack, same as the 2-D map.
//
// The camera is a CAMERA ORBIT, not a model rotation: one
// THREE.OrbitControls instance orbits the PerspectiveCamera
// around controls.target (Unistrut builder camera spec, Dec 6,
// 2026; constants in src/lib/map-3d.ts). Damping glides briefly
// after release. No zoom buttons: zoom is wheel/pinch dolly
// only. No press-and-hold menu exists on this map (checked Dec 6,
// 2026: no long-press, contextmenu or hold handler anywhere in
// src), so there is nothing to disable the controls for; the
// tap-vs-drag threshold is the builder's 8 px / 700 ms, and the
// pointer handlers carry a commented hook where a future hold
// menu would set controls.enabled = false while it is open.
//
// SCROLL TRAP (Dec 6, 2026, Freddy): a swipe inside the plane
// must never move the page. touch-action none alone was not
// enough on his phone, so the plane also carries non-passive
// touchmove and wheel listeners that preventDefault and
// stopPropagation (see the scroll-trap effect), and the plane
// rule carries overscroll-behavior contain, so a swipe that
// reaches a polar cap or a dolly limit still cannot chain into
// a page scroll. The listeners sit on the plane in the bubble
// phase, after OrbitControls has already read the gesture off
// the canvas, so trapping the page scroll never eats the orbit.
//
// FULL SCREEN (Dec 6, 2026, Freddy; reworked the same day to the
// vocal booth pattern): the full screen element is the map
// CONTAINER, the outer div holding the whole map, exactly the
// way the booth fullscreens its viewer card, not the canvas
// alone. A low-key button in the top-right corner of the plane
// toggles it, and Esc exits it. In full screen the container
// takes the booth's fs-clean class, which hides the intro copy,
// legend, toolbars, hint, breadcrumb and track detail, so the
// map plane is the only thing on screen and flexes to fill the
// container; the button stays visible in the plane to exit.
// Native element full screen is used where it exists (desktop,
// Android, iPad); iPhone Safari has no element Full Screen API
// at all (requestFullscreen does not exist on a div,
// document.fullscreenEnabled is false, video only), so there
// the button falls back to the booth's fixed-overlay class on
// the container (position fixed, inset 0, 100dvh, page scroll
// locked), and the same button or Esc exits it. A native-only
// button would be a silent no-op on the phone he checks the map
// on, so the fallback is the point, not a nicety. The booth's
// 450 ms safety net is copied too: if no fullscreenchange
// arrives after a native request, the fallback takes over, so
// the button always does something visible.
//
// Dropped in 3-D, with the reason (see the design doc): node
// dragging and pinning. In 3-D the node positions ARE the layout;
// dragging a node would break the sector grouping, and pinning is
// meaningless when nothing moves unless dragged.
//
// The component renders a same-size placeholder until it mounts, so
// the server render never touches WebGL; the three.js scene is built
// in an effect. Plain three.js, not @react-three/fiber. No
// auto-rotate ever: the structure moves only when the user swipes
// (or taps a control). Reduced motion snaps instead of easing.

"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import type { PostureIssue, SecretFinding, SecretUsage } from "@/lib/types";
import {
  MAP3D_CAMERA_DAMPING_FACTOR,
  MAP3D_CAMERA_FAR,
  MAP3D_CAMERA_FRAMING_DIRECTION,
  MAP3D_CAMERA_MAX_DISTANCE,
  MAP3D_CAMERA_MAX_POLAR_ANGLE,
  MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED,
  MAP3D_CAMERA_MIN_DISTANCE,
  MAP3D_CAMERA_NEAR,
  MAP3D_CAMERA_ROTATE_SPEED,
  MAP3D_FOG,
  MAP3D_FOV_DEGREES,
  MAP3D_GRID,
  MAP3D_PICK_THRESHOLD_PX,
  MAP3D_TAP_MAX_MS,
  MAP3D_TAP_MOVE_THRESHOLD_PX,
  MAP_CATEGORY_META,
  MAP_CATEGORY_ORDER,
  MAP_MAX_FILE_NODES,
  MAP_MAX_POSTURE_NODES,
  MAP_MAX_SECRET_NODES,
  cameraTarget,
  cappedSlice,
  categoryMeta,
  defaultCameraDistance,
  edgeLabelText,
  framingCameraPosition,
  liftPositions,
  neighboursOf,
  pickNode,
  traverseBack,
  traverseStep,
  worldBounds,
  type EdgeKind,
  type Map3DNodeKind,
  type MapCategory,
  type Vec3,
} from "@/lib/map-3d";
import {
  capNote,
  categoryLabel,
  categoryPolygonPoints,
  computeSectorLayout,
  filterByCategory,
  postureCategoryOf,
  type SectorLayoutParent,
} from "@/lib/map-view";

// --- local mirrors of the ReportLists helpers ----------------------
// These mirror getUsage, shortLabel and trackDetailSegments in
// src/components/ReportLists.tsx (same rules, same wording) so this
// module does not import the whole 2-D component file. A finding
// without `usage` (older report) renders exactly as before, never
// crashes. Only the redacted fragment ever appears, never a full
// secret, including in labels and detail text.

function getUsage(s: SecretFinding): SecretUsage | undefined {
  const u = (s as SecretFinding & { usage?: unknown }).usage;
  if (!u || typeof u !== "object") return undefined;
  const o = u as unknown as Record<string, unknown>;
  if (typeof o.deadEnd !== "boolean") return undefined;
  const refs = (v: unknown): { file: string; line: number }[] =>
    Array.isArray(v)
      ? v.filter(
          (r): r is { file: string; line: number } =>
            !!r && typeof r === "object" && typeof (r as { file: unknown }).file === "string" && typeof (r as { line: unknown }).line === "number",
        )
      : [];
  const by = refs(o.referencedBy);
  const byTests = refs(o.referencedByTests);
  return {
    referencedBy: by,
    referencedByTotal: typeof o.referencedByTotal === "number" ? o.referencedByTotal : by.length,
    referencedByTests: byTests,
    referencedByTestsTotal: typeof o.referencedByTestsTotal === "number" ? o.referencedByTestsTotal : byTests.length,
    deadEnd: o.deadEnd,
    historyOnly: o.historyOnly === true ? true : undefined,
  };
}

/** A file label that never clips mid-word with no sign it was cut.
 *  Basenames of 14 chars or fewer render whole; longer ones keep
 *  the head and the tail (extension included) with an ellipsis in
 *  the middle. */
function shortLabel(file: string): string {
  const base = file.split("/").pop() ?? file;
  if (base.length <= 14) return base;
  return `${base.slice(0, 8)}…${base.slice(-5)}`;
}

/** The "Used by" segments for the usage-map track detail - one
 *  segment per list that actually has entries. */
function trackDetailSegments(usage: SecretUsage): string[] {
  const segments: string[] = [];
  const nonTest = usage.referencedBy.slice(0, 10).map((r) => `${r.file}:${r.line}`);
  const tests = usage.referencedByTests.slice(0, 10).map((r) => `${r.file}:${r.line}`);
  if (nonTest.length > 0) segments.push(`Used by: ${nonTest.join(", ")}`);
  if (tests.length > 0) segments.push(`in tests: ${tests.join(", ")}`);
  return segments;
}

type Indexed<T> = { item: T; idx: number };

function withIndex<T>(items: T[]): Indexed<T>[] {
  return items.map((item, idx) => ({ item, idx }));
}

// --- colours --------------------------------------------------------
// Dark mode colours per category: the 12 categories keep distinct
// shapes AND distinct colours, so the shape survives dark mode,
// dimming, and colour blindness. Light values pair with the light
// theme, dark values with prefers-color-scheme: dark. The site has
// no per-category palette in CSS (the 2-D map draws shapes in the
// accent colour), so this palette is the 3-D map's own.

const CATEGORY_COLORS: Record<string, { light: string; dark: string }> = {
  secrets: { light: "#0b6e4f", dark: "#4cc38a" },
  "code-risk": { light: "#b3541e", dark: "#e08a4c" },
  actions: { light: "#5b5fc7", dark: "#9a9ef0" },
  container: { light: "#0e7c86", dark: "#4fb3bd" },
  "exposed-file": { light: "#a83232", dark: "#e07070" },
  "install-script": { light: "#8a6d00", dark: "#d9b84a" },
  "web-config": { light: "#6a4fa3", dark: "#a78bda" },
  ci: { light: "#2f6fb2", dark: "#6ea8e0" },
  tls: { light: "#2e7d32", dark: "#6fbf73" },
  xss: { light: "#c2185b", dark: "#e87aa5" },
  logging: { light: "#5d4037", dark: "#a1887f" },
  hygiene: { light: "#616161", dark: "#9e9e9e" },
  // Phase 22 categories (landed Dec 5, 2026 with the parallel
  // iac/k8s/supply workstream): distinct colours; the shapes in
  // MAP_CATEGORY_META carry the distinction, as with the rest.
  iac: { light: "#4a6b0f", dark: "#a8c66c" },
  k8s: { light: "#1565c0", dark: "#64b5f6" },
  supply: { light: "#6a1b9a", dark: "#ba68c8" },
  file: { light: "#757575", dark: "#b0b0ae" },
  repo: { light: "#0b6e4f", dark: "#4cc38a" },
};

const EDGE_COLORS: Record<EdgeKind, { light: string; dark: string }> = {
  code: { light: "#0b6e4f", dark: "#4cc38a" },
  test: { light: "#8a8a80", dark: "#7a7a72" },
  own: { light: "#a9a9a0", dark: "#4a4c48" },
  found: { light: "#0b6e4f", dark: "#4cc38a" },
};

const DIM_COLOR = { light: "#c9c9c4", dark: "#555753" };
const LABEL_HALO = { light: "#ffffff", dark: "#1e1f1e" };

function themeColor(pair: { light: string; dark: string }, isDark: boolean): string {
  return isDark ? pair.dark : pair.light;
}

/** The legend glyph for one map category - the same shape the
 *  scene draws for its nodes (circle for secrets, polygon per
 *  posture category), so the legend explains the shape, not just
 *  the name. Rendered at 14x14 in the legend row. */
function CategoryGlyph({ category }: { category: MapCategory }) {
  const meta = categoryMeta(category);
  if (meta.sides === 0) {
    return (
      <svg width={14} height={14} viewBox="0 0 14 14" aria-hidden="true">
        <circle cx={7} cy={7} r={5.5} fill="none" stroke="currentColor" strokeWidth={1.5} />
      </svg>
    );
  }
  return (
    <svg width={14} height={14} viewBox="0 0 14 14" aria-hidden="true">
      <polygon points={categoryPolygonPoints(meta.sides, meta.rotation, 7, 7, 5.5)} fill="none" stroke="currentColor" strokeWidth={1.5} />
    </svg>
  );
}

// --- three.js helpers ------------------------------------------------

/** Map the 2-D polygon sides to a 3-D geometry. Every geometry has
 *  extent about 1, so the instance scale is the node radius. */
function geometryForSides(sides: number): THREE.BufferGeometry {
  if (sides === 0) return new THREE.SphereGeometry(1, 24, 16);
  if (sides === 3) return new THREE.TetrahedronGeometry(1);
  if (sides === 4) return new THREE.BoxGeometry(2, 2, 2);
  if (sides === 5) return new THREE.ConeGeometry(1, 2, 5);
  if (sides === 6) return new THREE.OctahedronGeometry(1);
  if (sides === 7) return new THREE.ConeGeometry(1, 2, 7);
  if (sides === 8) return new THREE.CylinderGeometry(1, 1, 2, 8);
  // Any other sides count (9, 10, ...) renders as a cone with that
  // many segments, so a new category's shape stays true to its
  // sides count instead of falling back to a 9-sided cone.
  return new THREE.ConeGeometry(1, 2, Math.max(3, sides));
}

/** A text sprite: canvas-drawn text with a halo so an edge passing
 *  behind it cannot strike the text through. Depth test off, so
 *  labels read like the 2-D map labels. */
function makeLabelSprite(text: string, color: string, halo: string, worldHeight: number): THREE.Sprite {
  const pad = 16;
  const font = "600 30px system-ui, sans-serif";
  const measure = document.createElement("canvas").getContext("2d")!;
  measure.font = font;
  const textW = Math.ceil(measure.measureText(text).width);
  const cv = document.createElement("canvas");
  cv.width = textW + pad * 2;
  cv.height = 46;
  const ctx = cv.getContext("2d")!;
  ctx.font = font;
  ctx.textBaseline = "middle";
  ctx.textAlign = "center";
  ctx.lineWidth = 7;
  ctx.strokeStyle = halo;
  ctx.lineJoin = "round";
  ctx.strokeText(text, cv.width / 2, cv.height / 2 + 1);
  ctx.fillStyle = color;
  ctx.fillText(text, cv.width / 2, cv.height / 2 + 1);
  const tex = new THREE.CanvasTexture(cv);
  tex.colorSpace = THREE.SRGBColorSpace;
  const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthTest: false });
  const sprite = new THREE.Sprite(mat);
  sprite.scale.set(worldHeight * (cv.width / cv.height), worldHeight, 1);
  sprite.renderOrder = 10;
  return sprite;
}

function disposeSprite(sprite: THREE.Sprite): void {
  const mat = sprite.material as THREE.SpriteMaterial;
  mat.map?.dispose();
  mat.dispose();
}

interface NodeRecord {
  id: string;
  kind: Map3DNodeKind;
  category: MapCategory | "file" | "repo";
  position: Vec3;
  radius: number;
  /** In-node code ("S1", "CR1") for finding and posture nodes. */
  code: string | null;
  /** Always-shown label (file shortLabel, "This repo"). */
  label: string | null;
}

interface MapEdge3D {
  key: string;
  findingIdx: number;
  postureIdx?: number;
  title?: string;
  fromId: string;
  toId: string;
  kind: EdgeKind;
  refFile: string;
  refLine: number;
  from: Vec3;
  to: Vec3;
}

interface SceneHandle {
  renderer: THREE.WebGLRenderer;
  scene: THREE.Scene;
  camera: THREE.PerspectiveCamera;
  controls: OrbitControls;
  grid: THREE.GridHelper;
  groups: { mesh: THREE.InstancedMesh; records: NodeRecord[] }[];
  repoMesh: THREE.Mesh;
  solidLines: THREE.LineSegments;
  dashedLines: THREE.LineSegments;
  labelGroup: THREE.Group;
  dispose: () => void;
}

export function Map3D({
  findings,
  posture = [],
  byFile,
  onSelectFile,
  onShowFinding,
  showDetail = false,
}: {
  findings: Indexed<SecretFinding>[];
  posture?: PostureIssue[];
  byFile: { file: string; count: number }[];
  onSelectFile: (file: string) => void;
  onShowFinding?: (idx: number) => void;
  showDetail?: boolean;
}) {
  const [mounted, setMounted] = useState(false);
  const [selected, setSelected] = useState<{ type: "node"; id: string } | null>(null);
  const [path, setPath] = useState<string[]>(["repo"]);
  const [neighbourIdx, setNeighbourIdx] = useState(0);
  const [hiddenCats, setHiddenCats] = useState<Set<MapCategory>>(new Set());
  const [reducedMotion, setReducedMotion] = useState(false);
  const [isDark, setIsDark] = useState(false);
  // Zoomed bucket: finding captions and test edges appear when the
  // camera is closer than 0.8x the initial distance, mirroring the
  // 2-D rule (captions and test edges appear past zoom 1.5).
  const [zoomed, setZoomed] = useState(false);
  // Container size, measured after mount: the fit distance depends
  // on the viewport aspect (portrait phones fit to the narrower
  // horizontal field). Starts at the server-render default.
  const [viewport, setViewport] = useState({ w: 640, h: 420 });
  // Full screen: native element full screen where the browser
  // has it, CSS fallback full screen where it does not (iPhone
  // Safari, see the header comment). Either one sets isFullscreen.
  const [nativeFullscreen, setNativeFullscreen] = useState(false);
  const [fallbackFullscreen, setFallbackFullscreen] = useState(false);
  const isFullscreen = nativeFullscreen || fallbackFullscreen;

  const planeRef = useRef<HTMLDivElement | null>(null);
  // The full screen element: the map container, the outer div
  // holding the whole map (booth viewer-card pattern), never the
  // plane alone.
  const containerRef = useRef<HTMLDivElement | null>(null);
  // A native request is in flight (booth's 450 ms safety net):
  // if no fullscreenchange arrives, the fallback takes over.
  const enteringRef = useRef(false);
  const sceneRef = useRef<SceneHandle | null>(null);
  const controlsRef = useRef<OrbitControls | null>(null);
  // Last camera pose, kept across scene rebuilds (theme change,
  // resize) so a rebuild never snaps the camera back. Only a
  // reframe (see framedSigRef) or Reset view replaces it.
  const cameraPoseRef = useRef<{ position: Vec3; target: Vec3 } | null>(null);
  // Node-set signature the camera was last framed for. A reframe
  // happens only when this signature changes (node set change),
  // when the selection context changes, or when Reset view is
  // pressed; never on data tweaks that leave the node set alone.
  const framedSigRef = useRef("");
  const resetRequestedRef = useRef(false);
  // Latest framing (target + fit distance) for Reset view and
  // for the render loop's zoom bucket.
  const framingRef = useRef<{ target: Vec3; distance: number }>({ target: { x: 0, y: 0, z: 0 }, distance: 700 });
  const pressRef = useRef({ time: 0, x: 0, y: 0, moved: false });
  const zoomedRef = useRef(false);
  const showDetailRef = useRef(showDetail);
  const interactedRef = useRef(false);
  // Mirrors the current selection for the scene-build effect, so
  // a rebuild applies the parked polar cap when a node is parked.
  const selectedRef = useRef<{ type: "node"; id: string } | null>(null);

  useEffect(() => {
    setMounted(true);
  }, []);
  // Measure the plane once it exists; the fit distance follows the
  // measured aspect. A resize after the first interaction never
  // snaps the camera back (the orbit refs are only reset by the
  // scene build, which re-runs on data, not on resize alone).
  useEffect(() => {
    if (!mounted) return;
    const el = planeRef.current;
    if (!el) return;
    const measure = () => {
      const w = el.clientWidth || 640;
      const h = el.clientHeight || 420;
      setViewport((v) => (v.w === w && v.h === h ? v : { w, h }));
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [mounted]);
  // Scroll trap: non-passive touchmove and wheel listeners on the
  // plane that swallow the gesture for the page. They run in the
  // bubble phase, after OrbitControls has already handled the same
  // gesture on the canvas, so the orbit still works and only the
  // page scroll is blocked. touch-action none is the first line of
  // defence; this is the one that actually holds on iPhone Safari,
  // where a vertical swipe at a polar cap or dolly limit used to
  // chain into scrolling the page up and down.
  useEffect(() => {
    if (!mounted) return;
    const el = planeRef.current;
    if (!el) return;
    const trap = (e: Event) => {
      e.preventDefault();
      e.stopPropagation();
    };
    el.addEventListener("touchmove", trap, { passive: false });
    el.addEventListener("wheel", trap, { passive: false });
    return () => {
      el.removeEventListener("touchmove", trap);
      el.removeEventListener("wheel", trap);
    };
  }, [mounted]);
  // Native full screen state: the browser fires fullscreenchange
  // when Esc exits native full screen, so the button label follows
  // without the component having to catch that Esc itself. The
  // fullscreen element is the container, not the plane.
  useEffect(() => {
    const onChange = () => {
      enteringRef.current = false;
      setNativeFullscreen(document.fullscreenElement === containerRef.current);
    };
    document.addEventListener("fullscreenchange", onChange);
    document.addEventListener("webkitfullscreenchange", onChange);
    return () => {
      document.removeEventListener("fullscreenchange", onChange);
      document.removeEventListener("webkitfullscreenchange", onChange);
    };
  }, []);
  // Fallback full screen: Esc exits it even when focus sits on the
  // button or elsewhere, and the page behind it cannot scroll
  // (booth's body fs-lock class, not an inline style).
  useEffect(() => {
    if (!fallbackFullscreen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setFallbackFullscreen(false);
      }
    };
    document.addEventListener("keydown", onKey, true);
    document.body.classList.add("map-fs-lock");
    return () => {
      document.removeEventListener("keydown", onKey, true);
      document.body.classList.remove("map-fs-lock");
    };
  }, [fallbackFullscreen]);
  useEffect(() => {
    showDetailRef.current = showDetail;
  }, [showDetail]);
  useEffect(() => {
    setReducedMotion(window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }, []);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => setIsDark(mq.matches);
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, []);

  const hasUsage = findings.some(({ item }) => getUsage(item) !== undefined);
  const usageOf = (e: Indexed<SecretFinding>) => getUsage(e.item);

  // Most-used findings first so the tracks worth following are the
  // ones drawn; dead ends still appear (greyed) when there is room.
  const drawnSecretsAll = useMemo(
    () =>
      [...findings]
        .sort((a, b) => {
          const ua = usageOf(a);
          const ub = usageOf(b);
          const ta = ua && !ua.deadEnd ? ua.referencedByTotal + ua.referencedByTestsTotal : -1;
          const tb = ub && !ub.deadEnd ? ub.referencedByTotal + ub.referencedByTestsTotal : -1;
          return tb - ta || a.idx - b.idx;
        })
        .slice(0, MAP_MAX_SECRET_NODES),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [findings],
  );
  const drawn = useMemo(
    () => (hiddenCats.has("secrets") ? [] : drawnSecretsAll),
    [drawnSecretsAll, hiddenCats],
  );
  const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  type PostureNode = Indexed<PostureIssue> & { category: MapCategory };
  const drawnPostureAll = useMemo(() => {
    const sorted: PostureNode[] = withIndex(posture)
      .map((e) => ({ ...e, category: postureCategoryOf(e.item) }))
      .sort((a, b) => (SEVERITY_RANK[a.item.severity] ?? 9) - (SEVERITY_RANK[b.item.severity] ?? 9) || a.idx - b.idx);
    return cappedSlice(sorted, MAP_MAX_POSTURE_NODES).shown;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [posture]);
  const visiblePosture = useMemo(() => filterByCategory(drawnPostureAll, hiddenCats), [drawnPostureAll, hiddenCats]);
  const postureDisplayLabel = useMemo(() => {
    const counts = new Map<string, number>();
    const out = new Map<number, string>();
    for (const e of drawnPostureAll) {
      const n = (counts.get(e.category) ?? 0) + 1;
      counts.set(e.category, n);
      out.set(e.idx, `${categoryMeta(e.category).code}${n}`);
    }
    return out;
  }, [drawnPostureAll]);
  const categoriesPresent = useMemo(() => {
    const out: { category: MapCategory; count: number }[] = [];
    if (drawnSecretsAll.length > 0) out.push({ category: "secrets", count: drawnSecretsAll.length });
    for (const cat of MAP_CATEGORY_ORDER) {
      if (cat === "secrets") continue;
      const count = drawnPostureAll.filter((e) => e.category === cat).length;
      if (count > 0) out.push({ category: cat, count });
    }
    return out;
  }, [drawnSecretsAll, drawnPostureAll]);
  const postureFileCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of visiblePosture) {
      const f = e.item.file;
      if (typeof f === "string" && f.length > 0) counts.set(f, (counts.get(f) ?? 0) + 1);
    }
    return counts;
  }, [visiblePosture]);
  const fileNodes = useMemo(() => {
    const refFiles = new Set<string>();
    for (const e of drawn) {
      const u = usageOf(e);
      if (!u || u.deadEnd) continue;
      for (const r of [...u.referencedBy, ...u.referencedByTests]) refFiles.add(r.file);
      refFiles.add(e.item.file);
    }
    for (const f of postureFileCounts.keys()) refFiles.add(f);
    return [
      ...[...refFiles].map((file) => ({
        file,
        count: (byFile.find((f) => f.file === file)?.count ?? 0) + (postureFileCounts.get(file) ?? 0),
      })),
      ...byFile.filter((f) => !refFiles.has(f.file)),
    ].slice(0, MAP_MAX_FILE_NODES);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawn, byFile, postureFileCounts]);

  const nodeIdOfFinding = (idx: number) => `finding:${idx}`;
  const nodeIdOfPosture = (idx: number) => `posture:${idx}`;
  const nodeIdOfFile = (file: string) => `file:${file}`;
  const labelOf = (id: string): string => {
    if (id === "repo") return "This repo";
    if (id.startsWith("finding:")) return `Secret ${Number(id.slice("finding:".length)) + 1}`;
    if (id.startsWith("posture:")) return `Posture ${Number(id.slice("posture:".length)) + 1}`;
    if (id.startsWith("file:")) return shortLabel(id.slice("file:".length));
    return id;
  };

  // 2-D sector layout, lifted into 3-D. Parents sit on their rings
  // (findings 225, posture 185), files on the inner ring (140), so
  // connected nodes sit on the same side and their edges do not
  // intersect. The pivot is the centroid of the actual nodes.
  const positions3D = useMemo(() => {
    const parents: SectorLayoutParent[] = [
      ...drawn.map((e) => {
        const u = usageOf(e);
        return {
          id: nodeIdOfFinding(e.idx),
          radius: 225,
          ownFile: e.item.file,
          refs: u && !u.deadEnd ? [...u.referencedBy, ...u.referencedByTests].map((r) => r.file) : [],
        };
      }),
      ...visiblePosture.map((e) => ({
        id: nodeIdOfPosture(e.idx),
        radius: 185,
        ownFile: typeof e.item.file === "string" ? e.item.file : "",
        refs: [] as string[],
      })),
    ];
    const base = computeSectorLayout(parents, fileNodes.map((f) => f.file), { x: 240, y: 240 }, 140).positions;
    const kindOf = (id: string): Map3DNodeKind => {
      if (id === "repo") return "repo";
      if (id.startsWith("finding:")) return "finding";
      if (id.startsWith("posture:")) return "posture";
      return "file";
    };
    return liftPositions(base, kindOf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawn, visiblePosture, fileNodes]);

  // Orbit target: world-bounds centre in x/z, min-y + 0.45 *
  // height in y. This is the centroid, the middlemost point, the
  // same pivot as the background work, but computed from the
  // bounds rather than the node mean: the mean's x/z are pulled by
  // how many nodes sit on each side and its y by the findings
  // (+45) vs files (-45) balance, while the bounds formula is the
  // geometric middle whatever the counts are. For a symmetric
  // report the two agree; for an asymmetric one the bounds
  // formula is the middle, so the camera uses it.
  const pivot = useMemo(() => cameraTarget([...positions3D.values()]), [positions3D]);
  const initialDistance = useMemo(() => {
    const bounds = worldBounds([...positions3D.values()]);
    // Fit radius measured from the orbit TARGET (the bounds
    // centre), not from the node-mean centroid: the fit sphere
    // must contain the structure as seen from the target the
    // camera orbits, and on an asymmetric report the two centres
    // differ enough to clip an outer node (measured Dec 6: the
    // centroid radius gave 703 on the seeded self-scan report
    // and the outer ring clipped at the phone edges; the target
    // radius frames it whole).
    const radius = Math.max(
      0,
      ...[...positions3D.values()].map((p) => Math.hypot(p.x - pivot.x, p.y - pivot.y, p.z - pivot.z)),
    );
    // A report with only the repo node has a zero-radius sphere;
    // fit a floor of 140 world units instead so the centre node and
    // its label sit inside the frame with breathing room, like the
    // 2-D map's fit view. Real reports have a radius above 200, so
    // the floor never binds there. The fit uses the container
    // aspect, so on a portrait phone the narrower horizontal field
    // decides and no outer node is pushed off the side.
    const aspect = viewport.h > 0 ? viewport.w / viewport.h : 1;
    return defaultCameraDistance(Math.max(radius, 140), bounds.maxDim, MAP3D_FOV_DEGREES, aspect);
  }, [positions3D, viewport, pivot]);
  // Node-set signature: the sorted node ids only. Position, radius
  // or label tweaks do not change it, so they never reframe.
  const nodeSig = useMemo(
    () => [...positions3D.keys()].sort().join("|"),
    [positions3D],
  );
  useEffect(() => {
    framingRef.current = { target: pivot, distance: initialDistance };
  }, [pivot, initialDistance]);

  const drawnIds = useMemo(
    () => new Set(["repo", ...drawn.map((e) => nodeIdOfFinding(e.idx)), ...visiblePosture.map((e) => nodeIdOfPosture(e.idx)), ...fileNodes.map((f) => nodeIdOfFile(f.file))]),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [drawn, visiblePosture, fileNodes],
  );

  const nodeRecords = useMemo<NodeRecord[]>(() => {
    const records: NodeRecord[] = [
      { id: "repo", kind: "repo", category: "repo", position: positions3D.get("repo") ?? { x: 0, y: 0, z: 0 }, radius: 30, code: null, label: "This repo" },
    ];
    for (const e of drawn) {
      const u = usageOf(e);
      const refs = u && !u.deadEnd ? u.referencedByTotal + u.referencedByTestsTotal : 0;
      records.push({
        id: nodeIdOfFinding(e.idx),
        kind: "finding",
        category: "secrets",
        position: positions3D.get(nodeIdOfFinding(e.idx)) ?? { x: 0, y: 0, z: 0 },
        radius: 11 + Math.min(3, Math.round(Math.sqrt(refs) * 0.7)),
        code: `S${e.idx + 1}`,
        label: null,
      });
    }
    for (const e of visiblePosture) {
      records.push({
        id: nodeIdOfPosture(e.idx),
        kind: "posture",
        category: e.category,
        position: positions3D.get(nodeIdOfPosture(e.idx)) ?? { x: 0, y: 0, z: 0 },
        radius: 12,
        code: postureDisplayLabel.get(e.idx) ?? categoryMeta(e.category).code,
        label: null,
      });
    }
    for (const f of fileNodes) {
      records.push({
        id: nodeIdOfFile(f.file),
        kind: "file",
        category: "file",
        position: positions3D.get(nodeIdOfFile(f.file)) ?? { x: 0, y: 0, z: 0 },
        radius: 9 + Math.min(4, Math.sqrt(Math.max(f.count, 1)) * 1.2),
        code: null,
        label: shortLabel(f.file),
      });
    }
    return records;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawn, visiblePosture, fileNodes, positions3D, postureDisplayLabel]);

  const edges = useMemo<MapEdge3D[]>(() => {
    const raw: Omit<MapEdge3D, "from" | "to">[] = [];
    for (const e of drawn) {
      const u = usageOf(e);
      if (!u || u.deadEnd) continue;
      const fromId = nodeIdOfFinding(e.idx);
      const own = nodeIdOfFile(e.item.file);
      if (positions3D.has(own)) raw.push({ key: `own-${e.idx}`, findingIdx: e.idx, fromId, toId: own, kind: "own", refFile: e.item.file, refLine: e.item.line });
      for (const r of u.referencedBy) {
        const toId = nodeIdOfFile(r.file);
        if (positions3D.has(toId)) raw.push({ key: `code-${e.idx}-${r.file}-${r.line}`, findingIdx: e.idx, fromId, toId, kind: "code", refFile: r.file, refLine: r.line });
      }
      for (const r of u.referencedByTests) {
        const toId = nodeIdOfFile(r.file);
        if (positions3D.has(toId)) raw.push({ key: `test-${e.idx}-${r.file}-${r.line}`, findingIdx: e.idx, fromId, toId, kind: "test", refFile: r.file, refLine: r.line });
      }
    }
    for (const e of visiblePosture) {
      const f = e.item.file;
      if (typeof f !== "string" || f.length === 0) continue;
      const toId = nodeIdOfFile(f);
      if (!positions3D.has(toId)) continue;
      raw.push({
        key: `found-${e.idx}`,
        findingIdx: e.idx,
        postureIdx: e.idx,
        title: e.item.title,
        fromId: nodeIdOfPosture(e.idx),
        toId,
        kind: "found",
        refFile: f,
        refLine: typeof e.item.line === "number" ? e.item.line : 0,
      });
    }
    // Parallel edges (same finding -> same file, different lines or
    // kinds) get a perpendicular offset in the horizontal plane, so
    // each is separately visible; the offset never moves the node.
    const groups = new Map<string, typeof raw>();
    for (const e of raw) {
      const g = groups.get(`${e.fromId}|${e.toId}`) ?? [];
      g.push(e);
      groups.set(`${e.fromId}|${e.toId}`, g);
    }
    const out: MapEdge3D[] = [];
    for (const group of groups.values()) {
      const n = group.length;
      group.forEach((e, i) => {
        const from = positions3D.get(e.fromId) ?? { x: 0, y: 0, z: 0 };
        const to = positions3D.get(e.toId) ?? { x: 0, y: 0, z: 0 };
        const dx = to.x - from.x;
        const dz = to.z - from.z;
        const len = Math.hypot(dx, dz) || 1;
        const off = (i - (n - 1) / 2) * 6;
        const px = -dz / len;
        const pz = dx / len;
        out.push({ ...e, from: { x: from.x + px * off, y: from.y, z: from.z + pz * off }, to: { x: to.x + px * off, y: to.y, z: to.z + pz * off } });
      });
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawn, visiblePosture, positions3D]);

  // When the findings list is replaced: clear the selection and the
  // breadcrumb. The camera resets to the fit view with the new data
  // (the scene build effect re-runs on the new positions).
  useEffect(() => {
    setSelected(null);
    setPath(["repo"]);
    setNeighbourIdx(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [findings]);

  const selNodeId = selected?.id ?? null;
  const activeNodeId = selNodeId != null && drawnIds.has(selNodeId) ? selNodeId : null;
  const selFinding = activeNodeId?.startsWith("finding:") ? drawn.find((e) => nodeIdOfFinding(e.idx) === activeNodeId) ?? null : null;
  const selFindingUsage = selFinding ? usageOf(selFinding) : null;
  const selPosture = activeNodeId?.startsWith("posture:") ? visiblePosture.find((e) => nodeIdOfPosture(e.idx) === activeNodeId) ?? null : null;
  const selFile = activeNodeId?.startsWith("file:") ? fileNodes.find((f) => nodeIdOfFile(f.file) === activeNodeId) ?? null : null;
  const neighbours = activeNodeId
    ? neighboursOf(activeNodeId, edges.map((e) => ({ fromId: e.fromId, toId: e.toId, kind: e.kind })))
    : [];
  const currentNeighbour = neighbours.length > 0 ? neighbours[((neighbourIdx % neighbours.length) + neighbours.length) % neighbours.length] : null;
  const related = new Set<string>();
  if (activeNodeId && activeNodeId !== "repo") {
    related.add(activeNodeId);
    for (const n of neighbours) related.add(n.id);
  }
  const isAtFit = (distance: number) => distance >= initialDistance * 0.95;
  const onSelectedTrack = (e: MapEdge3D) =>
    (activeNodeId != null && activeNodeId !== "repo" && (e.fromId === activeNodeId || e.toId === activeNodeId)) ||
    false;
  const edgeVisible = (e: MapEdge3D, distance: number) => {
    // Test connections hide at fit distance unless on the selected
    // track, mirroring the 2-D rule (test edges hide below zoom 1.5
    // unless selected). Own, code, and found edges always render.
    if (e.kind === "test" && isAtFit(distance) && !onSelectedTrack(e) && !showDetail) return false;
    return true;
  };

  // --- camera control (OrbitControls) --------------------------------
  // The camera is orbited by a single OrbitControls instance (see
  // the scene build effect). These helpers only move the camera
  // position / target and let the controls own the orbit; there is
  // no custom azimuth/polar/distance state any more.
  const applyFraming = () => {
    const handle = sceneRef.current;
    const controls = controlsRef.current;
    if (!handle || !controls) return;
    const { target, distance } = framingRef.current;
    const pos = framingCameraPosition(target, distance, MAP3D_CAMERA_FRAMING_DIRECTION);
    handle.camera.position.set(pos.x, pos.y, pos.z);
    controls.target.set(target.x, target.y, target.z);
    controls.update();
    cameraPoseRef.current = { position: { ...pos }, target: { ...target } };
  };
  const selectNode = (id: string) => {
    interactedRef.current = true;
    setSelected({ type: "node", id });
    selectedRef.current = { type: "node", id };
    setPath(id === "repo" ? ["repo"] : ["repo", id]);
    setNeighbourIdx(0);
    const handle = sceneRef.current;
    const controls = controlsRef.current;
    const pos = positions3D.get(id);
    if (!handle || !controls || !pos) return;
    // Selecting a node rotates the camera to face it WITHOUT
    // moving the pivot, and never changes polar or distance: keep
    // the current spherical offset, replace only its azimuth with
    // the direction from the target to the node.
    const target = controls.target;
    const dx = pos.x - target.x;
    const dz = pos.z - target.z;
    if (Math.hypot(dx, dz) < 1e-9) return;
    const offset = handle.camera.position.clone().sub(target);
    const spherical = new THREE.Spherical().setFromVector3(offset);
    spherical.theta = Math.atan2(dx, dz);
    offset.setFromSpherical(spherical);
    handle.camera.position.copy(target).add(offset);
    controls.update();
  };
  const deselect = () => {
    setSelected(null);
    selectedRef.current = null;
    setPath(["repo"]);
    setNeighbourIdx(0);
  };
  const resetView = () => {
    resetRequestedRef.current = true;
    framedSigRef.current = nodeSig;
    applyFraming();
    resetRequestedRef.current = false;
  };
  // Full screen toggle, the vocal booth's enter/exit exactly:
  // native first on the CONTAINER (desktop, Android, iPad, with
  // the webkit prefix for older Safari); if the element has no
  // requestFullscreen at all, or the request rejects, or no
  // fullscreenchange arrives within 450 ms, fall back to the
  // fixed-overlay class on the container so the button always
  // does something visible. iPhone Safari takes the fallback
  // every time: it has no element Full Screen API, so a
  // native-only button would silently do nothing on Freddy's
  // phone.
  const enterFallbackFullscreen = () => {
    enteringRef.current = false;
    setFallbackFullscreen(true);
  };
  const exitFullscreen = () => {
    if (fallbackFullscreen) {
      setFallbackFullscreen(false);
      return;
    }
    const exit = document.exitFullscreen ?? (document as unknown as { webkitExitFullscreen?: () => void }).webkitExitFullscreen;
    if (exit && document.fullscreenElement) void exit.call(document);
  };
  const toggleFullscreen = () => {
    if (isFullscreen) {
      exitFullscreen();
      return;
    }
    const el = containerRef.current;
    if (!el) return;
    const request = (el as unknown as { requestFullscreen?: () => Promise<void>; webkitRequestFullscreen?: () => void }).requestFullscreen ??
      (el as unknown as { webkitRequestFullscreen?: () => void }).webkitRequestFullscreen;
    if (!request || document.fullscreenEnabled === false) {
      enterFallbackFullscreen();
      return;
    }
    enteringRef.current = true;
    Promise.resolve()
      .then(() => request.call(el))
      .catch(() => enterFallbackFullscreen());
    // If no fullscreenchange arrives and no element took over
    // (limited Safari builds), fall back to the overlay.
    window.setTimeout(() => {
      if (enteringRef.current && !document.fullscreenElement && !fallbackFullscreen) enterFallbackFullscreen();
    }, 450);
  };
  const goToCrumb = (index: number) => {
    const id = path[index];
    if (index === 0) {
      deselect();
      resetView();
      return;
    }
    let p = path;
    while (p.length > index + 1) p = traverseBack(p);
    setPath(p);
    selectNode(id);
  };
  const stepNeighbour = (dir: 1 | -1) => {
    if (neighbours.length === 0) return;
    setNeighbourIdx((i) => (i + dir + neighbours.length) % neighbours.length);
  };
  const goToNeighbour = () => {
    if (!currentNeighbour) return;
    const id = currentNeighbour.id;
    setPath((p) => traverseStep(p, id));
    selectNode(id);
  };
  const toggleCategory = (cat: MapCategory) => {
    setHiddenCats((prev) => {
      const next = new Set(prev);
      if (next.has(cat)) next.delete(cat);
      else next.add(cat);
      return next;
    });
  };

  // --- visuals refresh ------------------------------------------------
  // Rebuilds instance colours/matrices, edge lines and label sprites
  // from the current state. Called after a scene build and whenever
  // selection, filters, zoom bucket, detail mode or theme change.
  // Stored in a ref so effects and the render loop can call the
  // latest version without re-binding.
  const refreshVisuals = () => {
    const handle = sceneRef.current;
    if (!handle) return;
    const dark = isDark;
    const active = activeNodeId;
    const hasSelection = active !== null && active !== "repo";
    // Live camera distance (OrbitControls target to camera); the
    // fit distance until the scene exists.
    const controls = controlsRef.current;
    const distance = controls
      ? handle.camera.position.distanceTo(controls.target)
      : initialDistance;
    const dimHex = themeColor(DIM_COLOR, dark);
    const textColor = themeColor({ light: "#1a1a18", dark: "#f0f0ec" }, dark);
    const halo = themeColor(LABEL_HALO, dark);
    const tmpColor = new THREE.Color();
    const tmpDim = new THREE.Color(dimHex);
    const tmpWhite = new THREE.Color("#ffffff");
    const matrix = new THREE.Matrix4();
    const quat = new THREE.Quaternion();
    const euler = new THREE.Euler();
    const scale = new THREE.Vector3();
    const pos = new THREE.Vector3();
    for (const group of handle.groups) {
      group.records.forEach((rec, i) => {
        const meta = rec.kind === "posture" ? categoryMeta(rec.category) : MAP_CATEGORY_META.secrets;
        const baseHex = themeColor(CATEGORY_COLORS[rec.category] ?? CATEGORY_COLORS.file, dark);
        tmpColor.set(baseHex);
        const dimmed = hasSelection && !related.has(rec.id);
        if (dimmed) tmpColor.lerp(tmpDim, 0.75);
        if (rec.id === active) tmpColor.lerp(tmpWhite, 0.45);
        group.mesh.setColorAt(i, tmpColor);
        euler.set(0, ((meta.rotation * Math.PI) / 180) || 0, 0);
        quat.setFromEuler(euler);
        const s = rec.radius * (rec.id === active ? 1.3 : 1);
        pos.set(rec.position.x, rec.position.y, rec.position.z);
        scale.set(s, s, s);
        matrix.compose(pos, quat, scale);
        group.mesh.setMatrixAt(i, matrix);
      });
      group.mesh.instanceMatrix.needsUpdate = true;
      if (group.mesh.instanceColor) group.mesh.instanceColor.needsUpdate = true;
    }
    // Repo node: accent fill, brightened when selected.
    const repoMat = handle.repoMesh.material as THREE.MeshStandardMaterial;
    repoMat.color.set(themeColor(CATEGORY_COLORS.repo, dark));
    if (active === "repo") repoMat.color.lerp(tmpWhite, 0.45);
    // Edges: two LineSegments (solid, dashed test edges) with
    // per-vertex colours. Rebuilt here because visibility depends
    // on zoom, selection and the detail mode.
    const buildLines = (kinds: Set<EdgeKind>) => {
      const verts: number[] = [];
      const cols: number[] = [];
      for (const e of edges) {
        if (!kinds.has(e.kind)) continue;
        if (!edgeVisible(e, distance)) continue;
        const dimmed = hasSelection && !related.has(e.fromId) && !related.has(e.toId);
        tmpColor.set(themeColor(EDGE_COLORS[e.kind], dark));
        if (dimmed) tmpColor.lerp(tmpDim, 0.75);
        verts.push(e.from.x, e.from.y, e.from.z, e.to.x, e.to.y, e.to.z);
        cols.push(tmpColor.r, tmpColor.g, tmpColor.b, tmpColor.r, tmpColor.g, tmpColor.b);
      }
      return { verts, cols };
    };
    const solid = buildLines(new Set<EdgeKind>(["code", "own", "found"]));
    const dashed = buildLines(new Set<EdgeKind>(["test"]));
    const setLines = (lines: THREE.LineSegments, data: { verts: number[]; cols: number[] }) => {
      lines.geometry.dispose();
      lines.geometry = new THREE.BufferGeometry();
      lines.geometry.setAttribute("position", new THREE.Float32BufferAttribute(data.verts, 3));
      lines.geometry.setAttribute("color", new THREE.Float32BufferAttribute(data.cols, 3));
      if (lines instanceof THREE.LineSegments && (lines.material as THREE.LineDashedMaterial).isLineDashedMaterial) {
        lines.computeLineDistances();
      }
    };
    setLines(handle.solidLines, solid);
    setLines(handle.dashedLines, dashed);
    // Labels: file names always, node codes always, finding and
    // posture captions on selection or zoom, edge labels only on
    // the selected track (one counted label per kind).
    for (const child of [...handle.labelGroup.children]) {
      handle.labelGroup.remove(child);
      if (child instanceof THREE.Sprite) disposeSprite(child);
    }
    const addLabel = (text: string, at: Vec3, height: number) => {
      const sprite = makeLabelSprite(text, textColor, halo, height);
      sprite.position.set(at.x, at.y, at.z);
      handle.labelGroup.add(sprite);
    };
    const showCaptions = showDetail || zoomedRef.current || active !== null;
    for (const rec of nodeRecords) {
      if (rec.kind === "repo") {
        addLabel("This repo", { x: rec.position.x, y: rec.position.y + rec.radius + 16, z: rec.position.z }, 13);
        continue;
      }
      if (rec.code) addLabel(rec.code, rec.position, 10);
      if (rec.label) addLabel(rec.label, { x: rec.position.x, y: rec.position.y - rec.radius - 14, z: rec.position.z }, 12);
      if (!showCaptions) continue;
      if (rec.kind === "finding") {
        const entry = drawn.find((e) => nodeIdOfFinding(e.idx) === rec.id);
        if (!entry) continue;
        const u = usageOf(entry);
        const caption = !u ? null : u.deadEnd ? "dead end" : `${u.referencedByTotal + u.referencedByTestsTotal} uses`;
        if (caption) addLabel(caption, { x: rec.position.x, y: rec.position.y + rec.radius + 14, z: rec.position.z }, 10);
      } else if (rec.kind === "posture") {
        const entry = visiblePosture.find((e) => nodeIdOfPosture(e.idx) === rec.id);
        if (!entry) continue;
        addLabel(`${entry.item.severity} - ${categoryMeta(entry.category).shortLabel}`, { x: rec.position.x, y: rec.position.y + rec.radius + 14, z: rec.position.z }, 10);
      }
    }
    if (active !== null && active !== "repo") {
      const track = edges.filter((e) => e.fromId === active || e.toId === active);
      const byKind = new Map<EdgeKind, MapEdge3D[]>();
      for (const e of track) {
        const list = byKind.get(e.kind) ?? [];
        list.push(e);
        byKind.set(e.kind, list);
      }
      for (const [kind, list] of byKind) {
        const mid = list.reduce(
          (acc, e) => ({ x: acc.x + (e.from.x + e.to.x) / 2, y: acc.y + (e.from.y + e.to.y) / 2, z: acc.z + (e.from.z + e.to.z) / 2 }),
          { x: 0, y: 0, z: 0 },
        );
        const n = list.length;
        const text = n === 1 ? edgeLabelText(kind) : `${edgeLabelText(kind)} ×${n}`;
        addLabel(text, { x: mid.x / n, y: mid.y / n + 12, z: mid.z / n }, 11);
      }
    }
    // No dirty flag: the render loop renders every frame (damping
    // needs a per-frame controls.update), so rebuilt visuals show
    // on the next frame without a manual kick.
  };
  const refreshVisualsRef = useRef(refreshVisuals);
  refreshVisualsRef.current = refreshVisuals;

  // --- scene build -----------------------------------------------------
  useEffect(() => {
    if (!mounted) return;
    const el = planeRef.current;
    if (!el) return;
    const width = el.clientWidth || 640;
    const height = el.clientHeight || 420;
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    // Transparent renderer, matching the vocal booth 3-D viewer:
    // no scene.background and no opaque clear colour, so the
    // container's solid #17222b (see .map-plane in globals.css)
    // shows through. The fog colour matches that background.
    renderer.setClearColor(0x000000, 0);
    renderer.domElement.setAttribute("aria-hidden", "true");
    renderer.domElement.style.display = "block";
    renderer.domElement.style.width = "100%";
    renderer.domElement.style.height = "100%";
    el.appendChild(renderer.domElement);
    const scene = new THREE.Scene();
    scene.fog = new THREE.Fog(MAP3D_FOG.color, MAP3D_FOG.near, MAP3D_FOG.far);
    const camera = new THREE.PerspectiveCamera(MAP3D_FOV_DEGREES, width / height, MAP3D_CAMERA_NEAR, MAP3D_CAMERA_FAR);
    // One OrbitControls instance orbits the camera around
    // controls.target. Damping glides briefly after release
    // (off under prefers-reduced-motion, so the view stops dead).
    // Only the builder-spec settings are overridden: damping,
    // rotate speed, dolly limits and the polar cap. enablePan,
    // enableZoom, zoomSpeed, panSpeed, mouseButtons, touches,
    // autoRotate and screenSpacePanning all stay at the
    // OrbitControls defaults (left / one-finger rotate, wheel /
    // pinch dolly, right / two-finger pan).
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !reducedMotion;
    controls.dampingFactor = MAP3D_CAMERA_DAMPING_FACTOR;
    controls.rotateSpeed = MAP3D_CAMERA_ROTATE_SPEED;
    controls.minDistance = MAP3D_CAMERA_MIN_DISTANCE;
    controls.maxDistance = MAP3D_CAMERA_MAX_DISTANCE;
    controls.maxPolarAngle =
      selectedRef.current !== null ? MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED : MAP3D_CAMERA_MAX_POLAR_ANGLE;
    renderer.domElement.style.touchAction = "none";
    // Floor grid, matching the vocal booth viewer: 220 units, 55
    // divisions, centre lines #5a6672, grid lines #2e343b, at
    // y = -1.12, transparent at opacity 0.32. Subtle by design, so
    // it never fights the nodes or their labels.
    const grid = new THREE.GridHelper(MAP3D_GRID.size, MAP3D_GRID.divisions, MAP3D_GRID.centerColor, MAP3D_GRID.gridColor);
    grid.position.y = MAP3D_GRID.y;
    (grid.material as THREE.Material).transparent = true;
    (grid.material as THREE.Material).opacity = MAP3D_GRID.opacity;
    scene.add(grid);
    scene.add(new THREE.AmbientLight(0xffffff, 1.4));
    const dir = new THREE.DirectionalLight(0xffffff, 1.2);
    dir.position.set(200, 400, 200);
    scene.add(dir);
    // Nodes: one InstancedMesh per shape (sphere, box, octahedron,
    // tetrahedron and so on), so the whole plane is a handful of
    // draw calls. Per-instance colour carries the category.
    const bySides = new Map<number, NodeRecord[]>();
    for (const rec of nodeRecords) {
      if (rec.kind === "repo") continue;
      const sides = rec.kind === "posture" ? categoryMeta(rec.category).sides : 0;
      const list = bySides.get(sides) ?? [];
      list.push(rec);
      bySides.set(sides, list);
    }
    const groups: SceneHandle["groups"] = [];
    for (const [sides, records] of bySides) {
      const mesh = new THREE.InstancedMesh(
        geometryForSides(sides),
        new THREE.MeshStandardMaterial({ roughness: 0.6, metalness: 0.1 }),
        records.length,
      );
      mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
      scene.add(mesh);
      groups.push({ mesh, records });
    }
    const repoPos = positions3D.get("repo") ?? { x: 0, y: 0, z: 0 };
    const repoMesh = new THREE.Mesh(
      new THREE.SphereGeometry(30, 32, 24),
      new THREE.MeshStandardMaterial({ color: themeColor(CATEGORY_COLORS.repo, isDark), roughness: 0.5, metalness: 0.1 }),
    );
    repoMesh.position.set(repoPos.x, repoPos.y, repoPos.z);
    scene.add(repoMesh);
    const solidLines = new THREE.LineSegments(
      new THREE.BufferGeometry(),
      new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.9 }),
    );
    const dashedLines = new THREE.LineSegments(
      new THREE.BufferGeometry(),
      new THREE.LineDashedMaterial({ vertexColors: true, transparent: true, opacity: 0.9, dashSize: 8, gapSize: 6 }),
    );
    scene.add(solidLines);
    scene.add(dashedLines);
    const labelGroup = new THREE.Group();
    scene.add(labelGroup);
    const handle: SceneHandle = {
      renderer,
      scene,
      camera,
      controls,
      grid,
      groups,
      repoMesh,
      solidLines,
      dashedLines,
      labelGroup,
      dispose: () => {
        controls.dispose();
        grid.geometry.dispose();
        (grid.material as THREE.Material).dispose();
        for (const g of groups) {
          g.mesh.geometry.dispose();
          (g.mesh.material as THREE.Material).dispose();
          g.mesh.dispose();
        }
        repoMesh.geometry.dispose();
        (repoMesh.material as THREE.Material).dispose();
        solidLines.geometry.dispose();
        (solidLines.material as THREE.Material).dispose();
        dashedLines.geometry.dispose();
        (dashedLines.material as THREE.Material).dispose();
        for (const child of [...labelGroup.children]) {
          if (child instanceof THREE.Sprite) disposeSprite(child);
        }
        renderer.dispose();
        renderer.domElement.remove();
      },
    };
    if (sceneRef.current) sceneRef.current.dispose();
    sceneRef.current = handle;
    controlsRef.current = controls;
    // Reframe ONLY when the node set changed, when Reset view was
    // pressed, or on the very first build (no saved pose). A data
    // tweak that leaves the node set alone, a theme change, or a
    // resize rebuilds the scene but restores the saved camera pose
    // instead of snapping back to fit.
    const nodeSetChanged = framedSigRef.current !== nodeSig;
    if (nodeSetChanged || resetRequestedRef.current || !cameraPoseRef.current) {
      framedSigRef.current = nodeSig;
      resetRequestedRef.current = false;
      applyFraming();
      zoomedRef.current = false;
      setZoomed(false);
    } else {
      const pose = cameraPoseRef.current;
      handle.camera.position.set(pose.position.x, pose.position.y, pose.position.z);
      controls.target.set(pose.target.x, pose.target.y, pose.target.z);
      controls.update();
    }
    refreshVisualsRef.current();
    const ro = new ResizeObserver(() => {
      const w = el.clientWidth || 640;
      const h = el.clientHeight || 420;
      renderer.setSize(w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      handle.dispose();
      if (sceneRef.current === handle) sceneRef.current = null;
      if (controlsRef.current === controls) controlsRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mounted, nodeRecords, edges, isDark, pivot, initialDistance, nodeSig, reducedMotion]);

  // Visuals follow selection, filters, zoom bucket, detail mode.
  useEffect(() => {
    refreshVisualsRef.current();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, hiddenCats, zoomed, showDetail, isDark]);

  // Parked polar cap: while a single node is selected (detail
  // panel open, the analog of the builder's Fittings view) the
  // camera may swing almost fully under the node; on deselect the
  // 99 deg cap restores. The scene build applies the same rule
  // from selectedRef when it creates the controls.
  useEffect(() => {
    const controls = controlsRef.current;
    if (!controls) return;
    controls.maxPolarAngle =
      selected !== null ? MAP3D_CAMERA_MAX_POLAR_ANGLE_PARKED : MAP3D_CAMERA_MAX_POLAR_ANGLE;
    controls.update();
  }, [selected]);

  // Render loop: controls.update() every animation frame, so
  // damping glides briefly after release, then render. No
  // auto-rotate: with no input the controls settle and the frame
  // is static. The loop also keeps the saved camera pose current
  // (so a scene rebuild restores it), tracks the zoom bucket, and
  // publishes the live camera angles for the drag test hook.
  useEffect(() => {
    let raf = 0;
    const tick = () => {
      raf = requestAnimationFrame(tick);
      const handle = sceneRef.current;
      const controls = controlsRef.current;
      if (!handle || !controls) return;
      controls.update();
      const target = controls.target;
      const offset = handle.camera.position.clone().sub(target);
      const distance = offset.length();
      cameraPoseRef.current = {
        position: { x: handle.camera.position.x, y: handle.camera.position.y, z: handle.camera.position.z },
        target: { x: target.x, y: target.y, z: target.z },
      };
      // Read-only debug hook for the interaction tests: live
      // camera azimuth (deg), polar (deg) and distance. Nothing
      // here writes state; the drag test reads it.
      (window as unknown as { __map3dCamera?: { azimuthDeg: number; polarDeg: number; distance: number } }).__map3dCamera = {
        azimuthDeg: (Math.atan2(offset.x, offset.z) * 180) / Math.PI,
        polarDeg: (Math.acos(Math.min(1, Math.max(-1, offset.y / (distance || 1)))) * 180) / Math.PI,
        distance,
      };
      // Zoom bucket: captions and test edges flip when the camera
      // passes 0.8x the initial distance.
      const z = distance < framingRef.current.distance * 0.8 || showDetailRef.current;
      if (z !== zoomedRef.current) {
        zoomedRef.current = z;
        setZoomed(z);
      }
      handle.renderer.render(handle.scene, handle.camera);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // --- pointer handling (tap selection only) ------------------------
  // OrbitControls owns drag, pinch and wheel on the canvas. These
  // handlers only detect a tap: under 8 px of movement and under
  // 700 ms (the builder's tap-vs-drag threshold). A tap picks the
  // nearest node within MAP3D_PICK_THRESHOLD_PX of the tap point
  // using the LIVE camera pose (camera position + controls
  // target), or deselects when it lands on empty space.
  //
  // HOLD-MENU HOOK: this map has no press-and-hold / long-press
  // menu (checked Dec 6, 2026: no long-press, contextmenu or hold
  // handler anywhere in src). If one is ever added, it must set
  // controlsRef.current.enabled = false while it is open (the
  // builder disables its controls for the 500 ms hold, 16 px move
  // cancels it) and restore enabled = true on close, so a hold
  // never also spins the camera.
  const pointFromEvent = (e: { clientX: number; clientY: number; currentTarget: Element }) => {
    const rect = e.currentTarget.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  };
  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    interactedRef.current = true;
    const pt = pointFromEvent(e);
    pressRef.current = { time: Date.now(), x: pt.x, y: pt.y, moved: false };
  };
  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (pressRef.current.time === 0) return;
    const pt = pointFromEvent(e);
    if (Math.hypot(pt.x - pressRef.current.x, pt.y - pressRef.current.y) > MAP3D_TAP_MOVE_THRESHOLD_PX) pressRef.current.moved = true;
  };
  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    const wasTap = !pressRef.current.moved && Date.now() - pressRef.current.time < MAP3D_TAP_MAX_MS;
    pressRef.current = { time: 0, x: 0, y: 0, moved: false };
    if (!wasTap) return;
    const handle = sceneRef.current;
    const controls = controlsRef.current;
    const el = planeRef.current;
    if (!handle || !controls || !el) return;
    const pt = pointFromEvent(e);
    const id = pickNode(
      pt,
      nodeRecords.map((r) => ({ id: r.id, position: r.position })),
      {
        position: { x: handle.camera.position.x, y: handle.camera.position.y, z: handle.camera.position.z },
        lookAt: { x: controls.target.x, y: controls.target.y, z: controls.target.z },
      },
      { width: el.clientWidth || 640, height: el.clientHeight || 420 },
      MAP3D_PICK_THRESHOLD_PX,
      MAP3D_FOV_DEGREES,
    );
    if (id) selectNode(id);
    else deselect();
  };
  const onPointerCancel = () => {
    pressRef.current = { time: 0, x: 0, y: 0, moved: false };
  };
  const onPlaneKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      // Full screen exits first: Esc in full screen means leave
      // full screen, not deselect. Native full screen exits on
      // Esc by itself and fires fullscreenchange; the fallback
      // is exited here and by the document-level listener.
      if (isFullscreen) {
        exitFullscreen();
        return;
      }
      deselect();
    } else if (e.key === "0") {
      resetView();
    } else if (e.key === "[" || e.key === "]") {
      stepNeighbour(e.key === "]" ? 1 : -1);
    }
  };

  // --- copy (same counts and wording as the 2-D map) ----------------
  const totalRefs = selFindingUsage && !selFindingUsage.deadEnd ? selFindingUsage.referencedByTotal + selFindingUsage.referencedByTestsTotal : 0;
  const trackSegments = selFindingUsage && !selFindingUsage.deadEnd ? trackDetailSegments(selFindingUsage) : [];
  const triageLabel =
    selFinding?.item.triage?.verdict === "likely-test-key"
      ? "Likely test key"
      : selFinding?.item.triage?.verdict === "likely-genuine-leak"
        ? "Likely genuine leak"
        : selFinding?.item.triage
          ? "Uncertain - needs a human check"
          : null;
  const codeRefs = edges.filter((e) => e.kind === "code").length;
  const testRefs = edges.filter((e) => e.kind === "test").length;
  const ownRefs = edges.filter((e) => e.kind === "own").length;
  const foundRefs = edges.filter((e) => e.kind === "found").length;
  const srSummary =
    posture.length === 0
      ? `Usage map: ${drawn.length} findings and ${fileNodes.length} files drawn. ${codeRefs} code references, ${testRefs} test references, ${ownRefs} own-file links.`
      : `Usage map: ${drawn.length} secrets and ${visiblePosture.length} posture issues drawn across ${fileNodes.length} files. ${codeRefs} code references, ${testRefs} test references, ${ownRefs} own-file links, ${foundRefs} found-in links.`;
  const secretCapNote = capNote(drawnSecretsAll.length, findings.length, "secrets");
  const postureCapNote = capNote(drawnPostureAll.length, posture.length, "posture issues");
  const totalFileCount = useMemo(() => {
    const files = new Set(byFile.map((f) => f.file));
    for (const p of posture) {
      if (typeof p.file === "string" && p.file.length > 0) files.add(p.file);
    }
    return files.size;
  }, [byFile, posture]);
  const fileCapNote = capNote(fileNodes.length, totalFileCount, "files");
  const anyCapBinds = secretCapNote !== null || postureCapNote !== null || fileCapNote !== null;
  const neighbourControls = (
    <>
      {neighbours.length > 0 && currentNeighbour ? (
        <>
          <p className="small">
            Connected to {neighbours.length} {neighbours.length === 1 ? "neighbour" : "neighbours"} - {neighbourIdx + 1} of {neighbours.length}: {labelOf(currentNeighbour.id)}.
          </p>
          <p>
            <button type="button" className="secondary" onClick={() => stepNeighbour(-1)} aria-label="Previous neighbour">Previous neighbour</button>{" "}
            <button type="button" className="secondary" onClick={() => stepNeighbour(1)} aria-label="Next neighbour">Next neighbour</button>{" "}
            <button type="button" onClick={goToNeighbour}>Go to {labelOf(currentNeighbour.id)}</button>
          </p>
        </>
      ) : null}
    </>
  );

  // Server render: same-size placeholder, no WebGL. The scene is
  // built in an effect after mount.
  if (!mounted) {
    return (
      <div>
        {posture.length === 0 ? (
          <p className="small">
            3-D map - follow a secret through the repo. Showing {drawn.length} of {findings.length} findings and {fileNodes.length} files. Click a finding to highlight its track; click a file to see its detail, then filter the list from there.
          </p>
        ) : (
          <p className="small">
            3-D map - follow a finding through the repo. Showing {drawn.length} of {findings.length} secrets and {visiblePosture.length} of {posture.length} posture issues across {fileNodes.length} files. Click a finding to highlight its track; click a file to see its detail, then filter the list from there.
          </p>
        )}
        <div className="map-plane" aria-label="3-D map loading">
          <p className="small" style={{ padding: 16 }}>Loading the 3-D map...</p>
        </div>
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      className={
        isFullscreen
          ? fallbackFullscreen
            ? "map-container map-fullscreen-fallback map-fullscreen-clean"
            : "map-container map-fullscreen-clean"
          : "map-container"
      }
    >
      {posture.length === 0 ? (
        <p className="small map-clean-hide">
          3-D map - follow a secret through the repo. Showing {drawn.length} of {findings.length} findings and {fileNodes.length} files. Tap a finding to highlight its track; tap a file to see its detail, then filter the list from there.
        </p>
      ) : (
        <p className="small map-clean-hide">
          3-D map - follow a finding through the repo. Showing {drawn.length} of {findings.length} secrets and {visiblePosture.length} of {posture.length} posture issues across {fileNodes.length} files. Tap a finding to highlight its track; tap a file to see its detail, then filter the list from there.
        </p>
      )}
      {anyCapBinds ? (
        <p className="small map-clean-hide">
          Map caps: {MAP_MAX_SECRET_NODES} secrets, {MAP_MAX_POSTURE_NODES} posture issues, {MAP_MAX_FILE_NODES} files.{secretCapNote ? ` ${secretCapNote}` : ""}{postureCapNote ? ` ${postureCapNote}` : ""}{fileCapNote ? ` ${fileCapNote}` : ""}
        </p>
      ) : null}
      <p className="map-legend map-clean-hide" aria-label="Map legend">
        <span><b>●</b> Centre - this repo</span>
        <span><b>━━</b> Used in non-test code</span>
        <span><b>┄┄</b> Used in tests only</span>
        <span><b>●</b> Grey node - dead end, nothing references it</span>
        <span><b>━━</b> Found in - posture issue in that file</span>
        {categoriesPresent.map(({ category, count }) => (
          <span key={category}>
            <CategoryGlyph category={category} /> {categoryLabel(category)} ({count})
          </span>
        ))}
        <span>Every node is reachable from the jump list below; tap a node to select it</span>
      </p>
      {categoriesPresent.length > 1 ? (
        <div className="map-toolbar map-clean-hide" role="group" aria-label="Map category filters">
          {categoriesPresent.map(({ category, count }) => (
            <button
              key={category}
              type="button"
              className="secondary"
              aria-pressed={!hiddenCats.has(category)}
              onClick={() => toggleCategory(category)}
            >
              {categoryLabel(category)} ({count})
            </button>
          ))}
        </div>
      ) : null}
      <div className="map-toolbar map-clean-hide" role="group" aria-label="Map controls">
        <button type="button" aria-label="Reset view" onClick={resetView}>
          Reset view
        </button>
        <label>
          Jump to a node{" "}
          <select
            aria-label="Jump to a node"
            value={activeNodeId ?? ""}
            onChange={(e) => {
              if (e.target.value) selectNode(e.target.value);
            }}
          >
            <option value="">Choose a node</option>
            <option value="repo">This repo</option>
            {drawn.map((e) => (
              <option key={nodeIdOfFinding(e.idx)} value={nodeIdOfFinding(e.idx)}>Secret {e.idx + 1} - {e.item.title}</option>
            ))}
            {visiblePosture.map((e) => (
              <option key={nodeIdOfPosture(e.idx)} value={nodeIdOfPosture(e.idx)}>{postureDisplayLabel.get(e.idx)} - {e.item.title}</option>
            ))}
            {fileNodes.map((f) => (
              <option key={nodeIdOfFile(f.file)} value={nodeIdOfFile(f.file)}>{f.file}</option>
            ))}
          </select>
        </label>
      </div>
      <div
        className="map-plane"
        ref={planeRef}
        tabIndex={0}
        role="group"
        aria-label="3-D usage map plane. Drag to spin, pinch or scroll to zoom, tap a node to select it."
        onKeyDown={onPlaneKeyDown}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerCancel}
        style={{ touchAction: "none", position: "relative" }}
      >
        <p className="map-sr-summary">{srSummary}</p>
        <button
          type="button"
          className="map-fullscreen-btn"
          aria-label={isFullscreen ? "Exit full screen" : "Full screen"}
          aria-pressed={isFullscreen}
          title={isFullscreen ? "Exit full screen (Esc)" : "Full screen"}
          onClick={(e) => {
            e.stopPropagation();
            toggleFullscreen();
          }}
          onPointerDown={(e) => e.stopPropagation()}
          onPointerUp={(e) => e.stopPropagation()}
        >
          {isFullscreen ? (
            <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M2 6h4V2" />
              <path d="M14 6h-4V2" />
              <path d="M2 10h4v4" />
              <path d="M14 10h-4v4" />
            </svg>
          ) : (
            <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M2 6V2h4" />
              <path d="M14 6V2h-4" />
              <path d="M2 10v4h4" />
              <path d="M14 10v4h-4" />
            </svg>
          )}
        </button>
      </div>
      <p className="small map-hint map-clean-hide">
        Swipe to spin the map, pinch or scroll to zoom, tap a node to select it. Swiping inside the map never scrolls the page. Node captions, edge labels, and test connections appear as you zoom in, and always for the selected track. Press [ and ] to step between neighbours, 0 to reset the view, Esc to deselect or to leave full screen.
      </p>
      {categoriesPresent.length > 1 ? (
        <p className="small map-hint map-clean-hide">Category buttons above the plane show or hide each category; the lists below never change.</p>
      ) : null}
      {findings.length === 0 && posture.length === 0 ? (
        <p className="small map-clean-hide">No secrets in this report and no posture issues either, so the map shows just this repo. Scan a repo with secrets to see its findings and files mapped here.</p>
      ) : findings.length > 0 && !hasUsage && foundRefs === 0 ? (
        <p className="small map-clean-hide">These findings carry no usage data, so there are no edges yet - the nodes are the findings and the files that hold them.</p>
      ) : null}
      {activeNodeId ? (
        <nav className="map-breadcrumb map-clean-hide" aria-label="Map breadcrumb">
          {path.map((id, i) => (
            <span key={`${id}-${i}`}>
              {i > 0 ? <span aria-hidden="true"> › </span> : null}
              <button type="button" className="secondary" onClick={() => goToCrumb(i)} aria-label={i === 0 ? "Back to the full map view" : `Back to ${labelOf(id)}`}>
                {labelOf(id)}
              </button>
            </span>
          ))}
        </nav>
      ) : null}
      <div className="map-track-detail" aria-live="polite">
        {selFinding && selFindingUsage ? (
          <>
            <p>
              <b>Secret {selFinding.idx + 1} - {selFinding.item.title}</b> · <code className="inline">{selFinding.item.file}:{selFinding.item.line}</code>
              {triageLabel ? <> · {triageLabel}</> : null}
              {selFindingUsage.deadEnd ? (
                <> · <span className="pill dead-end">Dead end</span> Nothing in this repo references this key - a true dead end{selFindingUsage.historyOnly ? " (usage checked against the current files only)" : ""}.</>
              ) : totalRefs === 0 ? (
                <> · No references recorded.</>
              ) : trackSegments.length > 0 ? (
                <>
                  {" "}· This file reads this secret, so rotating it means updating this file too. {trackSegments.join("; ")}
                  {totalRefs > 10 ? ` (+${totalRefs - 10} more)` : ""}
                  {selFindingUsage.historyOnly ? " (usage checked against the current files only)" : ""}
                </>
              ) : (
                <> · Used by: {totalRefs} reference{totalRefs === 1 ? "" : "s"} (file list not shown){selFindingUsage.historyOnly ? " (usage checked against the current files only)" : ""}.</>
              )}
            </p>
            <p>
              {onShowFinding ? (
                <button type="button" className="secondary" onClick={() => onShowFinding(selFinding.idx)}>Show this finding in the list</button>
              ) : null}
            </p>
            {neighbourControls}
          </>
        ) : selPosture ? (
          <>
            <p>
              <b>{postureDisplayLabel.get(selPosture.idx)} - {selPosture.item.title}</b> · {categoryLabel(selPosture.category)} · {selPosture.item.severity}
              {typeof selPosture.item.file === "string" && selPosture.item.file.length > 0 ? (
                <> · <code className="inline">{selPosture.item.file}{typeof selPosture.item.line === "number" && selPosture.item.line > 0 ? `:${selPosture.item.line}` : ""}</code></>
              ) : (
                <> · No single file</>
              )}
            </p>
            <p>{selPosture.item.detail}</p>
            <p className="fix"><b>Fix:</b> {selPosture.item.fix}</p>
            {neighbourControls}
          </>
        ) : selFile ? (
          <>
            <p>
              <b>{selFile.file}</b> · {selFile.count} finding{selFile.count === 1 ? "" : "s"} live in this file
            </p>
            <p>
              <button type="button" onClick={() => onSelectFile(selFile.file)}>Filter list to this file</button>
            </p>
            {neighbourControls}
          </>
        ) : activeNodeId === "repo" ? (
          <p>
            {posture.length === 0 ? (
              <><b>This repo</b> · {drawn.length} findings and {fileNodes.length} files drawn on this map. Select a finding or a file to follow its connections.</>
            ) : (
              <><b>This repo</b> · {drawn.length} secrets and {visiblePosture.length} posture issues drawn on this map. Select a finding or a file to follow its connections.</>
            )}
          </p>
        ) : (
          <p className="small">Tap a finding node to follow its track - the secret, the files that use it, and the file it lives in.</p>
        )}
      </div>
    </div>
  );
}
