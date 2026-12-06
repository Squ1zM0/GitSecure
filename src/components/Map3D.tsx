// 3-D node map (GitSecure 3-D map, Dec 5, 2026).
//
// The 3-D view REPLACES the 2-D UsageMap as the default map view.
// Same report data, same props as UsageMap, same selection and
// traversal semantics; only the rendering is new. The 2-D sector
// positions from computeSectorLayout are LIFTED into 3-D (see
// src/lib/map-3d.ts), never re-laid out, so the sector grouping
// guarantees survive.
//
// Interaction, as Freddy described it: swipe left/right and up/down
// spins the structure around the pivot (the centroid of the actual
// nodes, which never moves), pinch and +/- buttons zoom the camera
// distance (clamped 0.5x to 3x the initial distance), tap selects a
// node (detail panel, same as the 2-D map). Selecting a node rotates
// the camera to face it WITHOUT moving the pivot. Traversal
// (next/previous neighbour, breadcrumb) reuses neighboursOf,
// traverseStep and traverseBack, same as the 2-D map.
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
import type { PostureIssue, SecretFinding, SecretUsage } from "@/lib/types";
import {
  MAP3D_FOV_DEGREES,
  MAP3D_PICK_THRESHOLD_PX,
  MAP_CATEGORY_META,
  MAP_CATEGORY_ORDER,
  MAP_MAX_FILE_NODES,
  MAP_MAX_POSTURE_NODES,
  MAP_MAX_SECRET_NODES,
  boundingSphere,
  cappedSlice,
  categoryMeta,
  centroid,
  clampDistance,
  edgeLabelText,
  faceNodeAzimuth,
  initialCameraDistance,
  lerpOrbit,
  liftPositions,
  neighboursOf,
  orbitFromSwipe,
  orbitToCamera,
  pickNode,
  traverseBack,
  traverseStep,
  type EdgeKind,
  type Map3DNodeKind,
  type MapCategory,
  type OrbitState,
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
  groups: { mesh: THREE.InstancedMesh; records: NodeRecord[] }[];
  repoMesh: THREE.Mesh;
  solidLines: THREE.LineSegments;
  dashedLines: THREE.LineSegments;
  labelGroup: THREE.Group;
  dispose: () => void;
}

const INITIAL_AZIMUTH = 0.6;
const INITIAL_POLAR = 1.05;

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

  const planeRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<SceneHandle | null>(null);
  const orbitRef = useRef<OrbitState | null>(null);
  const targetRef = useRef<OrbitState | null>(null);
  const initialOrbitRef = useRef<OrbitState | null>(null);
  const dirtyRef = useRef(false);
  const pointersRef = useRef(new Map<number, { x: number; y: number }>());
  const pinchRef = useRef<{ prevDist: number } | null>(null);
  const pressRef = useRef({ time: 0, x: 0, y: 0, moved: false });
  const gestureRef = useRef<"orbit" | "pinch" | null>(null);
  const zoomedRef = useRef(false);
  const showDetailRef = useRef(showDetail);
  const sceneDataSigRef = useRef("");
  const interactedRef = useRef(false);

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

  const pivot = useMemo(() => centroid([...positions3D.values()]), [positions3D]);
  const initialDistance = useMemo(() => {
    const sphere = boundingSphere([...positions3D.values()]);
    // A report with only the repo node has a zero-radius sphere;
    // fit a floor of 140 world units instead so the centre node and
    // its label sit inside the frame with breathing room, like the
    // 2-D map's fit view. Real reports have a radius above 200, so
    // the floor never binds there. The fit uses the container
    // aspect, so on a portrait phone the narrower horizontal field
    // decides and no outer node is pushed off the side.
    const aspect = viewport.h > 0 ? viewport.w / viewport.h : 1;
    return initialCameraDistance({ centre: sphere.centre, radius: Math.max(sphere.radius, 140) }, MAP3D_FOV_DEGREES, 1.2, aspect);
  }, [positions3D, viewport]);
  const initialOrbit = useMemo<OrbitState>(
    () => ({ azimuth: INITIAL_AZIMUTH, polar: INITIAL_POLAR, distance: initialDistance, pivot }),
    [initialDistance, pivot],
  );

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
  const isAtFit = (distance: number) => distance >= initialOrbit.distance * 0.95;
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

  // --- camera control -------------------------------------------------
  const markDirty = () => {
    dirtyRef.current = true;
  };
  const snapOrbit = (orbit: OrbitState) => {
    orbitRef.current = { ...orbit, pivot: { ...orbit.pivot } };
    targetRef.current = { ...orbit, pivot: { ...orbit.pivot } };
    markDirty();
  };
  const selectNode = (id: string) => {
    interactedRef.current = true;
    setSelected({ type: "node", id });
    setPath(id === "repo" ? ["repo"] : ["repo", id]);
    setNeighbourIdx(0);
    const target = targetRef.current ?? initialOrbit;
    const pos = positions3D.get(id);
    const next: OrbitState = pos
      ? { ...target, azimuth: faceNodeAzimuth(pos, pivot, target.azimuth) }
      : { ...target };
    targetRef.current = next;
    // Selecting a node rotates the camera to face it WITHOUT moving
    // the pivot, and never changes polar or distance.
    if (reducedMotion) orbitRef.current = { ...next, pivot: { ...next.pivot } };
    markDirty();
  };
  const deselect = () => {
    setSelected(null);
    setPath(["repo"]);
    setNeighbourIdx(0);
  };
  const resetView = () => {
    targetRef.current = { ...initialOrbit, pivot: { ...initialOrbit.pivot } };
    if (reducedMotion) orbitRef.current = { ...initialOrbit, pivot: { ...initialOrbit.pivot } };
    markDirty();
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
  const zoomBy = (factor: number) => {
    interactedRef.current = true;
    const target = targetRef.current ?? initialOrbit;
    const next = { ...target, distance: clampDistance(target.distance * factor, initialOrbit.distance) };
    targetRef.current = next;
    if (reducedMotion) orbitRef.current = { ...next, pivot: { ...next.pivot } };
    markDirty();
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
    const distance = orbitRef.current?.distance ?? initialOrbit.distance;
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
    markDirty();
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
    renderer.setClearColor(0x000000, 0);
    renderer.domElement.setAttribute("aria-hidden", "true");
    renderer.domElement.style.display = "block";
    renderer.domElement.style.width = "100%";
    renderer.domElement.style.height = "100%";
    el.appendChild(renderer.domElement);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(MAP3D_FOV_DEGREES, width / height, 1, 10000);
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
      groups,
      repoMesh,
      solidLines,
      dashedLines,
      labelGroup,
      dispose: () => {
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
    // New data resets the camera to the fit view. A resize alone
    // (viewport change, same nodes) keeps the user's camera once
    // they have interacted; before the first interaction the camera
    // follows the fit, so the aspect measured after mount still
    // lands (the first build runs on the default viewport, the
    // measured one arrives a render later).
    const sig = JSON.stringify(nodeRecords.map((r) => [r.id, r.position.x, r.position.y, r.position.z]));
    const dataChanged = sceneDataSigRef.current !== sig;
    sceneDataSigRef.current = sig;
    if (dataChanged || !interactedRef.current || !orbitRef.current || !targetRef.current) {
      orbitRef.current = { ...initialOrbit, pivot: { ...initialOrbit.pivot } };
      targetRef.current = { ...initialOrbit, pivot: { ...initialOrbit.pivot } };
    }
    initialOrbitRef.current = { ...initialOrbit, pivot: { ...initialOrbit.pivot } };
    zoomedRef.current = false;
    setZoomed(false);
    refreshVisualsRef.current();
    const ro = new ResizeObserver(() => {
      const w = el.clientWidth || 640;
      const h = el.clientHeight || 420;
      renderer.setSize(w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      markDirty();
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      handle.dispose();
      if (sceneRef.current === handle) sceneRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mounted, nodeRecords, edges, isDark, initialOrbit]);

  // Visuals follow selection, filters, zoom bucket, detail mode.
  useEffect(() => {
    refreshVisualsRef.current();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, hiddenCats, zoomed, showDetail, isDark]);

  // Render loop: eases the camera toward its target and renders
  // only when something moved. No auto-rotate: with no target
  // change the loop renders nothing after the first frame.
  useEffect(() => {
    let raf = 0;
    let last = performance.now();
    const tick = (now: number) => {
      raf = requestAnimationFrame(tick);
      const handle = sceneRef.current;
      const current = orbitRef.current;
      const target = targetRef.current;
      if (!handle || !current || !target) return;
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      const azDelta = Math.abs(((target.azimuth - current.azimuth + Math.PI * 3) % (Math.PI * 2)) - Math.PI);
      const needsEase =
        azDelta > 0.0005 || Math.abs(target.polar - current.polar) > 0.0005 || Math.abs(target.distance - current.distance) > 0.5;
      if (needsEase) {
        const t = reducedMotion ? 1 : 1 - Math.exp(-dt * 10);
        orbitRef.current = lerpOrbit(current, target, t);
        markDirty();
      }
      const curOrbit = orbitRef.current ?? current;
      // Zoom bucket: captions and test edges flip when the camera
      // passes 0.8x the initial distance.
      const initial = initialOrbitRef.current;
      if (initial) {
        const z = curOrbit.distance < initial.distance * 0.8 || showDetailRef.current;
        if (z !== zoomedRef.current) {
          zoomedRef.current = z;
          setZoomed(z);
        }
      }
      if (!dirtyRef.current) return;
      dirtyRef.current = false;
      const { position, lookAt } = orbitToCamera(curOrbit);
      handle.camera.position.set(position.x, position.y, position.z);
      handle.camera.lookAt(lookAt.x, lookAt.y, lookAt.z);
      handle.renderer.render(handle.scene, handle.camera);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reducedMotion]);

  // Wheel zoom: the handler is attached NATIVELY (passive: false)
  // so it can preventDefault; wheel over the map zooms, the page
  // scrolls normally outside the map box.
  useEffect(() => {
    if (!mounted) return;
    const el = planeRef.current;
    if (!el) return;
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      interactedRef.current = true;
      zoomBy(Math.exp(ev.deltaY * 0.0015));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mounted, initialOrbit]);

  // --- pointer handling (one code path for mouse/touch/pen) --------
  const pointFromEvent = (e: { clientX: number; clientY: number; currentTarget: Element }) => {
    const rect = e.currentTarget.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  };
  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    interactedRef.current = true;
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // A released pointer has nothing to capture; the gesture ends.
    }
    const pt = pointFromEvent(e);
    pointersRef.current.set(e.pointerId, pt);
    pressRef.current = { time: Date.now(), x: pt.x, y: pt.y, moved: false };
    if (pointersRef.current.size === 2) {
      const [a, b] = [...pointersRef.current.values()];
      pinchRef.current = { prevDist: Math.hypot(a.x - b.x, a.y - b.y) };
      gestureRef.current = "pinch";
      return;
    }
    gestureRef.current = "orbit";
  };
  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!pointersRef.current.has(e.pointerId)) return;
    const pt = pointFromEvent(e);
    pointersRef.current.set(e.pointerId, pt);
    if (Math.hypot(pt.x - pressRef.current.x, pt.y - pressRef.current.y) > 8) pressRef.current.moved = true;
    if (pointersRef.current.size === 2 && pinchRef.current) {
      const [a, b] = [...pointersRef.current.values()];
      const dist = Math.hypot(a.x - b.x, a.y - b.y);
      const prev = pinchRef.current;
      if (dist > 0 && prev.prevDist > 0) {
        const target = targetRef.current ?? initialOrbit;
        const next = { ...target, distance: clampDistance(target.distance * (prev.prevDist / dist), initialOrbit.distance) };
        targetRef.current = next;
        if (reducedMotion) orbitRef.current = { ...next, pivot: { ...next.pivot } };
        markDirty();
      }
      pinchRef.current = { prevDist: dist };
      return;
    }
    if (gestureRef.current === "orbit") {
      const target = targetRef.current ?? initialOrbit;
      // Swipe deltas are read from the last pointer position, kept
      // in a ref on the element so the updater never reads stale
      // state. The last point is stored on the pointer record.
      const last = (e.currentTarget as HTMLDivElement & { __lastPt?: { x: number; y: number } }).__lastPt ?? pressRef.current;
      const dx = pt.x - last.x;
      const dy = pt.y - last.y;
      (e.currentTarget as HTMLDivElement & { __lastPt?: { x: number; y: number } }).__lastPt = pt;
      targetRef.current = orbitFromSwipe(target, dx, dy);
      if (reducedMotion) orbitRef.current = { ...targetRef.current, pivot: { ...targetRef.current.pivot } };
      markDirty();
    }
  };
  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    pointersRef.current.delete(e.pointerId);
    if (pointersRef.current.size < 2) pinchRef.current = null;
    if (pointersRef.current.size === 0) {
      const wasTap = !pressRef.current.moved && Date.now() - pressRef.current.time < 300;
      const pt = pointFromEvent(e);
      if (wasTap && gestureRef.current === "orbit") {
        const handle = sceneRef.current;
        const orbit = orbitRef.current;
        const el = planeRef.current;
        if (handle && orbit && el) {
          const id = pickNode(
            pt,
            nodeRecords.map((r) => ({ id: r.id, position: r.position })),
            orbitToCamera(orbit),
            { width: el.clientWidth || 640, height: el.clientHeight || 420 },
            MAP3D_PICK_THRESHOLD_PX,
            MAP3D_FOV_DEGREES,
          );
          if (id) selectNode(id);
          else deselect();
        }
      }
      gestureRef.current = null;
      (e.currentTarget as HTMLDivElement & { __lastPt?: { x: number; y: number } }).__lastPt = undefined;
    }
  };
  const onPointerCancel = (e: React.PointerEvent<HTMLDivElement>) => {
    pointersRef.current.delete(e.pointerId);
    if (pointersRef.current.size < 2) pinchRef.current = null;
    if (pointersRef.current.size === 0) gestureRef.current = null;
  };
  const onPlaneKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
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
    <div>
      {posture.length === 0 ? (
        <p className="small">
          3-D map - follow a secret through the repo. Showing {drawn.length} of {findings.length} findings and {fileNodes.length} files. Tap a finding to highlight its track; tap a file to see its detail, then filter the list from there.
        </p>
      ) : (
        <p className="small">
          3-D map - follow a finding through the repo. Showing {drawn.length} of {findings.length} secrets and {visiblePosture.length} of {posture.length} posture issues across {fileNodes.length} files. Tap a finding to highlight its track; tap a file to see its detail, then filter the list from there.
        </p>
      )}
      {anyCapBinds ? (
        <p className="small">
          Map caps: {MAP_MAX_SECRET_NODES} secrets, {MAP_MAX_POSTURE_NODES} posture issues, {MAP_MAX_FILE_NODES} files.{secretCapNote ? ` ${secretCapNote}` : ""}{postureCapNote ? ` ${postureCapNote}` : ""}{fileCapNote ? ` ${fileCapNote}` : ""}
        </p>
      ) : null}
      <p className="map-legend" aria-label="Map legend">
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
        <div className="map-toolbar" role="group" aria-label="Map category filters">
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
      <div className="map-toolbar" role="group" aria-label="Map controls">
        <button type="button" aria-label="Zoom in" onClick={() => zoomBy(0.8)}>
          Zoom in
        </button>
        <button type="button" aria-label="Zoom out" onClick={() => zoomBy(1.25)}>
          Zoom out
        </button>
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
        aria-label="3-D usage map plane. Swipe to spin, pinch to zoom, tap a node to select it."
        onKeyDown={onPlaneKeyDown}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerCancel}
        style={{ touchAction: "none", position: "relative" }}
      >
        <p className="map-sr-summary">{srSummary}</p>
      </div>
      <p className="small map-hint">
        Swipe to spin the map, pinch or use the zoom buttons to zoom, tap a node to select it. Node captions, edge labels, and test connections appear as you zoom in, and always for the selected track. Press [ and ] to step between neighbours, 0 to reset the view, Esc to deselect.
      </p>
      {categoriesPresent.length > 1 ? (
        <p className="small map-hint">Category buttons above the plane show or hide each category; the lists below never change.</p>
      ) : null}
      {findings.length === 0 && posture.length === 0 ? (
        <p className="small">No secrets in this report and no posture issues either, so the map shows just this repo. Scan a repo with secrets to see its findings and files mapped here.</p>
      ) : findings.length > 0 && !hasUsage && foundRefs === 0 ? (
        <p className="small">These findings carry no usage data, so there are no edges yet - the nodes are the findings and the files that hold them.</p>
      ) : null}
      {activeNodeId ? (
        <nav className="map-breadcrumb" aria-label="Map breadcrumb">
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
