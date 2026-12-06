// Shared map model: edge copy, traversal, categories, caps, and the
// sector layout the 3-D map lifts into 3-D (src/lib/map-3d.ts).
//
// Pure functions only - no React, no DOM - so the layout, traversal,
// edge copy and categories can be unit-tested without a browser. The
// component (src/components/Map3D.tsx) owns rendering and event
// wiring and calls into this module.
//
// History: Phase 18 (Worker A, 2026-11-26) built this module as the
// pure view-transform / traversal model for the 2-D dynamic
// spider-web map (480x480 world, ViewTransform, pan/zoom, node
// dragging and pinning, SVG label clustering). On 2026-12-05 the
// 3-D map replaced the 2-D plane, and the 2-D-only helpers were
// removed with it: fitView, clampView, zoomAt, zoomByFactor, panBy,
// zoomToNode, worldToScreen, screenToWorld, viewTransformString,
// ringLayout, resolveNodePositions, togglePin, clusterEdgeLabels,
// clusterLabelText, edgeLabelThresholdWorld, resolveLabelCollisions
// (and the ViewTransform type, MIN_ZOOM, MAX_ZOOM, WORLD_W,
// WORLD_H). What remains is what the 3-D map shares: the sector
// layout, the traversal, the edge copy, the categories, and the caps.

export type EdgeKind = "code" | "test" | "own" | "found";

export function edgeLabelText(kind: EdgeKind): string {
  if (kind === "code") return "used in code";
  if (kind === "test") return "used in tests";
  if (kind === "found") return "found in";
  return "lives in";
}

/**
 * Plain-English edge detail, built ONLY from the named args - never
 * from a secret fragment (this module never sees one). The "own"
 * case uses refFile/refLine: that is the file the finding lives in.
 */
export function edgeDetailText(args: {
  findingTitle: string;
  findingFile: string;
  findingLine: number;
  refFile: string;
  refLine: number;
  kind: EdgeKind;
}): string {
  const { findingTitle, findingFile, findingLine, refFile, refLine, kind } = args;
  if (kind === "code") {
    return `Secret ${findingTitle} lives in ${findingFile}:${findingLine} and is read by ${refFile}:${refLine}. Rotating it means updating that file too.`;
  }
  if (kind === "test") {
    return `Secret ${findingTitle} lives in ${findingFile}:${findingLine} and is read by ${refFile}:${refLine} in a test - it proves the value is exercised, not that production uses it.`;
  }
  if (kind === "found") {
    // Phase 19: a posture finding and the file it comes from. The
    // finding and the file are the same location, so only the file
    // is named; a line of 0 means the issue has no single line.
    const loc = refLine > 0 ? `${refFile}:${refLine}` : refFile;
    return `Finding ${findingTitle} was found in ${loc}.`;
  }
  return `Secret ${findingTitle} lives in ${refFile}:${refLine} - this is the file the secret itself sits in.`;
}

/**
 * Adjacency in BOTH directions; deduped by neighbour id (first kind
 * wins). "repo" has no neighbours. Self-loops are not neighbours.
 */
export function neighboursOf(
  nodeId: string,
  edges: { fromId: string; toId: string; kind: EdgeKind }[],
): { id: string; kind: EdgeKind }[] {
  if (nodeId === "repo") return [];
  const seen = new Set<string>();
  const out: { id: string; kind: EdgeKind }[] = [];
  for (const e of edges) {
    let neighbour: string | null = null;
    if (e.fromId === nodeId) neighbour = e.toId;
    else if (e.toId === nodeId) neighbour = e.fromId;
    if (neighbour === null || neighbour === nodeId || seen.has(neighbour)) continue;
    seen.add(neighbour);
    out.push({ id: neighbour, kind: e.kind });
  }
  return out;
}

/**
 * Append nextId to the traversal path - unless it equals the last
 * element (an immediate backtrack), in which case the path is
 * returned unchanged.
 */
export function traverseStep(path: string[], nextId: string): string[] {
  if (path.length > 0 && path[path.length - 1] === nextId) return path;
  return [...path, nextId];
}

/** Pop the last element; never pops the last element of a 1-element path. */
export function traverseBack(path: string[]): string[] {
  if (path.length <= 1) return path;
  return path.slice(0, -1);
}

// ------------------------------------------------------------------ Phase 19
// Map categories: every finding on the plane belongs to one
// category, and the node carries it as a SHAPE plus a short code
// inside the node, never colour alone. Secrets stay circles (the
// existing shape); each posture category gets its own polygon, so
// the shape survives dark mode, dimming, and colour blindness.
// The legend in the component renders these same shapes.

export type PostureCategory =
  | "code-risk"
  | "actions"
  | "container"
  | "exposed-file"
  | "install-script"
  | "web-config"
  | "ci"
  | "tls"
  | "xss"
  | "logging"
  | "iac"
  | "k8s"
  | "supply"
  | "hygiene";

export type MapCategory = "secrets" | PostureCategory;

export interface MapCategoryMeta {
  label: string;
  shortLabel: string;
  /** Two-letter code drawn inside the node (secrets use S plus a number). */
  code: string;
  /** Polygon sides for the node shape; 0 means a circle (secrets). */
  sides: number;
  /** Rotation in degrees; vertices start at -90 degrees (top). */
  rotation: number;
}

export const MAP_CATEGORY_META: Record<MapCategory, MapCategoryMeta> = {
  secrets: { label: "Secrets", shortLabel: "secrets", code: "S", sides: 0, rotation: 0 },
  "code-risk": { label: "Code risks", shortLabel: "code risk", code: "CR", sides: 4, rotation: 0 },
  actions: { label: "Actions hardening", shortLabel: "actions", code: "AC", sides: 4, rotation: 45 },
  container: { label: "Container hardening", shortLabel: "container", code: "CN", sides: 6, rotation: 0 },
  "exposed-file": { label: "Exposed files", shortLabel: "exposed file", code: "EX", sides: 3, rotation: 0 },
  "install-script": { label: "Install scripts", shortLabel: "install script", code: "IS", sides: 5, rotation: 0 },
  "web-config": { label: "Web config", shortLabel: "web config", code: "WB", sides: 8, rotation: 22.5 },
  ci: { label: "CI pipelines", shortLabel: "CI", code: "CI", sides: 7, rotation: 0 },
  tls: { label: "TLS and network", shortLabel: "TLS", code: "TL", sides: 9, rotation: 20 },
  xss: { label: "XSS sinks", shortLabel: "XSS", code: "XS", sides: 5, rotation: 36 },
  logging: { label: "Logs and errors", shortLabel: "logging", code: "LG", sides: 6, rotation: 30 },
  iac: { label: "Infrastructure as code", shortLabel: "IaC", code: "IA", sides: 4, rotation: 22.5 },
  k8s: { label: "Kubernetes", shortLabel: "K8s", code: "K8", sides: 10, rotation: 0 },
  supply: { label: "Supply chain", shortLabel: "supply", code: "SU", sides: 10, rotation: 18 },
  hygiene: { label: "Hygiene", shortLabel: "hygiene", code: "HY", sides: 3, rotation: 180 },
};

/** Display order of the categories on the plane: secrets first,
 *  then the new Phase 19 categories, Phase 20 after them, Phase 22
 *  after those, hygiene last. */
export const MAP_CATEGORY_ORDER: MapCategory[] = [
  "secrets",
  "code-risk",
  "actions",
  "container",
  "exposed-file",
  "install-script",
  "web-config",
  "ci",
  "tls",
  "xss",
  "logging",
  "iac",
  "k8s",
  "supply",
  "hygiene",
];

const POSTURE_CATEGORIES: PostureCategory[] = [
  "code-risk",
  "actions",
  "container",
  "exposed-file",
  "install-script",
  "web-config",
  "ci",
  "tls",
  "xss",
  "logging",
  "iac",
  "k8s",
  "supply",
  "hygiene",
];

/**
 * The map category of a posture issue. Issues without a category
 * (older reports, pre-Phase 19) count as hygiene, so nothing ever
 * drops off the plane for missing a label.
 */
export function postureCategoryOf(issue: { category?: string }): PostureCategory {
  const c = issue.category;
  return c !== undefined && (POSTURE_CATEGORIES as string[]).includes(c) ? (c as PostureCategory) : "hygiene";
}

export function categoryLabel(category: string): string {
  return categoryMeta(category).label;
}

/**
 * Fallback metadata for a category the map does not know (Dec 5,
 * 2026, 3-D map integration): a category added elsewhere - a new
 * posture category such as "iac", "k8s" or "supply" landing in the
 * PostureIssue type before its shape is added to MAP_CATEGORY_META
 * - must never break rendering. It gets a distinct shape (7 sides,
 * rotation 30 - no known category uses that sides/rotation pair)
 * and the "Other" label, so the node still draws and the legend
 * still names it. postureCategoryOf still maps a missing or unknown
 * category to hygiene; this fallback is the second layer, for a
 * category that reaches the map with its own name intact.
 */
export const UNKNOWN_MAP_CATEGORY_META: MapCategoryMeta = {
  label: "Other",
  shortLabel: "other",
  code: "??",
  sides: 7,
  rotation: 30,
};

/** Category metadata lookup with the unknown-category fallback. */
export function categoryMeta(category: string): MapCategoryMeta {
  return (MAP_CATEGORY_META as Record<string, MapCategoryMeta>)[category] ?? UNKNOWN_MAP_CATEGORY_META;
}

/**
 * Polygon points for a category node shape, as an SVG points
 * string ("x,y x,y ...", one decimal). Vertices start at the top
 * (-90 degrees) and go clockwise. sides < 3 or a non-positive
 * radius returns "" (the caller draws a circle instead).
 */
export function categoryPolygonPoints(sides: number, rotation: number, cx: number, cy: number, r: number): string {
  if (!(sides >= 3) || !(r > 0)) return "";
  const pts: string[] = [];
  for (let i = 0; i < sides; i++) {
    const a = (((-90 + rotation + (360 / sides) * i) * Math.PI) / 180);
    pts.push(`${(cx + r * Math.cos(a)).toFixed(1)},${(cy + r * Math.sin(a)).toFixed(1)}`);
  }
  return pts.join(" ");
}

/**
 * Category filter: returns the items whose category is not hidden.
 * Filtering only changes what the plane shows, never the report
 * counts, so this is a pure view helper. An empty hidden set
 * returns a copy of the input.
 */
export function filterByCategory<T extends { category: MapCategory }>(items: readonly T[], hidden: ReadonlySet<MapCategory>): T[] {
  if (hidden.size === 0) return [...items];
  return items.filter((item) => !hidden.has(item.category));
}

/**
 * Rendering cap: the first `cap` items, plus how many were left
 * out. A cap is a rendering limit, never a data cap: the hidden
 * count is what the cap label reports, and every item stays in the
 * list below the map.
 */
export function cappedSlice<T>(items: readonly T[], cap: number): { shown: T[]; hidden: number } {
  const n = Math.max(0, Math.floor(cap));
  return { shown: items.slice(0, n), hidden: Math.max(0, items.length - n) };
}

/**
 * The honest cap line for the plane, or null when nothing was
 * capped. The caller states the cap maxima alongside this when a
 * cap binds.
 */
export function capNote(shown: number, total: number, noun: string): string | null {
  if (total <= shown) return null;
  return `Showing first ${shown} of ${total} ${noun} on the map; the full list is below.`;
}

/** Phase 19 rendering caps (raised from 12 findings / 24 nodes):
 *  24 secret nodes, 24 posture nodes, 32 file nodes. The plane
 *  states these maxima whenever a cap binds. */
export const MAP_MAX_SECRET_NODES = 24;
export const MAP_MAX_POSTURE_NODES = 24;
export const MAP_MAX_FILE_NODES = 32;

/**
 * Sector layout: order parents and claim files so connected nodes
 * sit on the same side and their edges do not intersect (Freddy,
 * 2026-11-28: "have the connected on the same side so that line
 * don't intersect", and the map is free to expand outward).
 *
 * Two rules, both pure and unit-tested in test-map-ordering.ts:
 *
 * 1. Greedy parent order. Parents (findings + posture issues) are
 *    ordered so parents sharing files sit next to each other: start
 *    with the most-connected parent, then always append the
 *    unplaced parent sharing the most files with the placed set. A
 *    shared OWN file counts 10, a shared reference 1: the own edge
 *    is the visible one (code/test edges hide at fit zoom), so
 *    owners of the same file cluster first. Ties keep input order.
 *
 * 2. Median claim. Each file is claimed by the median parent that
 *    OWNS it (lower median), or, when no drawn parent owns it, the
 *    median parent that references it. First-claim let one early
 *    parent hoard every shared file in its sector: on the live
 *    self-scan, S8 claimed all four shared test files, so fourteen
 *    own edges crossed the map to reach them (33 own-edge
 *    crossings). The median owner puts the file in the middle of
 *    its owners.
 *
 * Measured on the live self-scan report (39 secrets, 24 drawn,
 * 10 files): own-edge crossings 33 -> 0, total crossings 202 ->
 * 129, mean edge span 71 -> 54 degrees. The remaining crossings
 * are all code/test edges, which hide at fit zoom; two findings
 * sharing two test files cannot be drawn without a crossing on
 * straight edges, so the test-edge floor is structural, not a bug.
 * Evidence: test-results/map-crossings-2026-11-28.md.
 */
export interface SectorLayoutParent {
  /** Node id, e.g. "finding:3" or "posture:1". */
  id: string;
  /** Ring radius for this parent. */
  radius: number;
  /** The file this parent lives in ("" when it has none). */
  ownFile: string;
  /** Files this parent references (code/test uses), may repeat. */
  refs: string[];
}

export function computeSectorLayout(
  parents: SectorLayoutParent[],
  fileIds: string[],
  centre: { x: number; y: number },
  fileRadius: number,
): {
  positions: Map<string, { x: number; y: number }>;
  order: string[];
  claimParent: Map<string, string>;
} {
  const byId = new Map(parents.map((p) => [p.id, p]));
  const connOf = new Map<string, Set<string>>();
  for (const p of parents) {
    const s = new Set<string>();
    if (p.ownFile) s.add(p.ownFile);
    for (const f of p.refs) if (f) s.add(f);
    connOf.set(p.id, s);
  }
  // 1. Greedy order.
  const order: string[] = [];
  const remaining = new Set(parents.map((p) => p.id));
  const sharedWith = (id: string): number => {
    let n = 0;
    for (const placedId of order) {
      for (const f of connOf.get(id) ?? []) {
        if (!connOf.get(placedId)?.has(f)) continue;
        n += byId.get(id)?.ownFile === f && byId.get(placedId)?.ownFile === f ? 10 : 1;
      }
    }
    return n;
  };
  while (remaining.size > 0) {
    let best: string | null = null;
    let bestScore = -1;
    let bestLast = -1;
    for (const id of remaining) {
      const score = sharedWith(id);
      const lastId = order.length > 0 ? order[order.length - 1] : null;
      const last = lastId ? [...(connOf.get(id) ?? [])].filter((f) => connOf.get(lastId)?.has(f)).length : 0;
      if (score > bestScore || (score === bestScore && last > bestLast)) {
        best = id;
        bestScore = score;
        bestLast = last;
      }
    }
    // best is never null while remaining is non-empty.
    order.push(best!);
    remaining.delete(best!);
  }
  // 2. Median claim.
  const orderPos = new Map(order.map((id, i) => [id, i]));
  const ownersOf = new Map<string, string[]>();
  const refsOf = new Map<string, string[]>();
  for (const p of parents) {
    if (p.ownFile) {
      if (!ownersOf.has(p.ownFile)) ownersOf.set(p.ownFile, []);
      ownersOf.get(p.ownFile)!.push(p.id);
    }
    for (const f of p.refs) {
      if (!f) continue;
      if (!refsOf.has(f)) refsOf.set(f, []);
      refsOf.get(f)!.push(p.id);
    }
  }
  const claimParent = new Map<string, string>();
  for (const f of new Set([...ownersOf.keys(), ...refsOf.keys()])) {
    const owners = [...new Set(ownersOf.get(f) ?? [])].sort((a, b) => (orderPos.get(a) ?? 0) - (orderPos.get(b) ?? 0));
    if (owners.length > 0) {
      claimParent.set(f, owners[Math.floor((owners.length - 1) / 2)]);
    } else {
      const refs = [...new Set(refsOf.get(f) ?? [])].sort((a, b) => (orderPos.get(a) ?? 0) - (orderPos.get(b) ?? 0));
      claimParent.set(f, refs[Math.floor((refs.length - 1) / 2)]);
    }
  }
  // 3. Group files by claim parent, in map order, own file first.
  const fanOf = new Map<string, string[]>();
  for (const pid of order) {
    const p = byId.get(pid)!;
    const files = [p.ownFile, ...p.refs].filter((f): f is string => typeof f === "string" && f.length > 0);
    for (const f of files) {
      if (claimParent.get(f) !== pid) continue;
      if (!fanOf.has(pid)) fanOf.set(pid, []);
      if (!fanOf.get(pid)!.includes(f)) fanOf.get(pid)!.push(f);
    }
  }
  // 4. Sector slot math (unchanged from the original basePositions):
  // the circle is divided into leaf slots, one per file plus one
  // per childless parent; each parent owns the sector covering its
  // files and sits at the sector centre on its ring; files sit in
  // their slots on the inner ring inside that sector; unparented
  // files get slots of their own at the end.
  const positions = new Map<string, { x: number; y: number }>();
  positions.set("repo", { x: centre.x, y: centre.y });
  const level1 = order.map((id) => ({ id, radius: byId.get(id)!.radius, files: fanOf.get(id) ?? [] }));
  const unparented: string[] = [];
  for (const f of fileIds) {
    let claimed = false;
    for (const files of fanOf.values()) if (files.includes(f)) {
      claimed = true;
      break;
    }
    if (!claimed) unparented.push(f);
  }
  const leaves = level1.reduce((n, p) => n + Math.max(1, p.files.length), 0) + unparented.length;
  const slot = leaves > 0 ? (2 * Math.PI) / leaves : 0;
  const place = (angle: number, radius: number) => ({ x: centre.x + radius * Math.cos(angle), y: centre.y + radius * Math.sin(angle) });
  let cursor = -Math.PI / 2;
  for (const p of level1) {
    const count = Math.max(1, p.files.length);
    positions.set(p.id, place(cursor + (slot * count) / 2, p.radius));
    p.files.forEach((file, j) => positions.set(`file:${file}`, place(cursor + slot * (j + 0.5), fileRadius)));
    cursor += slot * count;
  }
  unparented.forEach((file, j) => positions.set(`file:${file}`, place(cursor + slot * (j + 0.5), fileRadius)));
  return { positions, order, claimParent };
}
