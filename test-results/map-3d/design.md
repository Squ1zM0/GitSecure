# 3-D node map design

Freddy, Dec 5, 2026: he does not like how the 2-D node map looks.
The nodes are to be 3-D modeled instead. The 3-D view REPLACES the
2-D UsageMap as the default map view on every report ("instead").
The SecretsList list view stays. Build launched Dec 5 with his
blanket approval.

## What changes, what does not

- Same report data, new rendering. The 3-D view renders exactly
  what the 2-D map renders: the sector layout and grouping from
  `computeSectorLayout` in `src/lib/map-view.ts` (greedy parent
  order, median file claim), the same edges, the same labels, the
  same rendering caps (24 secrets, 24 posture, 32 files), the same
  15 categories. Nothing about the report changes; only how the
  map is presented.
- The pivot is the middlemost point of the node structure: the
  centroid (mean) of all node positions, computed from the actual
  nodes on each report. It is the centre, not a corner, and it does
  not move when a node is selected.
- Interaction, as Freddy described it: swipe left/right and up/down
  spins the structure around the pivot (orbit). Tap a node to
  select it (detail panel, same as now). From a selected node,
  traverse to the next connected node (next/previous neighbour,
  breadcrumb, same semantics as the current 2-D traversal).
- Mobile-first (Freddy's iPhone is 390px wide), dark mode kept,
  secrets fragment-only, no em dashes in any new copy.
- No auto-rotate. The structure moves only when the user swipes.
  That also satisfies reduced motion by construction; where the
  2-D map eases the camera, snap instead when reduced motion is on.

## 3-D layout (lift, do not re-layout)

Do not compute a fresh 3-D layout. Lift the proven 2-D sector
positions into 3-D so the grouping guarantees survive:

- Take each node's 2-D sector position (x, y) in the 480x480
  world, centre (240, 240). Angle theta = atan2(y - 240, x - 240).
  Horizontal radius r = distance from the centre (findings 225,
  posture 185, files 140, repo 0).
- Height h by node kind: files -45, posture 0, findings +45, repo
  0. Same world units as the 2-D map.
- 3-D position (three.js y-up): (r * cos(theta), h, r * sin(theta)).
  The repo node sits at (0, 0, 0).
- Pivot = centroid = mean of all node positions (repo + findings +
  posture + files). Compute it per report; with an asymmetric
  report it is not the origin, so never assume (0, 0, 0).
- Camera: perspective, fov 50. It orbits the pivot on a sphere:
  azimuth (from horizontal swipe), polar (from vertical swipe,
  clamped 0.15 * PI to 0.85 * PI so the view never flips under
  the floor), distance D (pinch and +/- buttons, clamped 0.5x to
  3x the initial distance). Initial D fits the bounding sphere of
  the structure with margin, computed from the node positions.
- Selecting a node does NOT move the pivot. It rotates the camera
  azimuth/polar so the node faces the viewer (azimuth = the node's
  theta, polar unchanged, distance unchanged), with a short ease.
  That centres the node the way the 2-D zoom-to-node did, without
  moving the centre of the structure.

## Rendering

- Expected route: plain three.js (not @react-three/fiber - the
  scene is mostly static geometry and plain three is lighter).
  The canvas component loads client-only (Next.js dynamic import,
  ssr false) so the server render never touches WebGL. It renders
  a same-size placeholder on the server.
- Measure before committing to three.js: install it, build, and
  record the report page First Load JS delta and the gzipped size
  of the three chunk. Decision rule: if the three.js chunk is over
  about 250 KB gzip, use the fallback instead, and record the
  numbers and the reason in this doc. Fallback: a custom canvas
  2-D projection of the same 3-D math (painter's algorithm, no
  WebGL, no new dependency). The pure math in `src/lib/map-3d.ts`
  is identical either way, so the fallback swaps only the
  renderer.
- Performance, measured not guessed: node counts are already
  capped (24 + 24 + 32 + repo = at most 81 nodes). Render nodes
  with InstancedMesh (one draw call per category shape), edges as
  a single LineSegments geometry, labels as sprites only where
  shown. Reuse Vector3/Matrix4 temporaries; no per-frame
  allocation. Measure frames per second in headless Chromium at
  390px wide (SwiftShader is software rendering, so it is a
  pessimistic measure; if it holds 30 fps there, a real phone GPU
  will be fine) and record the number.
- Node shapes: the 15 categories keep distinct shapes and the
  same colours as the 2-D map (MAP_CATEGORY_META). Map the 2-D
  polygon sides to 3-D geometry (sphere, box, octahedron,
  tetrahedron, and so on). The canvas background is transparent
  so the plane's dark background shows through. (15, not 12:
  Phase 22 landed three new posture categories, iac, k8s, and
  supply, while this build was in flight; Map3D carries colours
  for them plus a fallback for any category the map does not
  know, so an unknown category never breaks rendering.)
- Labels: file names (shortLabel) as sprites, always shown, as
  in the 2-D map. Finding captions ("N uses", severity) only on
  selection or zoom, as in the 2-D map. Edge labels only on the
  selected track. Test edges hide at fit distance (D at or near
  the initial distance) unless on the selected track, mirroring
  the 2-D rule (test edges hide below zoom 1.5 unless selected).
- Category filter toggles stay: a hidden category's nodes and
  edges are not rendered, and hiding never changes report counts.
- Touch: canvas touch-action none so a swipe orbits instead of
  scrolling the page. One finger orbits, two-finger pinch zooms,
  tap selects (pointerdown plus pointerup with under 8px movement
  and under 300ms, the same tap-vs-drag rule as the 2-D map).
  Keep the +/- zoom, Reset view, and prev/next traversal buttons
  for touch users who cannot use the `[` / `]` keys.
- Dropped in 3-D, with the reason: node dragging and pinning.
  In 3-D the node positions ARE the layout; dragging a node
  would break the sector grouping, and pinning is meaningless
  when nothing moves unless dragged. The 2-D tests that assert
  pinning and dragging are 2-D-only and get removed with a note
  saying why (see Tests).

## Files

- NEW `src/lib/map-3d.ts`: pure 3-D math, no DOM, no three.js
  import, unit-testable. `liftTo3D` (2-D sector positions to 3-D
  positions by the rule above), `centroid`, `orbitToCamera`
  (azimuth/polar/distance/pivot to camera position and look-at),
  `projectToScreen` (3-D point to screen x/y at a viewport size,
  perspective), `pickNode` (screen point to nearest node within a
  threshold, for tap selection), `boundingSphere` (initial camera
  distance). Reuse `neighboursOf`, `traverseStep`,
  `traverseBack`, `edgeLabelText`, `MAP_CATEGORY_META`,
  `MAP_CATEGORY_ORDER`, `cappedSlice` from map-view.ts.
- NEW `src/components/Map3D.tsx`: the React component. Same
  props as UsageMap (findings, posture, byFile, onSelectFile,
  onShowFinding, showDetail). Owns the scene, the orbit state,
  selection, traversal state, category filters, and the detail
  panel wiring. Client-only mount.
- `src/components/ReportLists.tsx`: SecretsList renders Map3D
  instead of UsageMap when view is "map". The List/Map toggle
  stays, the #secret-N hash still forces the list view, and the
  map stays the default view. Remove UsageMap and FileMap (see
  below).
- `src/lib/map-view.ts`: remove the 2-D-only helpers once nothing
  calls them (grep first): fitView, clampView, zoomAt,
  zoomByFactor, panBy, zoomToNode, worldToScreen, screenToWorld,
  viewTransformString, resolveNodePositions, resolveLabelCollisions,
  clusterEdgeLabels, clusterLabelText, edgeLabelThresholdWorld,
  ringLayout, categoryPolygonPoints (only if the 3-D view does not
  use it). Keep computeSectorLayout, neighboursOf, traverseStep,
  traverseBack, edgeLabelText, edgeDetailText, MAP_CATEGORY_META,
  MAP_CATEGORY_ORDER, categoryLabel, filterByCategory, cappedSlice,
  capNote, the caps, and the world constants the 3-D lift needs.
- 2-D removal decision (default: replace, per Freddy's
  "instead"): remove UsageMap, FileMap, and the 2-D-only helpers
  above, and do not leave dead code. Before removing, grep for
  every other caller (ReportView, tests, anything else). If a
  caller other than SecretsList uses UsageMap or FileMap, bring
  that to the coordinator instead of guessing. A "2-D / 3-D"
  toggle is NOT the default: it keeps dead code and a second
  interaction model Freddy did not ask for. Only keep the 2-D
  code if the evidence says removing it breaks something that
  cannot be migrated, and say what that is.

## Tests

- NEW `scripts/test-map-3d.ts` plus `"test:map-3d"` in
  package.json. Pure-function checks in the existing map-test
  style: the lift preserves each node's sector angle and its
  ring radius; heights are by node kind; the pivot is the
  centroid of the actual nodes (prove it moves off-origin on an
  asymmetric fixture); orbit from a swipe changes azimuth/polar
  and leaves the pivot fixed; projection puts the pivot at the
  viewport centre; pickNode selects the nearest node within the
  threshold and nothing outside it; traversal from a selected
  node reaches a connected neighbour and the breadcrumb grows;
  caps hold (at most 24 secrets, 24 posture, 32 files drawn).
- Migrate the 2-D map tests as the code changes require:
  test-map-phase18, test-map-phase19, test-map-ordering.
  test-map-ordering tests computeSectorLayout, which does not
  change, so it should survive intact. Remove 2-D-only
  assertions (pan/zoom transform math, label-collision
  resolution, node drag, pinning) and say why in the test file
  at the removal point. Do not weaken a test to make it pass:
  if an assertion described shared behaviour (grouping,
  traversal, caps, categories) it stays or moves to the 3-D
  suite with the same strength.
- test-ui-phase7 renders SecretsList and asserts the map is the
  default view. The 3-D canvas is client-only, so those
  assertions must read the map container/label, not WebGL
  output. Update them to the new component, same strength.
- The suite runner is at ~/workspace/run-suite2.sh (recreated
  Nov 28 after /tmp was wiped; it runs every test:* script
  except the live ones test:history-git, test:techdirect,
  test:mcp).

## Three.js decision (Workstream A, Dec 5, 2026)

DECISION: use plain three.js. The chunk is well under the 250 KB
gzip threshold, so the fallback (custom canvas 2-D projection) is
not needed. The pure math in `src/lib/map-3d.ts` is unchanged
either way.

Measured Dec 5, 2026, three 0.180.0:

- Published `three.module.min.js`: 338,908 bytes raw, 79,105 bytes
  gzip.
- esbuild bundle of `import * as THREE from "three"` (full
  namespace, nothing tree-shaken): 701,008 bytes raw, 179,485 bytes
  gzip.
- esbuild bundle of the real lazy chunk (`Map3D` plus its imports,
  minified, the same entry the dynamic import loads): 551,002 bytes
  raw, 142,620 bytes gzip. That figure still includes React, which
  in the Next build lives in the shared framework chunk, so the
  real Next lazy chunk is smaller still.

Why esbuild instead of the Next build for this number: `next build`
compiles cleanly but its type-check step fails on the parallel
open-source-tool-integration workstream's in-progress files
(`src/lib/iac-risks.ts`, `src/lib/supply-risks.ts`: new "iac",
"k8s", "supply" posture categories not yet in the `PostureIssue`
type), so no route output is emitted to measure. The esbuild
number is the same code minified the same way, and it is far
enough under the threshold (143 KB vs about 250 KB) that the
decision does not turn on the bundler. Re-measure from the Next
build once that workstream lands its type fix.

## Verification (measured, Dec 6, 2026)

- Three.js chunk from the real Next build: `.next/static/
  chunks/0el02-mfg9hqu.js`, 601,335 bytes raw, 151,749 bytes
  gzip, well under the ~250 KB threshold (Workstream A's esbuild
  estimate was 142,620). Decision stands: use three.js.
- Frames per second at 390px on SwiftShader (software rendering,
  pessimistic): 60.2 idle, 60.3 during an orbit drag. Full 60 fps
  even in software; a real phone GPU will be fine.
- Screenshots against a local production server (Playwright,
  headless Chromium, SwiftShader): test-results/map-3d/phone.png,
  desktop.png, phone-dark.png, desktop-dark.png. WebGL renders in
  both light and dark, phone and desktop, zero console errors.
  Nodes, edges, and labels are visible and readable; categories
  have distinct shapes (spheres, cylinder, cone).
- Categories are 15, not 12: Phase 22 landed iac, k8s, and supply
  while this build was in flight. Map3D carries colours for them
  plus a fallback for any unknown category.

## Verification bar (same as every phase)

tsc exit 0, build exit 0 (capture build output to a file and
check the exit code directly, never pipe through tail), full
offline suite green, secret-pattern grep clean before any push,
zero em dashes in changed app copy, live baselines unchanged
(self-scan 100/A, TechDirect 73/C, test:mcp 62/62 against the
live site), phone (390px) and desktop screenshots of the 3-D
view against a local server (Playwright is at /tmp/pw,
Chromium at ~/.cache/ms-playwright/chromium-1255/chrome-linux64/
chrome; the map-shot drivers live at /tmp/pw/shot-map2.cjs and
shot-map-grouped.cjs - copy one and adapt it to screenshot the
3-D plane). Verify WebGL actually renders in headless Chromium
(SwiftShader); a blank canvas is a failed verification, not a
pass. Push via the gh-push-gitsecure.py helper, never plain git
push. After any push that deletes files, verify the REMOTE TREE
matches local, not just the head SHA. Never redeploy manually
via the browser; Vercel auto-deploys from main. Update
GITSECURE.md with the phase record and push the docs.
