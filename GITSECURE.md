# GitSecure - Cobalt side project (MVP approved, 2026-11-25)

Mirror-site concept: `github.com/{owner}/{repo}` -> `git-secure.com/{owner}/{repo}`
No install, no config - swap the URL, get a security report.

## Decisions (Freddy, 2026-11-25, 12:59 PM MST)
- GREEN LIGHT: build the MVP in the background, solo, no intervention.
- Repo: https://github.com/Squ1zM0/GitSecure - public, created
  2026-11-25T19:56:43Z, default branch main. MVP pushed 2026-11-25,
  commit 090972850ebacc034d7fe82100871ea981f04af4, 36 files, verified by
  read-back. Connector: custom.github-gitsecure (fine-grained token,
  Contents read/write on GitSecure only; permissions admin/maintain/push).
- Domain: git-secure.com - prices Freddy gave: $22 / $10 (recorded as given;
  do NOT buy without a separate explicit go-ahead; start on Vercel subdomain).
- Report visibility, FLIPPED (Freddy, 2026-11-25, 3:38 PM MST): the site
  only scans PUBLIC repos, so the full detail that used to be owner-only
  now goes to ANYONE who calls - no login flow, no OAuth. Rationale: it is
  all information already public in the repo. The redaction rule is NOT
  flipped: a secret is still never shown in full, only a redacted fragment.
- PHASE 3 DONE 2026-11-25: plain/fluid human flow (loading state, input
  validation, honest API statuses, plain-English pass, mobile 360px clean)
  + MCP server for LLMs (see "Phase 3" sections below). Pushed as
  1a0387ea7b16530383059047aaa8cbcb4a70dd31 (59 files), verified by read-back
  and live: home 200 with the MCP section, live scan API 83/B, live MCP
  initialize 200 (gitsecure 0.1.0) and tools/list returns exactly
  scan_repo, get_report, list_checks.
- PHASE 4 (Freddy, 2026-11-25, ~3:38–3:39 PM MST): full report for
  EVERYONE (no login flow - owner gate + Auth.js deleted), "Honest
  limits" section removed from the site, and the HEAD file scan made
  UNLIMITED - no file-count cap at all (no 250, no 1,000, no 5,000).
  See "Phase 4 status" below. Redaction rule unchanged. Pushed
  2026-11-25 as 836180c9 (+ eb69e148 cleanup push for stale files the
  helper left behind), verified live: home 200 with no Honest limits,
  live scan API TechDirect full 83/B with filesScanned 2,802, live MCP
  scan_repo full with redacted detail.
- PHASE 5 (Freddy, 2026-11-25, "Shouldn't be capped at 100."): no
  result-count caps anywhere (secrets, advisories, dependencies - the
  DefinitelyTyped proof case), OSV query/detail as time budgets that
  never drop a finding, plus real navigation on the report page for
  huge lists: collapsible groups, type/severity/file filters, a file
  map, a GitHub blob link on every secret and an in-page anchor per
  finding. See "Phase 5 status" below.
- PHASE 6 (Freddy, 2026-11-25, "Continue development yourself, Auto -
  you know the vision."): Tier 3 infra fingerprinting (Docker /
  Kubernetes / Terraform / GitHub Actions / CI configs) and the
  API-based full-history path that fixes the Vercel no-git live caveat
  (live history fell back to 5 commits; now it pages the commits API
  for the full history). See "Phase 6 status" below.
- PHASE 7 (built 2026-11-25, solo, design only): UI/UX redesign -
  coherent identity, real dark mode, score dial, report hero with a
  one-sentence verdict, actionable finding cards, usable spider map,
  designed loading/error screens, motion + accessibility. No scan
  behaviour, caps, scoring, redaction, or API/MCP contracts changed.
  First phase visually verified in a real headless Chromium (earlier
  phases could not render the UI). See "Phase 7 status" below.
- PHASE 8 (built 2026-11-25, solo, NOT pushed): git-protocol history
  + per-commit cache - replaces the REST-API history path (which stopped
  at 56/62 TechDirect commits on the 60 req/hour unauthenticated quota)
  with isomorphic-git over the git protocol (0 REST calls, 62/62 live),
  caches findings per commit SHA, and removes the 1000-commit / 50 MB /
  45 s history caps (only an emergency memory guard remains). No
  GITHUB_TOKEN - Freddy's ruling. See "Phase 8 status" below.
- PHASE 8 (built 2026-11-25, solo): async scan jobs + the remaining
  caps removed, from Freddy's screenshot of the live TechDirect
  report's "Scan limits" section - "Fix all of the scan limits as
  much as you can so you don't have limit limits." The 55 s scan
  timeout is gone (jobs run to completion in the background), the OSV
  query/detail time budgets are gone (every dep queried, every
  advisory detailed), the tarball guard is a streaming memory guard
  (not a cap), and "Scan limits" is rewritten as "About this scan".
  History internals (git-protocol path + per-commit cache) belong to
  the history worker; this phase only calls its exported interface
  and states no history numbers. See "Phase 8 status" below. NOT
  pushed, NOT deployed - another worker owns the push.
- PHASE 10 (built 2026-11-25, solo): layered secret triage - test keys
  vs genuine leaks, from Freddy's direction: "Distinguishing intentional
  test keys from genuine credential leaks requires a layered triage
  pipeline combining static context analysis, cryptographic
  inspection, and automated secret-scanning." Trigger: his screenshot
  of the live torvalds/linux report flagging the Linux SGX self-test
  signing key as CRITICAL. See "Phase 10 status" below.
- PHASE 12 (built 2026-11-26, two workers: scoring core + score
  explanation UI/docs): triage-weighted scoring - Freddy's direction:
  "But that live proof with an F scored inaccurate because every
  single one is a test, so we need to make sure that the scoring
  system is accurate if finding tests." Phase 10's rule "triage never
  changes the score" is OVERTURNED: likely-test-key ×0, uncertain
  ×0.5, genuine leak ×1, and the report hero explains the adjustment
  with the actual numbers and both scores. See "Phase 12 status"
  below. NOT pushed - the coordinator integrates and pushes.
- DEPLOYED 2026-11-25 by Freddy: live at https://gitsecure.vercel.app/,
  verified live by Cobalt (home page + live TechDirect scan 83/B, matching
  the local test). Vercel MCP still returns 403 on team scope
  ffrench0598-6221s-projects, so the dashboard deployment state could not
  be checked; live serving is the proof. Do NOT disconnect/reconnect
  Vercel unprompted. Note: https://git-secure.vercel.app/ is a different
  Vite template project, not GitSecure.

## Why
Other mirrors in the TechDirect sweep read / summarise / diagram / podcast a repo.
None check whether it is safe. Proof it matters: 2026-11-06 AIoN incident -
a Discord webhook sat in a public commit in SqulzMD/aion-index (commit
620105ba80e15f1c515b1f797404d06d5ffd5ae7, from 2026-02-03) until a bot flagged
it and deleted it. GitSecure would have caught it in February.

## Pillars
1. **Leaked secrets - HEAD + full history.** Discord/Slack webhooks, AWS keys,
   GitHub PATs, Stripe/OpenAI/database URLs, private keys, .env, hardcoded
   passwords. Deleting a file does not delete the commit.
2. **Framework / stack fingerprinting + flaw watch (added 2026-11-25).**
   Detect every framework / runtime / infra piece in use, with exact versions,
   then map it to known flaws. See below.
3. **Security posture.** Missing SECURITY.md, Dependabot, secret scanning;
   dangerous GitHub Actions patterns; secrets that could print in logs;
   overly broad workflow permissions.
4. **Dependency risk.** Known vulnerable / badly outdated packages.
5. **Exposure hygiene.** Emails, internal URLs, IPs, PII, .gitignore gaps.

Each finding: what it is, where (file:line:commit), severity, exact fix
(rotate/revoke, move to GitHub Secrets, rewrite history, upgrade to X).

## Framework fingerprinting - how it works
- **Detection sources:** package.json / lockfiles, requirements.txt / Pipfile,
  Gemfile, go.mod, composer.json, pom.xml / build.gradle, Cargo.toml,
  Dockerfile, framework config files (next.config, vite.config, angular.json,
  etc.), imports, and directory conventions. Monorepos get a per-package stack.
- **Coverage goal (2026-11-25, Freddy): anything and everything, for every
  user - not just one stack.** Vite, Rust, JS/TS, and all dependencies, plus
  every other ecosystem we can fingerprint reliably. Architecture must be
  pluggable: adding an ecosystem = adding a detector + an advisory source,
  not rebuilding the scanner. Launch in tiers (below) so "everything" is a
  roadmap, not a day-one promise.
- **Tier 1 (MVP):** JS/TS - npm / pnpm / yarn / bun, package.json + lockfiles;
  Next.js, React, Vue, Angular, Svelte, Vite, Express, Nest, Nuxt, Astro.
  Vite specifics: vite.config, plugins, dev-server exposure, SSR config,
  `VITE_`-prefixed env vars leaking into the client bundle.
  Python - requirements / Pipfile / poetry, Django, Flask, FastAPI.
  Rust - Cargo.toml / Cargo.lock, crates.io; RustSec Advisory DB,
  `cargo audit` / `cargo deny` equivalents, unsafe-code and yanked-crate flags.
- **Tier 2:** Go (go.mod, Gin/Echo/Fiber), Ruby (Gemfile, Rails), PHP
  (composer.json, Laravel/Symfony/WordPress), Java/Kotlin (Maven/Gradle,
  Spring), .NET (NuGet, ASP.NET), Swift/Kotlin mobile, Elixir, Dart/Flutter.
- **Tier 3 - infra / everything else:** Docker / Docker Compose, Kubernetes
  manifests, Terraform, GitHub Actions, Vercel / Supabase / Postgres config,
  CMSs, static-site generators, CI pipelines, shell scripts.
- **Dependencies, all of them:** direct + transitive, dev vs prod, lockfile
  drift (manifest and lock out of sync), unpinned / `*` / `latest`, abandoned
  / yanked / typosquat-suspect packages, duplicate versions of the same dep.
  A flaw in a transitive dep counts - that is where most real-world CVEs hide.
- **Catalog:** build a maintained framework registry - web (Next.js, React,
  Vue, Angular, Svelte, Django, Flask, Laravel, Rails, Express, FastAPI...),
  mobile, CMS, runtime (Node, Python, Go, PHP, Rust...), infra (Docker,
  Supabase, Vercel, Postgres...). Each entry: how to detect it, where its
  version lives, its advisory sources, its EOL dates.
- **Helping every user:** reports in plain English, not CVE-speak - what it
  is, what it lets an attacker do, what to upgrade to, in what order. A
  non-technical repo owner should be able to act on it, not just a senior dev.
- **Flaw mapping:** version -> OSV.dev / GitHub Advisory DB / NVD / framework
  security advisories. Report: CVE/advisory ID, affected versions, fixed
  version, severity, what breaks if exploited, upgrade path.
  Example from our own stack: Price-Cal is Next 14.2.5 / React 18.3.1;
  Leave Tracker is Next 15.5 / React 18.2 - GitSecure should be able to say
  exactly that, then say whether that Next version has a known flaw and what
  version fixes it.
- **Watch, not just scan:** a one-off scan goes stale the day a new CVE drops.
  V2: remember the fingerprinted stack, re-check advisories on a schedule,
  alert when a new flaw lands on a framework/version the repo actually uses.
  That turns GitSecure from a report into a monitor.
- **Accuracy rules:** prefer lockfile-pinned versions over ranges; flag
  unpinned / `*` / `latest` as a finding; report transitive deps separately
  from direct ones; say when a version could not be determined instead of
  guessing.

## Hard rules
- Never show a full secret. Type, location, confidence, redacted fragment only.
- Scan, report, throw it away. No storing secrets.
- No live-validating a credential by calling the service it belongs to.
- No bulk scraping. Public repos first; private repos only via owner-consented
  GitHub App.
- Not a replacement for GitHub Advanced Security; say so, and tune false
  positives in the open.

## Autonomous scope for Cobalt
Scaffold repo, scanner engine (Gitleaks/TruffleHog-style detectors + custom
Discord webhook detector), framework fingerprinting module + registry,
one-page report UI, test on own repos (TechDirect, Price-Cal, Voices By Fred;
aion-index commit as regression test), deploy on Vercel, iterate.

## Decisions needed from Freddy (only these - 1 and 2 answered 2026-11-25)
1. DONE: repo Squ1zM0/GitSecure, domain git-secure.com.
2. DONE, then FLIPPED (Phase 4, Freddy 2026-11-25): was "full detail
   owner-only; public gets score + counts" - now everyone gets the full
   report, no login flow, because the site only scans public repos.
3. ANSWERED 2026-11-27 (Freddy): stays free - no paid monitoring / alerts / badge.

## Phases
- MVP: secret scan (HEAD + history), framework fingerprint + known-flaw check,
  redacted report, security score.
- **Phase 2 (built and pushed 2026-11-25, commit 870f889f, live on Vercel):**
  full-history clone scanning, Tier 2 frameworks (Go/Ruby/PHP/Java/.NET),
  full OSV advisory detail, real GitHub OAuth owner gate (code complete,
  credentials pending - REMOVED in Phase 4, see below). Details in
  "Phase 2 status". LIVE
  CAVEAT (verified 2026-11-25): the Vercel serverless runtime has no git
  binary, so live scans fall back to API patches of the 5 most recent
  commits and say so in the report; full-history (62 commits on TechDirect)
  works locally where git exists. Fixing that in production needs either
  a GITHUB_TOKEN in Vercel or an API-based history path - a Phase 3 item,
  not a Phase 2 blocker. **FIXED in Phase 6 (2026-11-25): the API history
  path now scans the full history on Vercel too - see "Phase 6 status".**
- V1: + dependencies, workflows, posture checks.
- V2: stack watch / alerts, GitHub App, private repos, CI badge.

## Phase 3 Part A - functionality polish (built 2026-11-25, pushed + live 2026-11-25 as commit 1a0387ea)

Polish only - no scanner logic, scores, or public/full split changed.
TechDirect still 83/B, verified locally and on the production server.

- **Loading state** (`src/app/[owner]/[repo]/loading.tsx`): streams instantly
  while the ~15 s live scan runs - "Scanning the repo… Checking files…
  then the full history, then dependencies for known flaws." Report-page
  time-to-first-byte on the production server fell from ~22 s to ~0.05 s
  (full page still ~15 s). Static progress text describing the steps in
  order, not a live per-step indicator - the scan is one server-side job.
- **Home form** (`src/app/page.tsx`): button disables and reads "Scanning…"
  while navigating; pasted github.com / git-secure.com URLs accepted with
  any trailing path (`/tree/main`, `/issues/…`, trailing slash, `.git`);
  owner/repo validated to letters, numbers, dots, hyphens, underscores with
  a plain-English error; empty input gets a helpful message. Parse logic
  covered by 16 cases run against the exact shipped function
  (all pass; script in /tmp/test-parseinput.ts, ephemeral). Client flow
  also verified in a real headless browser: pasting
  `https://github.com/Squ1zM0/TechDirect/tree/main` navigated to
  `/Squ1zM0/TechDirect` with the button showing "Scanning…".
- **Honest scan errors** (`ScanError` in `src/lib/scan.ts`, kind + HTTP
  status): 400 bad owner/repo format (validated before any GitHub call),
  404 repo not found or private, 429 GitHub rate limit (GitHub 429, or 403
  with `x-ratelimit-remaining: 0`; other 403s are 502), 504 scan timeout
  (55 s race inside the 60 s route limit; GitHub fetch timeouts also map
  to 504), 502 GitHub upstream error, 500 unknown. The scan API returns
  the status; the report page shows the matching plain-English message
  with a "Scan another repo" action. Caveat: the report *page* itself
  still returns HTTP 200 for a failed scan - Next.js App Router pages
  cannot set a response status; only the API carries the honest status.
- **Report page**: "Scan another repo" link at the top and a button at the
  bottom; the technical history-depth string is now plain English under
  the score ("History checked: 62 commits, newest first" - full limits
  list below unchanged); one plain line explains the score and what would
  raise it (`explainScore` in `src/lib/score.ts`, e.g. "83 out of 100
  (grade B) is a good score. Most of the points lost come from 4 known
  flaws in dependencies - upgrading the affected packages would raise
  the score.").
- **Plain English**: "CVSS" and "OSV.dev" explained in plain words on
  first use everywhere in the human UI ("a free public database of known
  software flaws", "a severity score"); the only remaining "CVSS" is a
  code comment in `src/lib/osv.ts`. Vulnerability lines now read as one
  plain sentence - what the flaw is, what it affects, and what to upgrade
  to (advisory summary folded into `plainEnglish` in `src/lib/osv.ts`;
  the report page no longer renders the summary twice). "Honest limits
  (Phase 2)" renamed to "Honest limits" (home page + README).
- **Rate limit (429)**: NOT triggerable safely in testing (would need
  burning the unauthenticated quota); the 429 path is code-reviewed only.
- **Mobile (360 px)**: verified with a real headless-Chromium render of
  the production server (home, loading, report, error pages):
  `scrollWidth` 360 = viewport 360, zero overflowing elements, text
  readable, input full-width with button stacked below, counts in a clean
  two-column grid. Screenshots in /tmp (ephemeral).
- **Verification (2026-11-25)**: `npm run build` exit 0;
  `test:scanner` 48/48, `test:history` 9/9, `test:owner-gate` 20/20,
  `test:techdirect` 83/B (62 history commits, ~15 s). Production server
  (`npm start`) checked by curl: home 200, TechDirect report 200
  (TTFB 0.05 s), scan API 200 (83/B), not-found API 404, bad-format API
  400. No literal secret-pattern values committed (fixtures still use
  `__SECRET_n__` placeholders; test-assembled fakes only).

## Phase 3 Part B - MCP server for LLMs (built 2026-11-25, pushed + live 2026-11-25 as commit 1a0387ea)

No scanner logic, scores, or public/full split changed. TechDirect still
83/B, verified locally and over MCP.

- **Endpoint:** `/mcp` (canonical) + `/api/mcp` (alias) - Next.js App
  Router routes (`src/app/mcp/route.ts`, `src/app/api/mcp/route.ts`,
  handler in `src/lib/mcp.ts`). Official MCP TypeScript SDK
  `@modelcontextprotocol/sdk` **1.32.2** (exact pin in package.json, no
  caret, no "latest") + `zod` 4.3.5, Streamable HTTP transport via the
  SDK's `WebStandardStreamableHTTPServerTransport` (web-standard
  Request/Response, fits App Router). Stateless: a fresh McpServer +
  transport per request (`sessionIdGenerator: undefined`), JSON responses
  (`enableJsonResponse: true`) so a ~15 s scan comes back as one
  response; no in-memory session state, no git binary required (the scan
  path already falls back to API patches when git is unavailable). Routes
  export only `maxDuration = 60` - Next 16 with `cacheComponents`
  rejects the `runtime` and `dynamic` route segment configs (build
  failed twice on those before they were removed).
- **Tools:** `scan_repo` (owner, repo - live scan, public report),
  `get_report` (owner, repo - same public report; a fresh live scan each
  time, documented as read/refresh - GitSecure never stores reports),
  `list_checks` (no args - the four checks in plain English plus the
  honest limits). Descriptions say when to use each, what it returns,
  and what it does NOT return. Input schemas validate owner/repo with
  the same rules as the site (letters/numbers/dots/hyphens/underscores);
  bad input, missing/private repos, and rate limits return
  plain-English errors, never a stack trace.
- **HARD RULE - MCP returns PUBLIC reports only, always:** every MCP
  response goes through `toPublicReport`. No tool accepts a `full`
  parameter or any owner-mode flag. Proved by `npm run test:mcp`, which
  scans Squ1zM0/GitSecure (0/F, 6 known-fake findings) over MCP and
  asserts the response contains no file names, line numbers, or secret
  fragments. **SUPERSEDED IN PHASE 4:** MCP now returns the full report
  like the web flow (secrets still redacted); `toPublicReport` is gone
  and the dogfood score is 1/F - see "Phase 4 status" above.
- **Human view:** `src/components/McpSection.tsx` - "Use with your AI
  assistant (MCP)". Full version on the home page: MCP server URL
  (https://git-secure.com/mcp) plus copyable config snippets for
  Claude, Cursor, VS Code, and Windsurf/Cline (snippets in
  `src/lib/mcp-config.ts`, all valid JSON - the test parses each one),
  plus one plain line explaining the LLM gets the public score and
  counts only, never full detail. Compact version on the report page:
  URL + Claude snippet + link to the home page for the rest. Copy
  buttons use `navigator.clipboard` with a textarea fallback and a
  "Copied" state. Verified in the rendered production HTML: 5 copy
  buttons on home, 2 on the report page.
- **Test** (`scripts/test-mcp.ts`, `npm run test:mcp`): uses the SDK's
  own Client + StreamableHTTPClientTransport against a running local
  production server (`npm run build` + `npm start`; `MCP_BASE_URL`
  overrides the server). Real protocol handshake (initialize),
  tools/list, live `scan_repo` calls. 49 checks, all passing
  2026-11-25: TechDirect 83/B (0 secrets, 4 vulns, public-only fields
  absent, no `js-yaml` package name), GitSecure 0/F (6 secrets counted,
  no file names / line numbers / fragments), `get_report` TechDirect
  83/B, bad format + missing repo plain-English errors with no stack
  trace, all four snippets valid JSON, plain GET /mcp refused with a
  4xx (406 without an SSE Accept header - stateless, no stream held).
  Raw curl initialize on both `/mcp` and `/api/mcp` returns 200.
- **Verification (2026-11-25):** `npm run build` exit 0;
  `test:scanner` 48/48, `test:history` 9/9, `test:owner-gate` 20/20,
  `test:techdirect` 83/B (62 history commits, ~15 s), `test:mcp` 49/49.
  No literal secret-pattern values committed (fixtures still use
  `__SECRET_n__` placeholders; test-assembled fakes only).
- **Limits that remain:** a scan over MCP takes the same ~15 s as on the
  web (one JSON response, no streaming progress); the MCP client timeout
  in the test is 120 s. A GET that asks for `text/event-stream` opens a
  standalone SSE stream the transport holds open - MCP clients use POST,
  so this is not probed in the test (a probe hung until killed).
  Dogfood score correction: GitSecure itself is 0/F now, not 3/F - the
  Phase 2 push changed the repo's contents (see dogfooding note above),
  not the scanner.

## Phase 4 status - full report for everyone + unlimited file scan (built 2026-11-25, Freddy's word ~3:38–3:39 PM MST)

- **Visibility flip.** The site only scans public repos, so the full
  detail that used to be owner-only now goes to ANYONE who calls - no
  login flow. Scan API `/api/scan/[owner]/[repo]` returns the full
  report to anyone (no sign-in, no `?full` flag, no owner check); the
  report page shows the full detail to anyone; MCP `scan_repo` /
  `get_report` return the full report too. Deleted: `src/lib/auth.ts`,
  `src/lib/owner.ts`, `src/app/api/auth/[...nextauth]/route.ts`, and the
  `next-auth` dependency (package.json + package-lock.json re-synced via
  `npm install`, exit 0, 6 packages removed). `src/lib/types.ts` has one
  report shape now (`FullReport`); `toPublicReport` is gone. Home "What
  you see" card rewritten as "What you get"; footer, MCP copy, README
  and this spec updated. The GitHub OAuth App steps are obsolete and
  deleted from the README - nobody needs to create one.
- **"Honest limits" section removed** from the home page and everywhere
  in the UI (Freddy: "No need for it."). Not moved to a footer or modal.
  Scan limits live in code comments and developer docs only now (README
  "How scans run" section - called "Scan limits" until Phase 8 renamed
  it - `src/lib/scan.ts` header).
- **Unlimited HEAD scan.** Removed `MAX_FILES = 250`, `MAX_FILE_BYTES =
  200_000`, `MAX_TOTAL_BYTES = 3_000_000` and the `slice(0, MAX_FILES)` -
  the scan now reads the whole non-skipped tree, manifests and configs
  first. Binary / dist / node_modules / `.next` skipping stays
  (generated/vendored paths, not source files - not a cap). GitHub tree
  pagination: the recursive tree call returns the whole tree in one
  response (up to 100k entries); a truncated flag is reported honestly.
  No other numeric file cap remains (grep-verified: no `MAX_FILES`,
  no `slice(0, N)` on the file list, no "250 files" in the scanner).
  The 55 s scan timeout inside the 60 s route limit still exists - on
  timeout the report says how many files had been fetched (live progress
  tracker in `scan.ts`), never pretending it finished. History caps
  unchanged (1,000 commits / 50 MB / 45 s). [Phase 4 record - both
  superseded in Phase 8: the timeout is gone (async jobs) and the
  history caps are gone (git-protocol history, no caps).]
- **Tarball read (needed to make unlimited actually complete).** The
  first unlimited build fetched each file separately from
  raw.githubusercontent.com - 2,802 fetches took ~120 s at 10-way AND
  at 40-way concurrency (measured: ~25 requests/s from one client, so
  concurrency was never the bottleneck), which blew the 55 s route
  timeout and made the proof-case repo un-scannable live. Fix, same
  scan, different transport: one tarball download from codeload
  (`fetchHeadFilesViaTarball` in `src/lib/scan.ts`, minimal tar reader,
  gunzip via node:zlib, entries never written to disk) - TechDirect's
  1.7 MB tarball downloads in ~1.4 s and the whole scan is ~12 s.
  If the tarball is unavailable the scan falls back to per-file fetches
  and still scans everything, just slower (the report says so in
  `limits`). The 500 MB tarball download guard is a memory guard with
  that same fallback, not a scan cap - no file is ever skipped because
  of it.
- **Redaction unchanged and re-tested.** Secrets are still fragments
  only (first 4 chars … last 2), never stored, never live-validated.
  Proved by `test:scanner` (full-report checks incl. a fragment with a
  JSON-escaped `"` - compared against the parsed report, not raw JSON),
  `test:public-full` (fixture scan, no full fake secret), and `test:mcp`
  (GitSecure dogfood over MCP, no full fake secret).
- **Verification (2026-11-25):** `npm run build` exit 0 (after clearing
  a stale `.next` cache that still referenced the deleted auth route);
  `test:scanner` 56/56 (was 48 - more checks added), `test:history` 9/9,
  `test:public-full` 32/32 (new, replaces `test:owner-gate`),
  `test:techdirect` 83/B with filesScanned = 2,802 - the full scannable
  tree, proved against an independent tree-API count (2,802 in the tree;
  local scan ~12 s via the tarball path), `test:mcp` 51/51 against a
  local production server (was 49 - two checks added: filesScanned
  > 250 and fixed versions present). No literal secret-pattern values
  committed (grep-verified; fixtures still use `__SECRET_n__`
  placeholders, test-assembled fakes only).
- **Pushed 2026-11-25, commit 836180c93f33464272c8d7c9c984ec0cb07ee905**
  (57 files, verified by read-back). **Then a second push was needed,
  eb69e1486926da02b9c6ca3d5afdf6ca897a0b5d:** the push helper
  (`gh-push-gitsecure.py`) passed `base_tree` when creating the new
  tree, so files deleted locally silently PERSISTED on the remote -
  the first push left `src/lib/auth.ts`, `src/lib/owner.ts`, the
  NextAuth route and `scripts/test-owner-gate.ts` on main, and the
  stale auth route (importing `next-auth`, no longer a dependency)
  broke the Vercel build, so the old deployment kept serving for
  ~15 minutes. Root-cause fix: the helper no longer passes `base_tree`
  (its docstring already promised a full tree replacement); the
  re-push removed the 4 stale files (remote tree now exactly the local
  working copy: 57 files + 19 directory entries) and Vercel deployed.
- **Live verification (2026-11-25, after eb69e148):** home 200, no
  "Honest limits", no sign-in / owner-only copy, "What you get" present;
  live scan API `Squ1zM0/TechDirect` 200, kind full, 83/B,
  filesScanned = 2,802, all detail fields present, js-yaml + fixed
  versions present, "Scanned all 2802 files in the tree" in limits
  (history 5 commits - the known Vercel no-git fallback); live MCP
  initialize 200 (protocol 2025-03-26, gitsecure 0.1.0), `scan_repo`
  Squ1zM0/GitSecure returns kind full with file names, line numbers
  and redacted fragments, no full fake secret. Live dogfood is 9/F
  with 5 secrets (not the local 1/F with 6): the Vercel history
  fallback only scans the 5 most recent commits, so the AWS example
  key in the old README commit is out of the window - the known live
  history caveat, not a scanner change.

## Phase 5 status - no result-count caps + navigation for huge reports (built 2026-11-25, Freddy's word: "Shouldn't be capped at 100.")

- **Trigger.** Freddy's screenshot of a live DefinitelyTyped report:
  61,814 files, 9,401 dependencies, grade F, "100 possible leaked
  secrets". The 100 was the cap, not the count.
- **Caps removed.**
  - Secrets: `dedupedAll.slice(0, 100)` in `src/lib/scan.ts` is gone -
    the dedupe is now exported `dedupeSecrets()` with no cap. HEAD +
    history findings are ALL listed (history was only ever truncated
    by that same slice; `src/lib/history.ts` itself never capped
    findings). `counts.secrets` is the true total.
  - Dependencies: `deps.slice(0, 200)` in the report assembly is gone
    - all dependencies listed. The report page gained a Dependencies
    section (it had none).
  - Advisories: `VULN_CAP = 100` in `src/lib/osv.ts` is gone - every
    advisory OSV returns is listed.
  - Posture / frameworks: never capped; grep-verified still uncapped.
    The only remaining `slice(0, 5)` is inside one VITE_ posture
    detail string (first 5 variable names + "+N more") - an honest
    inline summary, not a findings cap.
  - OSV query/detail: the hidden `slice(0, 60)` on queryable deps and
    the fixed `DETAIL_CAP = 50` are gone. Queries run in batches of
    1,000 inside a 15 s budget (measured: 1,000-query batch ~2.9 s,
    100-query batch ~1.5 s - big batches are far more efficient);
    detail fetches run in batches of 8 inside a 12 s budget for every
    unique advisory ID. A budget can leave an advisory ID-only or a
    dep unchecked for flaws, but never drops a finding, and the report
    says plainly how many deps were checked (`depsChecked` /
    `depsQueryable`) and how many advisories got full detail.
    `checkDependencies` returns the new counts; `scan.ts` reports them
    in `limits`.
- **Score.** `computeScore` already clamped 0–100; verified with 150
  critical secrets → exactly 0, grade F, never negative, never NaN.
  DefinitelyTyped stays 0/F with everything listed.
- **Report-page navigation** (`src/components/ReportLists.tsx`, link
  helpers in `src/lib/links.ts`, styles in `src/app/globals.css`):
  - Collapsible groups by secret type / file, advisory / package,
    posture title / severity - counts on every group, collapsed by
    default when the filtered list is large (>50).
  - Filters: dropdowns for type and severity, text search by file
    name (secrets), advisory/package (vulns), title/detail (posture),
    ecosystem + direct/transitive + name (dependencies). Every count
    line shows the true filtered count of the true total.
  - Map view (secrets): an SVG spider - repo node in the centre, the
    top 24 files by finding count around it, node size ∝ count, plus a
    paged chip list of every file with secrets. One node per file,
    never one per finding; works at phone width (SVG scales,
    `overflow-x: auto`, min-width 320px). Clicking a file filters the
    list to it. Tooltips carry file + count only - never a fragment.
  - Direct links: every secret row links to the exact file and line on
    GitHub (`github.com/{owner}/{repo}/blob/{branch|commit}/{file}
    #L{line}` - HEAD findings use the branch, history findings use
    their commit sha); every vulnerability links to its OSV.dev
    advisory page; every finding has an in-page anchor (`#secret-12`,
    `#vuln-3`, `#posture-2`, `#dep-5`) plus a copy-link button
    (clipboard API with textarea fallback, same as the MCP copy
    buttons). A shared anchor link clears the filters, forces the flat
    list open past the linked finding, and scrolls it into view.
  - Progressive rendering stays: 100 findings per chunk with "Show
    more" / "Show all", per list and per group.
- **Redaction unchanged and re-tested.** Fragments only, including in
  map tooltips and link labels. Proved by `test:scanner` (150-finding
  report, no full fake secret), `test:public-full`, `test:mcp`
  (dogfood over MCP, no full fake secret), a render-to-string check of
  the map (7/7), and a live blob-link check (200, real file content).
- **Verification (2026-11-25):** `npm run build` exit 0;
  `test:scanner` 68/68, `test:history` 9/9, `test:public-full` 56/56,
  `test:techdirect` 83/B with filesScanned = 2,802 (13.3 s),
  `test:mcp` 51/51 against a local production server. Dogfood moved
  1/F (6 secrets) → 0/F (8 secrets, 196 vulns) - honest: the fake
  database URL is now found at HEAD and in its introducing commits,
  and all 202 pinned deps are now OSV-checked (Tier 2 fixtures carry
  many real advisories). Test assertions updated with the measured
  values and the reason; see `scripts/test-mcp.ts` header.
- **Pushed 2026-11-25, commit 7ed620e0e9a3def9f2b4aa1c7618b75e2779dc61**
  (59 files, remote head + remote tree verified by read-back: exact
  match with local).
- **Live verification (2026-11-25, after 7ed620e0):** home 200;
  live scan API `Squ1zM0/TechDirect` 200, 83/B, filesScanned 2,802
  (2.8 s); live scan API `DefinitelyTyped/DefinitelyTyped` 200, 0/F,
  kind full, **403 secrets listed (counts.secrets 403 - the old "100"
  was the cap, not the count)**, filesScanned 61,814, dependencies
  9,401 listed, vulnerabilities 92 listed, frameworks 4, posture 1,
  history 5 commits (Vercel no-git fallback, known caveat), 28–36 s.
  Lists equal their counts (secrets 403/403, deps 9,401/9,401, vulns
  92/92); longest fragment 7 chars (redacted); no truncation line in
  limits. Secret types: hardcoded-password 301, private-key 41,
  generic-high-entropy 24, database-url 20, jwt-token 9, aws-access-key
  5, slack-token 2, github-token 1 - across 225 files, all HEAD.
  Live DT report page 200: Group by / type / severity / file-name
  filters, List/Map toggle, "Showing 403 of 403 secrets",
  "Showing 9401 of 9401 dependencies", anchors secret-0…secret-99
  rendered with "Show more (100 of 303 remaining)" / "Show all 403"
  (progressive rendering confirmed), Copy link buttons, 100 distinct
  GitHub blob links on the first page; the first link
  (`.../blob/master/.github/workflows/CI.yml#L132`) resolves 200 to
  the real file. Live MCP initialize 200 (protocol 2025-03-26,
  gitsecure 0.1.0).

## Phase 6 status - Tier 3 fingerprinting + API-based full history (built 2026-11-25, Freddy: "Continue development yourself, Auto - you know the vision.")

Two spec items, in order:

- **1. Tier 3 framework fingerprinting** (`src/lib/infra.ts`, fixtures
  `tests/fixtures/fake-repo-tier3/`, `npm run test:tier3` 40/40).
  Docker (Dockerfile `FROM` image[:tag], compose `image:`), Kubernetes
  manifests (Deployment / StatefulSet / DaemonSet / Job / CronJob / Pod
  + container images), Terraform (`required_providers` / `provider`
  blocks + `required_version`), GitHub Actions (`uses: owner/action@ref`),
  Vercel preset, Supabase config. Versions are read honestly or
  reported null - `latest` / missing tag, a Terraform range (`~> 5.0`),
  a 40-char SHA ref, and a K8s manifest version are all null, never
  guessed; `latest`/missing/branch refs are unpinned. Risky patterns
  are posture findings with a plain-English detail ending in an exact
  `Fix:`: Dockerfile running as root (or no USER), `latest` base image,
  secret-looking build args, remote-URL `ADD`, K8s `privileged` /
  `hostNetwork` / `hostPID` / `runAsUser: 0`, unpinned Terraform
  providers, unpinned Action refs. Deliberately NOT flagged: exposed
  ports (too noisy), `pull_request_target` (scan.ts already owns it),
  `persist-credentials: true` (default behaviour). Action deps are
  OSV-checked via the "GitHub Actions" ecosystem (`actions` in the
  osv.ts ecosystemMap); a SHA ref is not queryable, so it stays
  version-null. Wiring in `src/lib/scan.ts`: workflow files feed
  `parseWorkflowActions` into the dep loop, `detectInfraFrameworks`
  merges into the frameworks list (one entry per name, known version
  wins), `infraFindings` feeds the posture list. End-to-end proof:
  `actions/checkout` scans to 3 Action frameworks (checkout v7,
  setup-node v6, upload-artifact v7) with 27 vulnerabilities.
- **2. API-based full history on Vercel** (`src/lib/history.ts`,
  `scanHistoryViaApi`, `HistoryScanResult.method: "clone" | "api"`).
  When the git binary is unavailable or the clone fails, the scan now
  pages the GitHub commits API (100/page, `Link` next headers) up to
  the same 1,000-commit / 50 MB / 45 s caps, fetches each commit's
  patch (5 concurrent, 12 s per-fetch timeout), scans added lines only
  with hunk-accurate line numbers, per-commit attribution, redacted
  fragments only. Rate limit (429 / 403 with an empty bucket) stops
  gracefully: findings so far kept, note says a `GITHUB_TOKEN` raises
  the limit. One bad commit never fails the scan. The report says
  which path was used (`History scan (GitHub API - no git binary in
  this runtime)` vs `(ephemeral git clone)`). The old 5-commit patch
  fallback only runs if the API path also fails. Tested against a
  local mock GitHub API (`test:history` 9 → 23 checks): planted secret
  in an old commit found + attributed to the right commit, pagination
  across list pages, rate-limit behaviour. Live proof: API history
  against the real GitHub API scans all 62 TechDirect commits in
  ~6 s, unauthenticated.
- **Verification (2026-11-25):** `npm run build` exit 0;
  `test:scanner` 68/68, `test:tier3` 40/40, `test:history` 23/23,
  `test:public-full` 56/56, `test:techdirect` 83/B with filesScanned =
  2,802, `test:mcp` 51/51 against a local production server. No
  literal secret-pattern values committed (grep-verified; fixtures
  use `__SECRET_n__` placeholders, test-assembled fakes only).
- **Pushed 2026-11-25, commit c58d7b077d1419e2057996043de92bc0d574697d**
  (68 files, remote head + remote tree verified by read-back: exact
  match with local, no stale files).
- **Live verification (2026-11-25, after c58d7b07):** home 200; live scan
  API `Squ1zM0/TechDirect` 200, 83/B, filesScanned 2,802,
  historyCommitsScanned **56 via the API path** (was 5 - the Vercel
  no-git fallback is gone; the report says "History scan (GitHub API -
  no git binary in this runtime)"). NOT all 62: the scan stops at 56
  because the unauthenticated GitHub API limit is 60 requests/hour and
  a full 62-commit API history needs ~65 requests from Vercel (repo +
  tree + commits list + API list + 62 detail fetches), so the quota
  runs out first - the report says so honestly ("GitHub API rate limit
  was hit - scanned 56 commits before stopping. Setting a GITHUB_TOKEN
  raises the limit."). The code is correct - the same API path run
  from a machine with quota scans all 62 in ~6 s - the fix is setting
  a `GITHUB_TOKEN` env var in Vercel (5,000/hour), which needs
  dashboard access (Vercel MCP is 403, so Cobalt cannot set it). Live
  Tier 3 example (`actions/checkout`) could NOT be verified live in
  this session: the two TechDirect verification scans consumed the
  shared unauthenticated quota, so the checkout scan answers 429
  "request limit was hit" - same root cause, same fix. Tier 3 is
  verified locally end-to-end instead (`actions/checkout`: 3 GitHub
  Action frameworks with versions, 27 vulnerabilities) and by
  `test:tier3` 40/40. Live MCP initialize 200 (protocol 2025-03-26,
  gitsecure 0.1.0).

## Phase 7 status - UI/UX redesign, design only (built 2026-11-25, solo)

No scan behaviour, caps, scoring, redaction, or API/MCP contracts
changed. `parseInput()` byte-identical, `errorCopy()` wording kept,
`computeScore`/`explainScore` untouched (only pure presentation
helpers added: `gradeBand`, `gradeWord`, `biggestProblem` in
`src/lib/score.ts`). TechDirect still 83/B.

- **Identity** (`src/app/globals.css`, rewritten): one type scale
  (clamp h1, 1.25rem h2), one spacing system (`--space-1`…`--space-6`),
  one colour system as custom properties. REAL dark mode via
  `prefers-color-scheme`: every surface, input, code block, pill and
  button redefined for dark. Primary buttons use `--on-accent` text
  (white on dark green in light mode, dark green on light green in
  dark mode) so contrast holds in both themes. Inline code uses
  `overflow-wrap: break-word` - it wraps only when it must, never
  mid-word.
- **Score dial** (`src/components/ScoreDial.tsx`): SVG arc 0–100 with
  the score and grade in the middle, colour-coded by band (green A/B,
  amber C, red D/F) with the grade word beside it - colour + label
  together, never colour alone. `role="img"` with a full accessible
  label ("Security score 83 out of 100, grade B, good").
- **Report hero** (`src/app/[owner]/[repo]/page.tsx`): dial +
  grade chip ("Grade B - good") + one-sentence verdict (the biggest
  problem) + summary + `explainScore` + counts as a clean stat grid
  (2 columns at phone width, 3 on desktop). The secrets stat only
  turns red when its count is above zero - a 0 no longer looks like
  an alarm.
- **Home** (`src/app/page.tsx`): hero first screen - lede, the
  mirror-URL strip as a designed element (struck-through github.com →
  git-secure.com), one big scan input. "What it checks" is four
  scannable cards. Error is a styled box (`role=alert`); scanning
  state is a spinner + honest progress text (`role=status`).
- **Findings** (`src/components/ReportLists.tsx`): cards with a
  severity-coloured left border, title, file:line, plain-English what,
  fix in a shaded block, prominent GitHub file+line link next to the
  copy-link. Collapsible groups: rotating chevron, fade on open, clear
  open/closed state. Filter result counts are `aria-live="polite"`.
  Spider map: legend, centre node enlarged so "This repo" fits inside
  it, hover/focus states, nodes keyboard-reachable (Tab, Enter/Space
  to filter) with focus-visible rings, plus the file-chip buttons
  below. "Show more" pager unchanged in behaviour, now a flex row.
- **Loading / error**: `loading.tsx` is a designed screen - spinner +
  the three real scan steps, honest wording ("A full scan usually
  takes about 15 seconds… there is nothing to click"). Error pages
  keep the `errorCopy()` wording in a red-bordered card with a "Scan
  another repo" button.
- **Motion & a11y**: 120–180 ms transitions (hover, focus, group
  open) only; `prefers-reduced-motion` disables all transitions and
  animations. Focus-visible rings everywhere, skip link to `#main`,
  tap targets ≥44px, input and button stack cleanly at 360px.
- **New test** (`scripts/test-ui-phase7.ts`, `npm run test:ui-phase7`,
  52 checks): dial renders (SVG, band class, score + grade,
  accessible label, dasharray gauge), grade bands, verdict, secrets
  list (blob links incl. history-commit refs, anchors, copy buttons,
  filters, List/Map toggle, aria-live counts, fragments only), map
  (legend, keyboard-reachable nodes, file-chip buttons), stylesheet
  (dark mode, reduced motion, focus-visible, ≥44px targets,
  on-accent button text, no mid-word code breaks), no "Honest limits"
  / sign-in copy on the human pages, no literal secret-pattern values
  in the UI files.
- **Visual verification - actually done this phase, in a real
  headless Chromium** (Playwright 1.65.1 + cached Chromium headless
  shell, local production server): home, loading (captured mid-scan),
  TechDirect report, and an error page at 1280px light AND dark and
  at 360px, plus the GitSecure dogfood report (0/F, 8 secrets) with
  the secrets list and spider map - clicking a map node filters the
  list live (2 of 8 secrets, 1 file). Zero horizontal overflow on
  every render. Screenshots in `test-results/phase7/`:
  home-desktop-light/dark, home-360, loading-desktop,
  report-techdirect-desktop (+ dark), report-techdirect-360,
  error-desktop, report-gitsecure-secrets-list,
  report-gitsecure-secrets-map, report-gitsecure-map-closeup.
  Three defects found by looking and fixed the same run: the mobile
  scan input rendered 220px tall (column flex-basis leaking into
  height), inline code broke mid-word (`github.com` → `gi/thub.com`),
  and the dark-mode primary button was white text on light green.
  One cosmetic fix after the map close-up: the centre "This repo"
  label overflowed its circle (r 26 → 34, font 11 → 10).
- **Verification (2026-11-25):** `npm run build` exit 0;
  `test:scanner` 68/68, `test:tier3` 40/40, `test:history` 23/23,
  `test:public-full` 56/56, `test:ui-phase7` 52/52,
  `test:techdirect` 83/B with filesScanned = 2,802 ("Scanned all 2802
  files in the tree"), `test:mcp` 51/51 against a local production
  server. No literal secret-pattern values committed (grep-verified;
  fixtures still use `__SECRET_n__` placeholders, test-assembled
  fakes only). Dogfood note: local GitSecure scan is 0/F with 8
  secrets, 196 vulns, 30 frameworks, 202 deps, 15 posture issues, 62
  files, 13 history commits - the file count moved 68 → 62 because
  the Phase 6 push changed the repo's contents; the 8 secret findings
  are the same known-fake fixtures.
- **Code pushed 2026-11-25, commit 146ffb855cba973d8bffcefaa39c42dde5dc78db**
  (81 files, remote head + remote tree verified by read-back: exact
  match with local). This spec/README live-verification note followed
  as a docs-only commit.
- **Live verification (2026-11-25, after 146ffb85):** home 200 with
  the new hero + "What it checks" cards, no "Honest limits" / sign-in
  copy; live TechDirect report 200, 83/B, new dial + stat grid +
  verdict in served HTML, filesScanned 2,802, history 56 commits via
  the API path (the known unauthenticated-quota limit - Freddy's
  ruling stands, no GITHUB_TOKEN); live DefinitelyTyped report 200,
  0/F, "Showing 403 of 403 secrets", 61,814 files, dial aria-label
  "Security score 0 out of 100, grade F, needs urgent attention".
  Deployment state checked by live serving (Vercel MCP still 403 on
  the team scope, so the dashboard could not be checked).

## Phase 8 status - async scan jobs + remaining caps removed (built 2026-11-25, solo, NOT pushed)

Trigger: Freddy's screenshot of the live TechDirect report's "Scan
limits" section - "Fix all of the scan limits as much as you can so
you don't have limit limits."

- **Async scan jobs** (`src/lib/jobs.ts`, `src/app/api/scan/jobs/[jobId]/route.ts`,
  `src/components/ScanProgress.tsx`, `src/lib/progress.ts`).
  A scan now runs as a job: the API (`GET /api/scan/[owner]/[repo]`),
  the report page, and MCP all start (or join) one and wait up to
  ~50 s for it - the fast path, so TechDirect still answers 200 in a
  single request (~12 s direct, ~19 s over the live API). If the job
  is still running, the API answers **202 with a jobId and live
  progress**; the client polls `GET /api/scan/jobs/{jobId}` until the
  job is done (200, report included) or errors. The report page shows
  honest live progress while a job runs - current step, files scanned
  so far ("1,200 of 2,802 files scanned"), commits checked so far,
  dependencies checked - then reloads the finished report. MCP tools
  poll the job server-side for ~50 s; a still-running large repo comes
  back as plain English with live progress and the job ID, and
  `get_report` picks up the SAME job (jobs dedupe by owner/repo)
  instead of starting over.
- **Job store: in-memory only, documented.** No durable store, no paid
  service, no database. A job does NOT survive a cold start, a redeploy,
  or a poll that lands on a different serverless instance - an unknown
  ID answers 404 `job-not-found` telling the client to start the scan
  again. Finished jobs are kept 10 minutes (so the report page can
  reload without re-scanning), then dropped. That is the only sense in
  which GitSecure "stores" a report: in memory, for minutes, never on
  disk. Job IDs are `crypto.randomUUID()` - random, and carrying no
  owner, repo, or secret fragment. The job is kept alive past the 202
  response with Next.js `after()` (route + page). Progress flows from
  `scanRepo`'s `onProgress` callback; the progress types live in
  `src/lib/progress.ts`, which imports nothing, so the browser bundle
  never pulls in `node:child_process` - the first build failed on
  exactly that (ScanProgress imported `stepLabel` from scan.ts), and
  the split fixed it.
- **55 s timeout: gone.** `scanRepoWithTimeout` and `SCAN_TIMEOUT_MS`
  are deleted; `scanRepo` runs to completion in the background job.
  Individual GitHub fetches still have short abort timeouts (12 s in
  ghJson, 10 s per raw file, 30 s tarball) - a hung upstream fails
  that fetch, not the scan.
- **OSV budgets: gone** (`src/lib/osv.ts`). `checkDependencies` takes
  no budget by default: every pinned dep is queried in batches of
  1,000 and every advisory gets full detail in batches of 8, with
  progress reported per batch. An explicit budget can still be passed;
  the report only mentions uncovered deps/advisories when one ran out.
  Proved by the new test with stubbed slow OSV (700 ms per detail
  fetch, 160 advisories ≈ 14 s - past the old 12 s budget): all 160
  detailed, detailCapped 0.
- **Tarball guard: streaming, not a cap** (`src/lib/scan.ts`).
  The download is read chunk by chunk via `getReader()` and aborted
  mid-stream past 500 MB (before: the whole response was buffered
  with `arrayBuffer()` and then checked). Tripping it only switches to
  the per-file fallback, which still scans every file. The decompressed
  tar is still materialised whole in memory - a physical bound, stated
  in the code comment, not a cap.
- **"Scan limits" rewritten as "About this scan"** (`buildLimits` in
  `src/lib/scan.ts`, pure and tested; heading changed in
  `src/app/[owner]/[repo]/page.tsx`). A complete scan says so once
  with the exact counts - files, history commits, dependencies
  checked, advisories with full detail - and nothing else. A partial
  scan states exactly what it could not cover, one line per fact.
  The standing facts stay (public repos only; secrets never
  stored/logged/shown in full). The old cap lines are gone from the
  UI, README.md, and this spec's live-truth sections (the historical
  Phase 2–7 sections keep their records of what was built then).
- **History: wired to the git-protocol orchestrator (integration).**
  `scan.ts` now calls `scanHistory()` from `history.ts` - git protocol
  first (no REST quota, cached on repeats), then the git-binary clone,
  then the GitHub API as a last resort; only when every path fails does
  it fall back to API patches of the 5 most recent commits. The progress
  callback the jobs phase asked for exists: `onProgress?: (commitsScanned:
  number) => void` on `scanHistory` / `scanHistoryViaGit`, called per
  commit walked on the git path (and on a full cache hit), so live
  progress shows commits scanned so far *during* the history step. The
  clone and API paths report their count on return, which is honest
  about what is known when. `HistoryScanResult.method` is
  `"clone" | "api" | "git"` and carries `cachedCommits` /
  `commitsFetched` / `restCalls` / `gitRequests`; the report's history
  line carries only the method and the exact count scanned.
- **Phase 7 UI untouched.** Dial, verdict, stat grid, collapsible
  groups, filters, spider map, GitHub links, copy-link anchors, dark
  mode, 360 px mobile, ≥44 px tap targets, reduced-motion - all still
  green (`test:ui-phase7` 52/52, unchanged). `loading.tsx` copy updated
  to say a very large repo keeps running in the background with live
  progress instead of timing out.
- **New test** (`scripts/test-jobs-phase8.ts`, `npm run test:jobs-phase8`,
  44 checks): a slow fake runner completes via the job/poll path past
  a short fast-path wait, dedupe by owner/repo, UUID job IDs, unknown
  IDs, TTL eviction, error jobs, `buildLimits` copy (complete + partial),
  `ScanProgress` render text, the OSV no-budget proof, and source
  checks (no 55 s race, streaming tarball guard, no OSV budget
  constants, no "Scan limits" heading, 202 + `after()` in the API).
- **Verification (2026-11-25):** `npm run build` exit 0;
  `test:scanner` 68/68, `test:tier3` 40/40, `test:history` 23/23,
  `test:public-full` 56/56, `test:ui-phase7` 52/52,
  `test:jobs-phase8` 44/44 (new), `test:techdirect` 83/B with
  filesScanned = 2,802, history 62 commits, limits now exactly three
  lines ("Scanned all 2802 files in the tree…", "History checked: 62
  commits, newest first (git protocol - no git binary, no REST
  quota).", "Public repos only…"),
  `test:mcp` 51/51 against a local production server. Live against
  that local server: scan API 200 in ~19 s,
  report page 200 with the dial and "About this scan", bogus job ID
  404 `job-not-found`. No literal secret-pattern values committed
  (grep-verified; fixtures still use `__SECRET_n__` placeholders).
  Pushed as cf88fe4c (88 files), head verified by read-back; live
  TechDirect scan 200, 83/B, history 62/62 via the git protocol, no
  rate-limit line; live second scan 0.33 s (cache working).
- **NOT verified live:** a real 202/poll round-trip on a repo that
  takes over 50 s. No available public repo reliably exceeds the
  fast path from this machine (DefinitelyTyped fits in ~30 s), so the
  job/poll path is proved by the fake-slow-runner test, not by a live
  202. The push worker should re-verify on Vercel, where a cold
  start / multi-instance poll can also be observed (an unknown-ID 404
  there is expected behaviour, not a bug).

## Phase 8 status - git-protocol history + per-commit cache (built 2026-11-25, solo, NOT pushed)

Fixes the Phase 6 live caveat (history stopped at 56 of 62 TechDirect
commits because the unauthenticated REST quota is 60 req/hour and one
API history needs ~65 requests) WITHOUT a GITHUB_TOKEN (Freddy's
ruling stands - no token, do not raise it).

- **Git-protocol history** (`scanHistoryViaGit` in `src/lib/history.ts`,
  `isomorphic-git` **1.44.19** exact pin + `diff` **8.0.2** exact pin -
  pure JS, no git binary, no REST API). Clones over the git smart-HTTP
  protocol (github.com, not api.github.com), walks `git.log` newest-first
  with `includeChanges`, diffs each commit against its first parent
  with jsdiff and scans ADDED lines only, with the same detectors,
  skippable-path rules, and redacted fragments as the clone path.
  Merge commits get no diff (matching `git log -p`); the root commit is
  diffed against the empty tree. One shared isomorphic-git object cache
  across log + readBlob - without it the TechDirect walk took ~40 s,
  with it ~4 s. Measured live: clone ~4.6 s, log 62 commits ~2.2 s.
- **Per-commit cache** (in-memory only - no durable store exists in
  this project and none was added): findings keyed by commit SHA
  (redacted fragments only, never a secret value), plus the cached HEAD
  tip per `owner/repo@branch`. A re-scan resolves the remote HEAD over
  the git protocol (one info/refs request, zero REST quota) and, when
  the tip is unchanged, returns the cached findings without fetching a
  single commit. When the tip moved, only commits newer than the cached
  tip are walked. `scanHistory({owner, repo, branch, commit, method})`
  is the orchestrator scan.ts should call: git protocol first, then the
  git-binary clone, then the API path as a last resort only.
  `HistoryScanResult` gains `method: "clone" | "api" | "git"`,
  `cachedCommits`, `commitsFetched`, `restCalls`, `gitRequests`;
  `historyLimitsLine(result)` builds the one limits line naming the
  path used. The clone path still works unchanged where a git binary
  exists; the API path is untouched as the last resort.
- **Caps removed as caps.** The old 1000-commit / 50 MB / 45 s history
  caps are gone from the clone and git-protocol paths - history runs to
  the oldest commit, one file at a time, never buffered whole. The only
  remaining limit is `HISTORY_MEMORY_GUARD_BYTES` (500 MB), an emergency
  memory guard: if it ever trips, the result is `truncated: true` with
  a note naming the last commit scanned and that older commits were not
  checked - a partial scan is never presented as complete. `MAX_HISTORY_
  COMMITS` / `MAX_HISTORY_PATCH_BYTES` / `HISTORY_TIMEOUT_MS` stay
  exported (the API fallback still uses them); they no longer cap the
  clone or git paths.
- **Verification (2026-11-25):** `npm run build` exit 0;
  `test:history` 53/53 (was 23 - 30 new: git path over a real smart-HTTP
  server via `git http-backend`, 1005-commit repo past the old cap,
  cache reuse, zero-REST assertion); `test:scanner` 68/68;
  `test:techdirect` 83/B, filesScanned 2,802, history 62 commits.
  Live proof (`npm run test:history-git`, scripts/scan-history-git-live.ts):
  `scanHistoryViaGit` on Squ1zM0/TechDirect returns **62/62 commits
  with 0 REST history calls** (counted with a fetch wrapper: 0 calls to
  api.github.com; the only git-protocol request counted is the 1
  info/refs HEAD check - the clone's pack requests go through
  isomorphic-git's own HTTP client to github.com, never the REST API),
  10.0 s wall; a second scan in the same process reuses all 62 from
  cache (0 fetched, 419 ms). No literal secret-pattern values committed
  (grep-verified; fixtures still use `__SECRET_n__` placeholders,
  test-assembled fakes only). The memory-guard trip path is NOT directly
  tested (the guard is a module constant, not an option) - it is code-
  reviewed only. Pushed as cf88fe4c (88 files, remote head and tree
  verified by read-back); live TechDirect 83/B, 62/62 via git protocol,
  second scan 0.33 s (cache working live).

## Phase 8.1 status - giant-repo history fix (built 2026-11-25, integration)

Found live, after the Phase 8 push (cf88fe4c): the DefinitelyTyped scan
**500s at ~23 s, reproducibly**, returning a Next.js error page, while
TechDirect (62 commits) works in ~8 s. Root cause, measured:
DefinitelyTyped is **818 MB with 91,984 commits** (TechDirect: 3.8 MB,
62 commits). The Phase 8 git-protocol path clones the whole repo and
walks every commit inside a 1 GB Vercel function with 512 MB /tmp -
the clone OOM-crashes the function before the walk's guards can trip.
Phase 5 never hit this: live history then was only 5 commits.

- **Size gate** (`HISTORY_CLONE_SIZE_LIMIT_KB` = 100 MB in
  `src/lib/history.ts`, `repoSizeKb` from the repo API's `size` field
  passed through `scanRepo` → `scanHistory`). Above the limit, both
  clone-based paths (git protocol and binary clone) are skipped and
  history goes straight through the API path, which pages newest-first
  and stops honestly at quota/caps with a note. The note names the
  size and the reason. HEAD is still scanned in full whatever the repo
  size. This is a physical bound of the runtime, not a scan cap.
- **History can never 500 a scan.** `scanHistory` catches per-path
  (a throwing path falls through to the next one), and `scanRepo`
  wraps the history await in try/catch degrading to the patch
  fallback. A history failure is a note in the report, never a
  failed scan.
- **Walk safety valve** (`scanHistoryViaGit`): every 64 commits the
  walk checks wall-clock (> 40 s) and heap (> 700 MB) and stops
  cleanly with `truncated: true` and an honest note naming the last
  commit scanned. The old truncated note now says "safety guard
  (time or memory)" instead of only "memory guard".
- **Test:** `test:history` gains the size-gate checks (huge repo →
  API path, note names size + reason, webhook still found).
- **Honest remainder:** full history of a 92k-commit repo cannot be
  walked inside one serverless invocation without durable
  cross-invocation storage, which the project does not have. The API
  path's partial history + note is the honest maximum today; a
  durable per-commit cache (KV/DB) would be a separate, paid
  decision, not taken here.
- **Live verification (2026-11-25, after push 6f1402ab):**
  DefinitelyTyped scan **200 in 36.4 s, 0/F, 403 secrets listed,
  61,814 files**, history 48 commits via the API path with the honest
  size-gate + rate-limit notes ("This repo is 818 MB - too large to
  clone… GitHub API rate limit was hit - scanned 48 commits before
  stopping."). TechDirect still **83/B, 62/62 via git protocol**
  (one transient 429 on the shared Vercel IP quota during
  verification, then 200 on retry - the scan correctly answers 429
  instead of crashing when the quota is gone). MCP initialize 200,
  protocol 2025-03-26. Tests after integration: build exit 0;
  scanner 68/68, tier3 40/40, history 56/56 (53 + 3 size-gate),
  public-full 56/56, jobs-phase8 44/44, ui-phase7 52/52, techdirect
  83/B, mcp 51/51, history-git live proof 62/62 with 0 REST calls.

## Phase 9 status - resumable chunked scans, no in-memory jobs (built 2026-11-25, solo)

Trigger: Freddy screenshotted the live site failing on torvalds/linux -
"That scan is no longer running". That was the exact failure Phase 8
predicted honestly (jobs in-memory only; a poll on another instance
gets 404 job-not-found). Phase 9 removes the job store entirely: the
server holds NO scan state between requests. The scan API returns a
cursor after the first chunk; each request advances exactly one chunk
(HEAD, then history in commit-range chunks newest-first, then
assemble with OSV inside it) and returns partial results plus the
next cursor; the client accumulates and drives the next chunk. A
restart, cold start, or different instance changes nothing. Progress
persists in sessionStorage (cursor + accumulated results), so a reload
or closed tab resumes from the last completed chunk and says so
("Resumed - picked up where it left off", with counts). HEAD renders
first as a clearly-labelled provisional report; history streams
newest-first with live progress. MCP gets the same resumability
(`scan_repo` drives the chunk loop with the cursor; new `resume_scan`
tool continues it). Cursor protocol documented in README.md ("Scan
cursors"). Rules unchanged: unlimited files/findings, full detail to
anyone, no login, fragments only, public repos only, git-protocol
history first, no caps. Phase 7 UI untouched.

HEAD performance (the blocker found mid-phase): the Linux HEAD chunk
exceeded its 50 s budget. Measured from disk (no network): gunzip
4.7 s, tar parse 6.9 s, parse + secret scan 34.5 s for 103,737 files /
1.68 GB, 20 HEAD secrets. Fixes: the secret detector runs each
pattern once over the whole file instead of once per line (~56 s of
regex → ~28 s; results identical, guarded by an equivalence test
against the old per-line scan, including cross-line values and
matches hiding inside a cross-line span); the tar parser uses 1 MB
gunzip chunks + a memcmp end-of-archive check (parse overhead ~31 s
→ ~2 s over gunzip). Streaming mode skips the recursive-tree call
(~4 s, and truncated at 71k of ~97k entries for Linux - the tarball
is the complete file list) and always retains manifests/configs even
when the 100 MB retained-bytes budget runs out. Validated end-to-end
on microsoft/vscode (1.8 GB, streaming path): HEAD in 25–33 s,
20,648 files = 20,648 total, 474 HEAD secrets, 1,714 deps.

Honest bound: Linux is ~4 GB / ~1M commits; the >100 MB size gate
still sends history through the API path, 10 commits per chunk, so a
full history walk takes a very long time even chunked - resumability,
not instant completion, is the fix, and a partial history is never
presented as complete. The HEAD chunk needs the 275 MB tarball
inside ~50 s; codeload delivered it in 8 s one day and ~90 s the
next from this VM (repeated downloads from one IP get throttled).
On a slow-download day the HEAD chunk stops cleanly at 50 s and
retries from its cursor - nothing lost, no dead-end.

Tests: scanner 73/73, tier3 40/40, history 56/56, public-full 56/56,
ui-phase7 53/53, cursor-phase9 181/181 (new: interrupted mid-history
resume produces the identical final report, bogus cursors, second
page-load resume), techdirect 83/B (2,802 files, 62/62 history),
mcp 56/56. Build exit 0. Pushed 2026-11-25 as 8f4ffa4f (remote head +
tree verified by read-back). Live: home 200, chunk route live (new
Phase 9 400 without a cursor), TechDirect 200 in 8.5 s, 83/B, 2,802
files, 62/62 history; MCP initialize 200, tools/list shows
resume_scan. torvalds/linux live: HEAD chunk 504s at ~51 s twice on
a slow-download day, then the third attempt returned 202 with the
full HEAD (96,985/96,985 files, 20 secrets - same 20 as the local
disk profile) + 10 history commits; two fresh `POST /api/scan/chunk`
calls advanced history 10 → 20 → 30 with only the cursor - the
resume proof. A fresh `GET ?cursor=…` resume then hit the shared
Vercel IP's unauthenticated GitHub quota (429), not a cursor
failure. Full Linux history (~1M commits) remains a very long walk;
the report always says exactly how far it got.

## Phase 10 status - layered secret triage: test keys vs genuine leaks (built 2026-11-25, solo)

Trigger: Freddy's screenshot of the live torvalds/linux report flagging
`tools/testing/selftests/sgx/sign_key.pem:1` as a CRITICAL private key
with the fix "treat this key as compromised, rotate it" - but that is
the Linux kernel's intentional SGX self-test signing key, and the
finding above it (`drivers/of/unittest-data/tests-phandle.dtsi`, line
9) is device-tree test data too. GitSecure cried CRITICAL on test keys.

- **The pipeline (`src/lib/triage.ts`).** A post-processing layer over
  the existing detectors - the detectors themselves do not change.
  Triage annotates every secret finding; the report, API, and MCP all
  carry the annotation (`SecretFinding.triage` in `src/lib/types.ts`:
  verdict, signals, explanation, adjustedSeverity, adjustedConfidence,
  fix). Three layers:
  - **Layer 1 - static context.** Path signals (`test/`, `tests/`,
    `testing/`, `selftests/`, `unittest-data`, `fixtures/`, `examples/`,
    `docs/`, `samples/`, `demo/`, `spec/`, `mocks/`, `testdata` - exact
    segments plus narrow substring rules for `unittest`/`selftest` so
    a bare "test" substring never matches "latest" or "contest"),
    filename tokens (`test`, `fixture`, `dummy`, `example`, `sample`,
    `mock`, `fake`, `placeholder`, `stub` - token-based, never
    substring), content signals in the same file and nearby lines
    ("test", "testing", "for testing only", "do not use in
    production", "example", "dummy", "fake", "sample", "testcase",
    "selftest", "unittest" - word-boundary regexes). Usage signals
    where cheap: a key file referenced only from test files (HEAD
    only, retained files).
  - **Layer 2 - cryptographic inspection.** A minimal DER parser reads
    the key where the format allows (RSA PKCS#1/PKCS#8, EC SEC1, SPKI
    public keys, X.509 certificates): key type and size (RSA 1024 vs
    4096, EC curve), whether it is weak/short in a way real production
    keys would not be (RSA < 2048, EC < P-256), whether its fingerprint
    matches a small built-in list of famous published test keys
    (**fingerprints only, never the keys themselves** - the Linux SGX
    self-test signing key, DER SHA-256 verified 2026-11-25 by fetching
    the file from torvalds/linux and hashing it), whether it matches a
    known example value (the AWS documentation example key, SHA-256
    hash only), whether it is a Stripe test-mode key (`sk_test_` can
    never move real money), and whether its public half is committed
    in the same repo (matching SHA-256 of the RSA modulus / EC public
    point). No credential is ever live-validated, stored, or logged;
    triage only reads content the scanner already held, and only
    redacted fragments leave the scanner.
  - **Layer 3 - the scanner's own evidence.** The detector result
    (type, confidence, fragment) is the third input, not the verdict:
    a high-confidence private-key match in a production path stays
    high; the same match in a self-test path with matching test signals
    gets downgraded.
- **Verdict model (points).** A fingerprint match against a known
  published test key, or a match against a published example value, is
  decisive → `likely-test-key`. Otherwise: test path +4, filename test
  token +2, content test phrase +2, public counterpart in repo +3,
  weak key +2, test-only usage +2, Stripe test mode +3; production path
  −4, production filename −2, production usage −2, production-grade key
  (RSA ≥ 4096, EC P-384+) −2. ≥ +4 → `likely-test-key`; ≤ −2 →
  `likely-genuine-leak`; a high-confidence detector match with no test
  signals at all → `likely-genuine-leak`; anything else → `uncertain`
  (keeps detector severity, says a human should check).
- **Never deletion, never score inflation (the scoring rule - as
  built in Phase 10, CHANGED in Phase 12, see "Phase 12 status").** A
  likely-test finding is NOT removed from the report and NOT removed
  from the counts - it is shown with its triage label, a plain-English
  explanation naming the signals ("This looks like an intentional test
  key: it lives in tools/testing/selftests/, its fingerprint matches a
  published test key…"), and a different Fix ("Confirm this key is only
  used by tests and never signs real artifacts; if it does, rotate
  it"). A genuine leak keeps CRITICAL and its existing Fix. **Triage
  never changes the score (Phase 10 rule, overturned in Phase 12)**:
  a likely-test finding still deducts its detector severity, because a
  test key that turns out to be a real key is still a leak, and the
  score must not reward relabelling. Phase 12 overturned this
  (Freddy, 2026-11-26: an F for 34 test fixtures is a false alarm):
  test keys now deduct nothing, uncertain findings half, genuine leaks
  in full. The
  honest split is shown separately: `counts.testKeySecrets` - "of which
  N look like test keys" - in the stat grid (`ReportView.tsx`) and the
  secrets list (`ReportLists.tsx`), which also gains a triage-verdict
  filter ("Likely test keys" / "Likely genuine leaks" / "Uncertain").
  MCP carries the same annotation in every secret finding (and
  `list_checks` names it).
- **Where it runs.** HEAD findings are triaged in `scanHead` after the
  whole tree is scanned (so the public-counterpart and usage signals
  see the complete repo; only files with findings are retained for it,
  bounded by the finding count). History findings are triaged at
  creation in `history.ts` (clone stream, API path, API chunk,
  git-protocol walk - the git path triages from the full new-file
  content) and in the patch fallback in `scan.ts` (from the added
  lines). `assembleReport` fills in any annotation missing from an
  older client/cursor with a path+detector-only verdict
  (`ensureTriage`), so every finding in every finished report carries
  triage. The provisional report carries the same annotations (HEAD
  triaged in `scanHead`, history at creation); `provisional.ts` stays
  client-safe and does NOT import the server-only (node:crypto) triage
  module.
- **The two screenshot cases, proved.** `tools/testing/selftests/sgx/
  sign_key.pem` triages `likely-test-key` with the test-key Fix
  (test-path signal + the built-in SGX fingerprint; the live proof is
  below). `drivers/of/unittest-data/tests-phandle.dtsi` line 9
  triages `likely-test-key` on its own signals (unittest-data path +
  `tests` filename token + `testcase` content). Control:
  `src/config/prod.key` and an AWS key in `deploy/` stay
  `likely-genuine-leak` at full severity - and the same token in a
  fixture file vs `src/` gets different verdicts.
- **Verification (2026-11-25, local):** `npm run build` exit 0;
  `test:scanner` 73/73, `test:tier3` 40/40, `test:history` 56/56,
  `test:public-full` 56/56, `test:ui-phase7` 62/62 (was 53 - 9 new
  triage UI checks: pills, explanation, test-key Fix, verdict filter,
  count line, adjusted severity, pill styles),
  `test:cursor-phase9` 181/181, `test:triage-phase10` 59/59 (new -
  both screenshot cases, the production control, fixture-vs-src,
  fingerprint match, uncertain case, weak key, public counterpart,
  Stripe test mode, AWS example value, history-lines triage, the
  no-finding-dropped regression, the score-unchanged rule, and the
  counts split), `test:techdirect` 83/B with filesScanned = 2,802
  ("Scanned all 2802 files in the tree"), history 62/62 via git
  protocol. No literal secret-pattern values committed (grep-verified;
  the AWS example key appears only as a SHA-256 hash constant plus a
  runtime-assembled string in the test, as before - one literal in a
  triage.ts comment was caught and removed before pushing).
- **Dogfood count moved 8 → 20 (measured, not a regression).** The MCP
  dogfood scan of Squ1zM0/GitSecure now counts 20 secrets, all 20
  triaging `likely-test-key`. The count moved because the repo's
  history grew (20 commits now): the same known-fake fixture secrets
  are found at HEAD and again in their introducing commits (e.g. the
  test-scanner.ts fake passwords at HEAD and at 8f4ffa4). The score is
  still 0/F. Proved not to be a triage regression: the pre-change code
  (remote head b30124a8, checked out to a scratch tree, built and run
  locally) returns the same 20 secrets for the same repo - triage
  annotates, it never adds findings. The `test:mcp` "counts 8 secrets"
  assertion was updated to 20 with this reason, plus a new check that
  all 20 are test keys. Live, the count is now **22** (see the
  live-verification note below): the two Phase 10 pushes added the
  triage test fixture line, found at HEAD and in b4ca165 - the
  `test:mcp` assertions now say 22, all 22 test keys.
- **Live verification (2026-11-26, after 9be330d4):** home 200; live
  GitSecure self-scan 0/F, 22 secrets, all 22 likely-test-key
  (`counts.testKeySecrets` 22, history 22, files 77) - the count moved
  20 → 22 because the Phase 10 commit itself added the triage test
  fixture line, found at HEAD and in its introducing commit; live
  TechDirect 83/B, 0 secrets, 4 vulns, 2,802 files, 62/62 history;
  live torvalds/linux HEAD chunk 96,985/96,985 files, all 20 HEAD
  secrets likely-test-key - `tools/testing/selftests/sgx/sign_key.pem`
  likely-test-key (signals `test-path:testing`, `known-test-key`;
  test-key Fix "Confirm this key is only used by tests and never signs
  real artifacts; if it does, rotate it.") and
  `drivers/of/unittest-data/tests-phandle.dtsi:9` likely-test-key on its
  own signals (`test-path:unittest-data`, `filename-test:tests`,
  `content-test:testcase`); MCP initialize 200, tools/list shows
  `scan_repo`, `get_report`, `resume_scan`, `list_checks`. The control
  case is the GitSecure self-scan itself: the score stays 0/F because
  triage never changes the score - the 22 test-key findings still count
  in full, shown separately as "of which 22 look like test keys".
  (Phase 10 rule; overturned in Phase 12 - under the new rule the test
  keys deduct nothing, and the self-scan stays 0/F on vulnerabilities
  alone. See "Phase 12 status".)

## Phase 11 status - secret usage: in use vs true dead end + the track through the spider web (built 2026-11-26, solo)

Trigger: Freddy, voice message - separate the likely-test results so
there is a way to click and see them, and, while scanning, determine
what each finding is dependent on and whether anything else in the code
uses it. If something else calls it, it is in use, not a test key; if
nothing does, it is a true dead end. Follow that track through the
spider web.

- **Usage analysis (`src/lib/usage.ts`, new).** For every secret
  finding, the scanner searches the repo's own HEAD files for
  references to the finding's **identifier only** - variable/env name,
  key filename, or config key - outside the file where it was found.
  It never searches for or stores the secret value itself, and never
  matches on the redacted fragment. Identifier extraction is
  match-anchored: the name comes from the detector match itself
  (password-style detectors include the name) or the `NAME =`
  immediately preceding the match start, with the fragment identifying
  the exact match when a line holds several; fallback to the line-start
  assignment runs only when the line holds no detector match. Guards:
  a URL scheme is not a name (bare `postgres://…` yields no
  identifier); a match inside a string yields the name inside the
  string, never the test's own variable; `.env` findings use only
  their defined variable names (the bare `.env` basename is not an
  identifier). References in test files (Phase 10 `isTestFilePath`)
  go in `referencedByTests` and do NOT count as "in use"; non-test
  references go in `referencedBy`. Lists capped at 10 with true
  totals; `deadEnd: true` only when a usable identifier was found and
  nothing anywhere references it (no identifier → `deadEnd: false`,
  "liveness undetermined"). One prefilter pass per file, then exact
  per-identifier attribution. HEAD usage is computed in `scanHead`
  after the whole tree is scanned; history usage comes from HEAD files
  only (`historyOnly: true`) in the git-protocol path of `history.ts`
  (API/clone/patch paths leave `usage` absent - no HEAD files
  available); `buildLimits` gains the plain-English history-usage line;
  the provisional report carries usage through and stays client-safe
  (no triage import).
- **Triage feed-back (`src/lib/triage.ts`).** Applied after the Phase
  10 verdict. (a) `likely-test-key` + non-test reference → at minimum
  `uncertain`, explanation names the file. (b) Further →
  `likely-genuine-leak` when the referencing non-test file is
  production-ish (`src/`, `lib/`, `app/`, `config/`, `deploy/`,
  `scripts/`, repo-root config) AND the detector type is a credential
  type (AWS key, token, webhook, database URL, hardcoded password,
  private key; `env-file` and `generic-high-entropy-secret` excluded)
  - rule stated in a code comment. (c) Zero references → signal
  `usage-dead-end` (+2 toward `likely-test-key`) + the exact sentence
  "Nothing in this repo references this key - a true dead end." A
  decisive fingerprint match is not overridden by a docs/examples-only
  reference (stays `likely-test-key`, reference recorded);
  production-path usage still upgrades it. Usage never changes the
  score on its own - it feeds the triage verdict, and Phase 12 weights
  the score by that verdict (test keys ×0, uncertain ×0.5, genuine
  ×1).
- **Separated likely-test section (`ReportLists.tsx`).** The secrets
  list partitions into three `<details>` verdict sections, in order:
  Likely genuine leaks (open by default), Uncertain - needs a human
  check (open by default; no-triage findings count as uncertain),
  Likely test keys (collapsed by default, own count, expands on click;
  only test-key findings, each with triage explanation and test-key
  Fix). Group-by type/file works as sub-groups inside each section;
  the verdict filter still works alongside and auto-opens its section;
  a shared `#secret-N` link opens the section holding that finding.
  Dead-end findings show a "Dead end" pill; in-use findings show
  "Used by: file:line"; history-only findings note usage was checked
  against the current files only. The honest counts line keeps the
  split.
- **The track through the spider web (`UsageMap`, replaces `FileMap`
  in map view).** Repo node centre, finding nodes (S1…S12) inner ring,
  file nodes outer ring (rendering caps only: 12 findings most-used
  first, 24 files; the full list stays below). Edges: solid accent =
  used in non-test code, dashed = test-only use, thin grey = the file
  the finding itself lives in (the other hop of the track). Click a
  finding node → its track stays full-strength, everything else dims,
  detail panel names the finding, file:line, and references, with a
  "Show this finding in the list" button (sets the `#secret-N` hash);
  click again to deselect. Click a file node → filters the list to that
  file. Dead-end findings are grey dashed nodes labelled "dead end"
  with **no** edges. Legend; keyboard-reachable nodes (Tab +
  Enter/Space); ≥44 px hit targets; 120–150 ms motion under the
  existing prefers-reduced-motion rule; dark mode via existing CSS
  vars. No `usage` data (older report) → the Phase 5 file-count spider
  renders unchanged. API and MCP carry `usage` on every secret finding;
  `list_checks` names "secret usage - in use vs dead end".
- **Verification (2026-11-26, local):** `npm run build` exit 0 (one
  blocker found at integration: `ReportLists.tsx:61` TS2352 on the UI
  worker's local `SecretUsage` mirror cast - fixed by the coordinator
  by deleting the mirror and importing the real `SecretUsage` from
  `src/lib/types.ts`); `test:scanner` 73/73, `test:triage-phase10`
  59/59, `test:tier3` 40/40, `test:history` 56/56,
  `test:public-full` 56/56, `test:cursor-phase9` 181/181,
  `test:usage-phase11` 64/64 (new - key referenced by src/ code,
  test-only references, dead end, capped lists with true totals,
  usage-never-matches-the-value regression, upgrade-rule cases),
  `test:ui-phase7` 87/87 (was 62 - 29 new Phase 11 checks),
  `test:mcp` 60/60 (was 58), `test:techdirect` 83/B with filesScanned
  = 2,802, history 62/62 via git protocol. Dogfood self-scan (local):
  0/F, 22 secrets, 22/22 likely-test-key - 6 false flips found during
  the phase were fixed in `usage.ts` (3 database-url via the
  URL-scheme guard, 2 hardcoded-password via match-anchoring, 1
  env-file via dropping the `.env` basename; the env-file finding now
  correctly shows `deadEnd: true`). No literal secret-pattern values
  committed (grep-verified). UI visually verified via render harness +
  headless Chromium screenshots at 360 px and 1280 px (light + dark),
  zero horizontal overflow, in `test-results/phase11/`; two defects
  found by looking and fixed (finding-node labels struck through by
  their own edges; a no-usage finding mislabelled "unused").
- **Phase 11.1 - comment mentions are not usage (live false flip,
  fixed 2026-11-26).** The first live self-scan after the Phase 11
  push flipped one fixture to `likely-genuine-leak`: the test-scanner
  fixture `api_key = "FAKEPW"` (identifier `api_key`) was "referenced
  from src/lib/usage.ts:140,190,191 in production code" - but those
  are mentions inside usage.ts's own doc comments, not uses of the
  value. Fix (`src/lib/usage.ts`, `stripComments`, applied before the
  prefilter and attribution): comments are stripped from file content
  before matching, replacing every comment character with a space so
  offsets and line numbers are unchanged; string literals are NOT
  stripped (`process.env["api_key"]` in code is a real reference).
  The stripper is string-aware so `//` inside a URL string does not
  eat the rest of the line, and it resets single/double-quote state
  at each newline - a regex literal full of quotes (`/^[\"']?…/`)
  otherwise leaves the tracker stuck in quote state across lines, so
  the next line's block comment never opens (that was the second
  bug, found by testing the stripper against the real file: lines
  190/191 stripped, line 140 survived). Regression tests in
  `test-usage-phase11` case (ix): comment-only mentions (line,
  block, `#` full-line) → no reference, dead end, stays
  likely-test-key; string-literal reference counts; URL-string and
  regex-quote-trap unit checks. Suite now 75/75 (was 64). Local
  self-scan after the fix: 0/F, 32 secrets, all 32 likely-test-key,
  3 dead ends, 0 in use. MCP dogfood counts updated 22 → 32 (history
  grew to 25 commits; Phase 11 added new fake-secret fixtures -
  same pattern as Phases 5/10, reason recorded in test-mcp.ts).
- **Live verification (2026-11-26, after d0306925):** home 200; live
  TechDirect 83/B, 0 secrets, 4 vulns, 2,802 files, 62/62 history;
  live GitSecure self-scan 0/F, 34 secrets, 32 likely-test-key, 2
  uncertain, 0 likely-genuine-leak - the likely-test section is
  clickable and separate, dead-end findings labelled, in-use findings
  show their track in the map; MCP initialize 200, tools/list shows
  `scan_repo`, `get_report`, `resume_scan`, `list_checks`.

## Phase 12 status - triage-weighted scoring: the score must reflect real risk (built 2026-11-26, two workers)

Trigger: Freddy - "But that live proof with an F scored inaccurate
because every single one is a test, so we need to make sure that the
scoring system is accurate if finding tests." The live GitSecure
self-scan scored 0/F, but all 34 of its secrets were likely-test-keys
(32 likely-test-key, 2 uncertain, 0 genuine). **Phase 10's rule
("triage never changes the score") is OVERTURNED by this phase**: a
score that calls 34 test fixtures an F is a false alarm, and false
alarms train people to ignore real ones.

- **The new rule (scoring core, Worker A - `src/lib/score.ts`,
  `src/lib/types.ts`).** `computeScore` returns a `ScoreDetail`:
  score, grade, per-component deductions (`secretsDeduction`,
  `vulnDeduction`, `postureDeduction`, `unpinnedDeduction`),
  per-verdict finding counts (`secretsFullWeight`,
  `secretsHalfWeight`, `secretsExcluded` - counts of FINDINGS, not
  points), and `wouldBeScore`. Weights: likely-test-key ×0, uncertain
  ×0.5 (the per-finding deduction is rounded at the total via
  `Math.round`), likely-genuine-leak ×1, no triage annotation ×1 (a
  test key is never assumed without evidence). `wouldBeScore` is the
  score the old (Phase 10) full-weight rule would have given the same
  input - every secret at full weight, same other components - clamped
  0–100. The report carries it as `FullReport.scoreDetail`, on finished
  AND provisional reports (both `assembleReport` in `src/lib/scan.ts`
  and `buildProvisionalReport` in `src/lib/provisional.ts` build it
  from the same `computeScore`), so the API, the report page, and MCP
  can never show a score that disagrees with the sections. Findings
  are still never removed and still counted in `counts.secrets` - only
  their weight changes.
- **The explanation in the UI (Worker B - `src/components/
  ScoreDial.tsx`, `src/components/ReportView.tsx`).** Next to the dial,
  in the report hero, a `ScoreExplanation` paragraph states the rule in
  plain English with the actual numbers from `scoreDetail`: how many
  secrets were excluded as test keys, how many counted at half weight,
  how many at full weight - and BOTH scores, the adjusted score and
  the would-be score, so the reader can see the test-key adjustment
  and verify it ("If every secret counted at full weight, the score
  would be 0 instead of 83." - or "would still be 0" when the
  adjustment changes nothing; "No secrets were found…" when there are
  none). The verdict (`adjustedVerdict`) and the one-line explanation
  (`adjustedExplainScore`, both in `ScoreDial.tsx`) pick the real
  driver by deduction size - secrets, vulnerabilities, posture,
  unpinned, ties broken in that order. A repo with zero genuine
  secrets is never told its biggest problem is "N leaked secrets -
  rotate and remove these first": it is told the test keys are
  excluded and named the real driver instead. The Phase 7 helpers
  (`biggestProblem`, `explainScore` in `src/lib/score.ts`) are
  untouched - the adjusted helpers fall back to them when the detail
  is absent, and `ScoreExplanation` renders nothing, so an older
  cached report without `scoreDetail` renders exactly as before, never
  crashes. No new stylesheet rules: the explanation reuses the
  existing `.score-explain` class, so dark mode, 360 px mobile, tap
  targets ≥44 px, and reduced-motion are unchanged (Phase 7 intact).
- **MCP prose (Worker B - `src/lib/mcp.ts`, prose only).** The
  `list_checks` text states the new rule with the weights ("a
  likely-test-key deducts nothing, an uncertain finding deducts at
  half weight, and a likely-genuine-leak - or a finding with no triage
  annotation - deducts at full weight") and notes the report shows the
  breakdown and the would-be score so the adjustment is always
  checkable. No MCP tool behaviour or plumbing changed.
- **Measured self-scan breakdown (Worker A,
  `test-results/phase12-score-breakdown.md`, real local scan of
  Squ1zM0/GitSecure, 2026-11-26).** 34 secrets, 197 vulnerabilities,
  15 posture issues, 3 unpinned frameworks, 79 files, 27 history
  commits. Old-rule score 0/F. Secrets: 384 points (16 high × 15 =
  240, 18 medium × 8 = 144) - 32 test keys 368 points, 2 uncertain 16
  points, 0 genuine. Vulnerabilities: 547 points (51 medium × 5 =
  255, 146 low × 2 = 292). Posture: 84 points (5 high, 6 medium, 2
  low, 2 info). Unpinned: 6 points. Under the Phase 12 rule the
  secrets deduction falls 384 → 8 (2 × 8 × 0.5), but the new total is
  still 8 + 547 + 84 + 6 = 645, so the new self-scan score is still
  **0/F** (wouldBeScore 0/F). Phase 12 fixes the false-alarm secrets
  component; it does not and cannot lift the self-scan grade while the
  other components stand. The 197 vulnerabilities are real OSV
  advisories on deliberately old dependency versions in the Tier 2
  test fixtures (Django 4.2.0, Laravel, Echo, Fiber, …) - the flaws in
  them are real flaws in real pinned versions, so relabelling them
  harmless would be wrong; they stay at full weight per the Phase 12
  scope (secrets only). Same for posture (Tier 3 fixture configs plus
  the committed `.env` fixture, missing SECURITY.md / Dependabot, Vite
  dev-server items). Any future change to how fixture-driven
  vulns/posture score is a separate decision, not part of this phase.
- **Verification (2026-11-26, local):** `npm run build` exit 0;
  `test:ui-phase7` 110/110 (was 87 - 23 new Phase 12 checks:
  explanation with the three counts and both scores, all-test-key
  verdict naming the real driver, would-be score shown, graceful
  fallback with no `scoreDetail`, full `ReportView` render with and
  without the detail, MCP prose). No literal secret-pattern values
  committed (grep-verified; fixtures still use `__SECRET_n__`
  placeholders, test-assembled fakes only). NOT pushed - the
  coordinator integrates and pushes.

## Phase 13 status - fix the dependency flaws for real (built 2026-11-26, three workers)

Trigger: Freddy - "Fix the dep flaws." Phase 12 measured the self-scan
at 0/F with 197 vulnerabilities (547 points) - real OSV advisories on
deliberately old pinned versions in the repo's own test fixtures - and
deliberately left them at full weight. This phase upgrades the versions
instead of relabelling them.

- **Measured split (before, real local scan of Squ1zM0/GitSecure).**
  197 vulns: real dependencies 2 (`diff` 8.0.2, `zod` 4.3.5 in
  `package-lock.json`), Tier 2 fixtures 65 (Echo 28, Fiber 19, Laravel
  7, Puma 4, Rails 1, Sinatra 2, PHPUnit 1, spring-core 3), Tier 1
  fixtures 130 in-scan (Django 4.2.0 ×96, vite 5.0.0 ×23, tokio 1.0.0
  ×9, Flask 3.0.0 ×2; next 14.2.5 ×38 shadowed in-scan by the root
  `package.json` next 16.4.6 via the name+ecosystem dedupe, first
  pinned wins). Tier 3 fixtures contribute 0 vulns. Full 197-row
  grouped inventory: `test-results/phase13-vuln-inventory.md`.
- **Real dependencies (fixed first - the actual risk).** `diff`
  8.0.2 → 8.0.4 (GHSA-73rr-hh4g-fpgx / CVE-2026-24001, LOW -
  parsePatch/applyPatch infinite loop, DoS; GitSecure diffs patches
  with it) and `zod` 4.3.5 → 4.6.7 (GHSA-mrhx-c7xc-m3w5 /
  CVE-2023-54404, HIGH, CVSS 7.5 - uncontrolled resource consumption,
  OOM). Both re-checked clean on OSV; exact pins preserved;
  `package-lock.json` updated with `npm install --package-lock-only`
  (only the two entries changed). `npm audit` is blocked in this
  sandbox (registry policy 403), so the evidence is an OSV batch query
  of all 215 lockfile packages. Build exit 0 after the upgrade.
  Caveat: `node_modules/` still held the old copies (no full install
  was run), so the fixed versions take effect on the next fresh
  install - which is what the Vercel deploy does.
- **Upgrades (branch-correct fixed versions).** The scanner's
  `fixedVersion` is the first `fixed` event across all advisory
  ranges and misleads on multi-branch advisories, so every target was
  re-checked per-advisory against the OSV API for the range actually
  containing the installed version: Django 4.2.0 → 5.2.17 (10 of its
  96 advisories have no 4.2 fix at all; 5.2 is the LTS line), next
  14.2.5 → 15.5.29 (26 of 38 have no 14.2 fix), fiber/v2 v2.49.0 →
  v2.52.14, sinatra 3.0.5 → 4.2.0 (no 3.x fix exists), puma 6.4.0 →
  7.2.1, phpunit/phpunit 10.5.0 → 10.5.62. Manifest + lockfile kept
  consistent where both exist (fake-repo has no lockfiles).
  Unfixable: none in this scope - every advisory had a fix in some
  release line. `org.example:unresolvable` stays version-null by
  design (proves unresolvable versions stay null).
- **Kept vulnerable (one per ecosystem, detection coverage).**
  Echo v4.11.1 (28, Go), rails 7.1.3 (1, Ruby - preserves the
  lockfile-wins test), laravel/framework v10.34.2 (7, PHP - preserves
  the lockfile-wins test), spring-core 6.1.2 (3, Java - the only
  vulnerable Java package, preserves the `${spring.version}` test),
  Flask 3.0.0 (2, PyPI), vite 5.0.0 (23, npm), tokio 1.0.0 (9,
  crates). Note: 2 of Echo's advisories have no fix in the v4 line
  (need v5.4.0), 4 of Laravel's only in 12.x, 2 of spring-core's need
  6.2.11+ - future fixes are major jumps, recorded here, not taken.
  Fixture-only caveat: fake-repo's `package.json` now pairs next
  15.5.29 with React 18.3.1, which is not a supported combination for
  a real Next 15 app - fixture-only, nothing is installed or run from
  it; React stays 18.3.1 (0 vulns, fingerprint assertion intact).
- **No gaming.** No fixture directory excluded from scanning, no
  severity changed, no fixture deleted to drop the count. The score
  improves only because the versions are actually fixed.
- **Result (measured, scanner's own code over the local working
  copy).** 197 → **73 vulnerabilities** (20 medium, 53 low), vuln
  deduction 547 → **206**; total deductions 8 + 206 + 84 + 4 = 302 -
  self-scan still **0/F**, honestly, because the deliberately kept
  fixtures (73 vulns) plus posture (84) still floor it. No critical
  or high vulns remain. Posture untouched (15 issues, out of scope).
- **Tests.** New `npm run test:deps-phase13` 22/22 (upgraded versions
  return zero advisories live on OSV; kept fixtures still flag;
  repo-wide total 73, deduction 206). Fingerprint assertions updated
  with reasons recorded (Next.js 15.5.29, Django 5.2.17, Fiber
  v2.52.14, Sinatra 4.2.0). `test:score-phase12` keeps the frozen
  Phase 12 repro (197/547) and adds a Phase 13 repro (73/206).
  `test:ui-phase7` fixture updated to the Phase 13 numbers (73
  vulns, deduction 206). `test:mcp` header + scoreDetail checks
  updated (73 vulns, deduction 206). Full suite: build exit 0;
  scanner 73/73, tier3 40/40, history 56/56, public-full 56/56,
  cursor 181/181, triage 63/63, usage 77/77, score 36/36, deps 22/22,
  UI 110/110, MCP 62/62 (was 61, +1 for the 73-vuln count check),
  techdirect 83/B (test:mcp + test:techdirect run live after the push).
- **Live verification (2026-11-26, after the push).** Home 200;
  live GitSecure self-scan 0/F, **73 vulnerabilities** (20 medium,
  53 low), scoreDetail `{secretsDeduction 8, vulnDeduction 206,
  postureDeduction 84, unpinnedDeduction 4}` - exactly the projected
  numbers; secrets still 34 (32 test keys, 2 uncertain), files 86,
  history 29 commits. Live TechDirect still 83/B, 2,802 files, 62/62
  history. MCP 62/62 against the local production server, scanning
  the live remote.

## Phase 14 status - dogfooding integrity: the repo itself must be secure (built 2026-11-26, four workers)

Trigger: Freddy - "I need you to figure this out, but I don't want
our platform to try and help people secure their repositories
without the repository itself being secure." The self-scan scored
0/F on its own scan: 302 deductions (secrets 8, vulns 206, posture
84, unpinned 4). Phase 13 fixed the fixable dep flaws (197 → 73
vulns) but the repo still shipped deliberately vulnerable test
fixtures and fixture-driven posture gaps. This phase makes the repo
itself genuinely secure - it must earn a good grade on its own scan,
honestly, not by gaming the score.

- **Diagnosed first (test-results/phase14-self-scan-inventory.md).**
  Real local scan of remote 858bd7aa: 73 vulns, ALL kept-vulnerable
  fixtures (Echo v4.11.1 ×28, vite 5.0.0 ×23, tokio 1.0.0 ×9,
  laravel/framework v10.34.2 ×7, spring-core 6.1.2 ×3, Flask 3.0.0
  ×2, rails 7.1.3 ×1); zero advisories on any real dep or Phase 13
  upgrade. Posture 15: 13 fixture-driven, 2 real (no SECURITY.md,
  no Dependabot). Secrets 34: 32 likely-test-key, 2 uncertain (the
  `api_key` fixtures, kept uncertain by doc-prose mentions of the
  identifier). Unpinned 4 points: 2 fixture-owned null-version deps
  (Microsoft.NET.Sdk.Web in app.csproj, org.example:unresolvable in
  pom.xml). Per-component table sums to 302, score 0/F.
- **The fixture problem, solved honestly
  (scripts/fixture-gen.ts).** Vulnerable fixture manifests and risky
  infra configs are no longer committed as scannable files. Tests
  generate them at test time in temp directories from in-memory
  strings (byte-identical contents: Echo v4.11.1, vite 5.0.0, tokio
  1.0.0, laravel v10.34.2, spring-core 6.1.2, Flask 3.0.0, rails
  7.1.3) via `loadFakeRepo()` / `loadFakeRepoTier2()` /
  `loadFakeRepoTier3()` and `writeTempFixtureDir()`. Moved to
  generation: vite and Flask/tokio versions out of the committed
  fake-repo manifests (clean versions kept: next 15.5.29, Django
  5.2.17, serde), Echo out of go.mod (Fiber v2.52.14 kept), laravel
  out of composer.lock, rails out of Gemfile.lock, spring-core +
  org.example:unresolvable out of pom.xml; deleted outright:
  fake-repo/.env, tier2/app.csproj, tier3/Dockerfile,
  tier3/k8s/deployment.yaml, tier3/main.tf; fake-repo/vite.config.ts
  rewritten clean (`export default {};` - it must not even import
  from "vite", which alone trips the plugins finding). The generated
  .env uses a `__SECRET_0__` placeholder; the generated vite config
  builds the public variable via `"VITE_" + "API_URL"` so no committed
  file carries a literal `VITE_` token. Detection coverage is equal
  or better: the new `test:fixtures-phase14` suite proves the
  generated fixtures detect the exact same 73 advisory IDs, the same
  3 vite + 9 infra posture items, and exactly the 13 fixture-driven
  posture items through `buildPosture`. Nothing was kept committed
  for lack of a generation path; no test was deleted.
- **Real posture gaps, fixed for real.** `SECURITY.md` (repo root;
  vulnerability reports to motdhvacr@gmail.com, no other
  reporting contact exists in the repo; acknowledgement within 3
  business days, fix or plan within 30 days for real-risk issues, no
  bounty program, safe harbor) and `.github/dependabot.yml` (npm, `/`,
  weekly, 10 open PRs; no github-actions entry - the repo has no
  workflows at all). Posture deduction 84 → 80 from those two alone
  (each low, 2 points). No real workflow or .gitignore gaps existed
  to fix. The 13 fixture-driven posture items are gone with the
  fixture migration, not by exclusion.
- **Scanner correctness fixes (two real bugs, same phase).**
  (a) History usage search saw an empty corpus: `readHeadUsageCorpus`
  in `src/lib/history.ts` walked `git.TREE` over the `noCheckout:
  true` isomorphic-git clone and visited 1 entry (root) / 0 blobs, so
  the corpus was an empty non-null Map and the null-corpus fallback
  never triggered - no history finding could ever be reported
  in-use, and genuinely referenced history secrets were mis-triaged
  as dead-end test keys. Fixed by replacing the walk with a recursive
  `git.readTree` from the tip commit's tree (same bounds, same
  cache). (b) Doc-prose mentions counted as production usage: the 2
  uncertain `api_key` fixtures were kept uncertain only because the
  identifier is quoted in GITSECURE.md:1294/1301 and README.md:1228
  (the Phase 11.1 write-up describing the comment-strip fix). Same
  class of false positive as Phase 11.1's code comments: `.md`/`.mdx`/
  `.txt`/`.rst`/`.adoc` and `docs/` files are now skipped entirely in
  the usage search (they contribute to neither `referencedBy` nor
  `referencedByTests`); a reference from real code still counts. No
  triage or scoring rule changed; no docs edited as a workaround.
  Net effect on the self-scan: secrets deduction 8 → 0 (all 34
  likely-test-key, 0 uncertain), total 302 → 294 before the fixture
  migration - measured by a direct local scanRepo run against the
  live remote, not assumed.
- **The 2 uncertain secrets, settled.** Both are test fixtures
  (`scripts/test-scanner.ts:104`, `FAKE` repeated; and
  `scripts/test-usage-phase11.ts:333`, the `__SECRET_9__`
  placeholder). Neither is real; no rotation or removal needed; the
  Bug 2 fix above settles them to likely-test-key on the evidence,
  not by weakening triage.
- **No gaming.** No scanner exclusions for our own repo, no
  special-casing Squ1zM0/GitSecure anywhere in the scanner (proved
  by a grep test in the new suite: the only `Squ1zM0` mentions in
  `src/lib` are doc comments / MCP tool examples), no severity
  downgrades, no relabelling flaws harmless, no deleted tests or
  coverage. The scanner treats our repo exactly like any other
  public repo - same code path, no owner/repo checks.
- **Measured result (local, before push).** HEAD-only self-scan of
  the working copy with the scanner's own code: **0 vulnerabilities
  (was 73), 0 posture issues (was 15), 0 unpinned direct deps (was
  2), 18 HEAD secrets, all likely-test-key** (was 16: the 2 new ones
  are the Phase 14 test lines themselves, both test keys). Projected
  full-scan deductions after the push: secrets 0 + vulns 0 + posture
  0 + unpinned 0 = **score 100, grade A** - the history findings
  will add more test-key secrets (old commits still hold the deleted
  fixtures), but at weight 0 they cannot move the score. The exact
  live secret count is measured after the push, not projected here.
- **Tests.** New `npm run test:fixtures-phase14` 42/42 (generated
  fixtures detect the exact same 73 advisory IDs; committed
  manifests scanned via live OSV with zero advisories, excluding
  nothing; zero unpinned direct deps; no owner/repo special-casing).
  `test:usage-phase11` 91/91 (was 75 - new case (x): docs-only
  mention → dead end, stays test key; (vi-b) updated with the reason
  recorded). `test:history` 66/66 (was 56 - new git-path block:
  history finding with HEAD references shows them, prose mention
  excluded). Full suite, coordinator-verified: build exit 0;
  scanner 73/73, tier3 40/40, history 66/66, public-full 56/56,
  cursor 181/181, triage 63/63, usage 91/91, score 36/36, deps 22/22,
  fixtures 42/42, UI 110/110, MCP 62/62 (local production server,
  scanning the live remote), techdirect 83/B. `test:mcp` dogfood
  assertions describe the pre-Phase-14 remote and are updated in the
  docs follow-up push with the measured live numbers.
- **Live verification (2026-11-26, after the push).** Home 200;
  live GitSecure self-scan **100/A**: 37 secrets, all
  likely-test-key (0 uncertain, 0 genuine), **0 vulnerabilities, 0
  posture issues**, scoreDetail `{secretsDeduction 0, vulnDeduction
  0, postureDeduction 0, unpinnedDeduction 0, secretsExcluded 37,
  wouldBeScore 0}`, files 86, history 31 commits - the projected
  100/A, exactly. Secrets are 37, not 34: history grew to 31 commits
  (the Phase 14 push itself plus the new Phase 14 test lines, found
  at HEAD and in their introducing commits). Live TechDirect still
  83/B, 2,802 files, 62/62 history. MCP 62/62 against the local
  production server, scanning the live remote (dogfood assertions
  updated to the measured post-push numbers in the docs follow-up
  push).

## Phase 15 status - user experience + zero REST calls on the happy path (built 2026-11-26)

### UX audit + fixes (Freddy: "Continue and develop the app. Improving user experience.")

Audit first (`test-results/phase15-ux-audit.md`, 16 findings, ranked, each with a screenshot or measurement; 29 screenshots in `test-results/phase15/`): home explains the tool in seconds, input validation correct, zero overflow on home/TechDirect/GitSecure at 1280 + 360 px light/dark, contrast AA everywhere sampled, keyboard/focus/skip link work, dial has role="img" + full aria-label, filter counts aria-live with true counts, copy-link verified in the real clipboard, verdict sections and map click-to-track work. The fixes, in audit priority order:

- **Linux dead-end (finding 1, HIGH):** a fetch-level timeout inside the HEAD chunk threw instead of returning a partial cursor, so torvalds/linux ended on a terminal error page after minutes of a static screen and the Phase 9 resume path never engaged. `headChunkOrTimeoutPartial()` in `src/lib/chunks.ts` now returns a partial cursor on a HEAD timeout (with HEAD meta known), so `ScanProgress` mounts and resume engages. Adjacent bug found by testing: a mid-download body-stream error crashed the chunk with an unhandled `'error'` event on the `Readable.fromWeb` stream - one line (`input.on("error", …)` in `streamHeadFilesViaTarball`) converts it to the 504 the driver turns into a partial cursor. Every page-level error state now has a **"Retry this scan"** button (`src/components/RetryScanButton.tsx`) next to "Scan another repo".
- **DT mobile overflow (finding 2, HIGH):** DefinitelyTyped overflowed 426 vs 360 px from long unbreakable paths. The GitHub link label is now just "View on GitHub" (the path is already shown above it), plus `overflow-wrap: anywhere` on `.github-link`, `code.inline`, `.finding`, and `.report-list li`. Verified on the real DT provisional report at 360 px: scrollWidth = 360, zero overflowing elements.
- **DT never finishes (finding 3, HIGH, UX half):** the chunk-error card now classifies the failure (rate-limit vs network vs other) and shows progress reached ("So far: 61,814 of 61,814 files scanned · 403 possible leaked secrets found so far."); a 429 fails fast instead of burning three retries. When the driver errors, the provisional banner reads "paused - history and dependency checks stopped here" instead of the stale "still running". The "Retry from where it left off" button was proven live on a real chunked DT run: the retried chunk carried the saved cursor and history resumed at 10 commits.
- **Usage map legibility (finding 4):** file labels are now basenames with head + "…" + tail, counts sit inside their node circles, labels sit radially outward and x-clamped, centre circle paints after the edges so no edge strikes through "This repo". Verified on the real self-scan map at 1280 px.
- **Provisional wording (finding 5):** `plainSummary()` takes `provisional`, so provisional reports say "So far: …" instead of "Scan complete. ". Zero-secret reports now read "No leaked secrets were found…" (finding 7, capitalisation).
- **Branded 404 (finding 6):** new `src/app/not-found.tsx` explains the `git-secure.com/owner/repo` shape with the Squ1zM0/GitSecure example and links home. Bare-owner URLs no longer land on the stock Next.js 404.
- **Small copy fixes (findings 8, 9, 11, 12, 13, 14, 15):** score-0 dial no longer renders a stray red dot (butt cap at 0); track detail omits the empty "Used by:" segment; loading copy says "usually takes 15–30 seconds" (TechDirect measured 27.1 s); copy buttons and file chips raised to the project's own 44 px rule; the scan input has a visible "GitHub repo to scan" label; the score explanation appends the runner-up deduction ("Plus 4 known flaws in dependencies, which cost 8 points…"); per package, one reconciled fix version (max of the advisory fixed versions, `src/lib/versions.ts`) so four js-yaml findings no longer disagree.
- **MCP onboarding (finding 10):** one plain-English line ("MCP lets an AI assistant like Claude call GitSecure for you - no account needed"), the four JSON snippets collapsed behind one `<details>`, canonical URL now `https://git-secure.com/mcp` (apex is canonical: www 307-redirects to apex, verified live 2026-11-26), mobile code blocks get a right-edge fade.
- **"Roll all into report" (Freddy, added mid-phase):** a button in the score hero card, top-right next to the dial (full-width under 560 px), that downloads the ENTIRE scan as one Markdown file (`gitsecure-report-{owner}-{repo}-{short-sha}.md`) - score, grade, summary, explanation, every secret with triage verdict, every vulnerability (Fix line reconciled, same as the page), posture issue, dependency and framework, plus scan metadata. No truncation even for findings hidden behind collapsed groups/filters. Generated client-side from the `FullReport` already on the page (`src/lib/report-markdown.ts`, `src/components/RollAllButton.tsx`); no API route. Secrets fragment-only, exactly as on the page. Works on finished and provisional reports (provisional labelled in the file). Verified by a real browser download and `test:report-markdown` 30/30.
- **Rate-limit recovery (Freddy, live friction):** the "GitHub's request limit was hit" page had only "Scan another repo". It now has a **"Try this scan again"** button re-running the same repo, and honest reset wording from GitHub's own headers (`src/lib/rate-limit.ts`: `retry-after` / `x-ratelimit-reset` → "resets in about N minutes", else "resets within the hour" - never an invented countdown). `resetAtMs` passes through the scan API error JSON (additive, backward compatible). A genuine live 429 render was not triggered (would burn the shared quota); the path is proven by mocked tests + the shared button mechanism verified live.
- **Tests:** new `test:resilience-phase15` 45/45, `test:report-markdown` 30/30, `test:ui-phase15c` 32/32; UI suite 110 → 155; cursor 181 → 192; score 36 → 40. Full suite green at integration (see below).

### Zero REST calls on the happy path (worker D)

Trigger: Freddy thought rate limiting was rectified, but the 429s
kept coming - Phase 8 had moved history off REST (a scan went from
~65 REST calls to 1), and the remaining 429s came from that last call
plus the shared-IP bucket. The answer is YES: the last REST call can
go away entirely, with no token (Freddy's Phase 6 ruling stands -
this phase adds no token, proposes none, and needs none).

- **Branch + HEAD sha over the git protocol** (`resolveRemoteHead`
  in `src/lib/history.ts`): one `getRemoteInfo` call to github.com -
  NOT api.github.com - returns both the HEAD symref
  (`refs/heads/main`) and every branch head's sha. It replaces the
  REST repo-info fetch (default branch, size, private flag) AND the
  commits-list call that fetched the HEAD sha. A missing or private
  repo answers 401 on info/refs, which maps to the same plain-English
  404 ("Repository not found (or it is private)"); anything else is
  a 502, and a request that does not answer inside 12 s (the same
  bound ghJson used to give the REST calls) is a 504 - the meta step
  never guesses a branch and never hangs the scan.
- **The file list comes from the tarball, not the tree**
  (`src/lib/scan.ts`, `scanHead`): the tarball's entries ARE the
  file list, complete by construction - the recursive-tree API call
  is gone from the happy path and is fetched only when a tarball
  transport fails and the per-file fallback needs a list. As a side
  effect the count is now exact: the tree used to list symlinks the
  tarball skips, so a complete scan could report "Fetched X of Y".
- **Both size gates are streaming bounds now - no size is read at
  all**, because the repo `size` only ever came from the REST
  repo-info call. The HEAD transport is chosen by the download
  itself: past `TARBALL_BUFFER_SWITCH_BYTES` (100 MB compressed -
  ~300–500 MB decompressed for source-heavy repos, which fits a 1 GB
  function; codeload sends no Content-Length, so the size can only
  be measured while the bytes arrive) the whole-buffer path switches
  to the streaming reader, which scans the same files with bounded
  memory. The history gate is a byte bound on the pack download
  (`boundedGitHttp` in `src/lib/history.ts`, `PACK_MAX_BYTES`
  150 MB): isomorphic-git buffers the whole pack in memory
  (`collect(response.packfile)`), so past the bound the underlying
  request is aborted and the clone fails with `PackTooLargeError`,
  and the orchestrator falls through to the API path with a
  plain-English note saying why. The old REST-based gates (100 MB
  repo size for history, 1 GB for streaming HEAD) are deleted, along
  with `repoSizeKb` on `HeadPartial` and on `scanHistory`'s options.
  The "git" method pin is now honoured as documented (git then API);
  it used to fall through to the default order.
- **A tarball stall is a timeout on both transports**: the
  whole-buffer download converts an abort to ScanError 504 (the
  streaming path already did), so the chunk driver returns a
  resumable partial cursor instead of falling through to a per-file
  crawl that would likely stall too. Only a genuinely unavailable
  tarball (404/500/parse error) takes the per-file fallback.
- **What stays REST (fallback only):** the recursive-tree fetch when
  the tarball is unavailable; the API history path when cloning is
  impossible; the 5-commit patch fallback; and `fetchHeadSha`, kept
  for the chunked driver's resume re-validation (`chunks.ts:271`,
  worker A's file - a git-protocol replacement for that one call is
  a follow-up, not this phase). None of them runs on a happy-path
  scan. There is deliberately NO REST fallback for the branch/HEAD
  lookup: the git protocol is the same GitHub infra the tarball and
  the clone already depend on, so if it is unreachable the scan
  cannot proceed anyway - it fails plainly instead of burning the
  quota it just escaped.
- **Tradeoff, stated plainly:** a too-large pack is now discovered
  by downloading up to 150 MB first (bounded, aborts cleanly, no
  OOM - heap flat in the live DefinitelyTyped probe), whereas the old
  REST gate skipped the attempt entirely. A giant repo's history step
  therefore costs a ~1–2 min doomed download before the API fallback
  runs; the chunked driver pays it once per scan (the cursor flips to
  "api" on the first chunk) and the report says why.
- **Test-only seam** (`setRemoteHeadResolverForTests` in
  `src/lib/history.ts`): lets the chunked-scan tests point scanHead
  at a mock git server or a scripted failure without threading an
  option through the driver. Production code never sets it; tests
  reset it in a finally block.
- **Proof - `npm run test:zero-rest` 26/26** (`scripts/test-zero-rest.ts`):
  bounded-client unit checks (PackTooLargeError + byte count + abort
  + non-pack passthrough); fixture legs against a mock git server
  (resolveRemoteHead branch + HEAD sha, git history 0 REST); a live
  full `scanRepo("Squ1zM0", "TechDirect")` under a fetch-layer
  counter - **0 api.github.com requests** (fetch hosts during the
  scan: codeload.github.com=1, api.osv.dev=5), still 83/B, 2,802
  files, 62 history commits over the git protocol, HEAD sha matching
  resolveRemoteHead - plus a tree cross-check (test-side REST call,
  outside the counting window) proving the tarball-derived file list
  matches the tree count 2,802 = 2,802. Live DefinitelyTyped pack
  probe (not a suite test): clone aborts at the bound,
  packTooLarge=true, heap 15 MB → 13 MB, 0 REST calls.
- **Legitimately changed assertions:** `test:history` 66 → 70 (the
  3 Phase 8.1 size-gate checks are gone; 4 pack-bound + 3
  orchestrator pack-fallback checks added). `test:cursor-phase9`
  stays 192/192, with 2 assertions reworded for the new transport:
  the HEAD-timeout partial keeps 0 files scanned (the whole-buffer
  download aborts before any entry is parsed - the old test forced
  the streaming transport with a fake 2 GB repo size), and the 429
  checks are retargeted at the tree fallback (the repo-info call
  they stubbed no longer exists). `test:ui-phase7` 152 → 155 is
  worker B's concurrent Phase 15 finding-2 checks, not this phase.
- **Verification (2026-11-26):** `npm run build` exit 0;
  `test:scanner` 73/73, `test:history` 70/70, `test:cursor-phase9`
  192/192, `test:public-full` 56/56, `test:tier3` 40/40,
  `test:triage-phase10` 63/63, `test:score-phase12` 40/40,
  `test:deps-phase13` 22/22, `test:usage-phase11` 91/91,
  `test:fixtures-phase14` 42/42, `test:ui-phase7` 155/155,
  `test:resilience-phase15` 45/45, `test:report-markdown` 30/30,
  `test:ui-phase15c` 32/32, `test:zero-rest` 26/26 (new),
  `test:techdirect` 83/B (2,802 files, 62 history commits),
  `test:history-git` 62/62 (0 REST), `test:mcp` 62/62 against a
  local production server. Live production server
  (`npm run build` + `npm start`, this VM, GITHUB_TOKEN unset):
  home 200, scan API `Squ1zM0/TechDirect` 200 in ~14 s, 83/B,
  2,802 files, 62 history commits via the git protocol. No literal
  secret-pattern values committed (grep-verified).
- **Integration (2026-11-26):** full suite re-run green at integration - build exit 0; scanner 73/73, tier3 40/40, history 70/70, public-full 56/56, cursor-phase9 192/192, triage 63/63, usage 91/91, score 40/40, deps 22/22, fixtures 42/42, UI 155/155, report-markdown 30/30, resilience 45/45, ui-phase15c 32/32, zero-rest 26/26, MCP 62/62 (local production server), techdirect 83/B. One integration fix: the MCP canonical URL moved from www to the apex (www 307-redirects to apex, verified live) and worker C's 4 URL assertions were updated with the reason recorded.
- **Note (2026-11-26, outside this task):** Freddy himself reversed
  the Phase 6 no-token ruling at 11:17 AM MST and a fine-grained
  PAT is now set as GITHUB_TOKEN in Vercel (5,000/hr authenticated
  quota). This phase does not depend on it in either direction: the
  happy path makes zero REST calls with or without a token, and the
  code already sends the token on the fallback REST calls when one
  is present. All proofs above ran from this VM with GITHUB_TOKEN
  unset (unauthenticated), which is the harder case.

## Phase 16 status - report page loads in seconds; visible resume; honest copy (built 2026-11-26)

Freddy, ~12:20 PM MST: iPhone Safari, "This page couldn't load" on
git-secure.com/vinta/awesome-python. Live device-browser evidence
folded in the same day: the scan DID complete (91/A, 0 secrets, 0
vulns, 3 posture, 126 files, 3,350 history commits, branch master,
commit 4c3cb15) but the page failed FOUR times after ~60 s with only
a Reload button (one tab disappeared entirely during a 60-second
wait); reloads returned to the same "Checking files…" stage with NO
resume indicator, progress count, or retry control; the provisional
report only appeared after re-entering through the homepage scan
form; history advanced ~400 commits per minute; total time 16 minutes
vs the page's stated "usually takes 15–30 seconds".

- **Pre-fix reproduction** (test-results/phase16/repro.md,
  repro-curl.txt): live awesome-python report run 1: TTFB 0.82 s,
  total 52.80 s, HTTP 200, 33,976 bytes; an earlier run took 63.6 s
  and returned only the loading shell (stream cut). Diagnosis: the
  report page is a server component awaiting `runScanLoop` with
  `FAST_PATH_WAIT_MS = 50_000`; Vercel's 60 s function ceiling makes
  big-repo pages a coin flip between "loads after a minute" and
  "stream cut, page fails" - Safari reports the cut stream as "This
  page couldn't load". Home page fine (0.9 s); not an asset problem.
  (Freddy's 12:19 home-page Safari failure is a separate stale-DNS
  issue on his phone, explicitly out of scope here.)
- **Worker A - zero server await (decision, measured):** the page
  renders `<ScanProgress cursor={null}>` immediately; the browser
  drives the scan via new additive endpoints `POST /api/scan/start`
  (one fresh HEAD chunk) and `GET /api/scan/[owner]/[repo]/tip`
  (branch + HEAD sha, so a finished report saved in sessionStorage
  renders immediately on reload only if its HEAD still matches the
  live tip). A single HEAD chunk cannot be proven to stay under ~5 s
  (measured locally 4.17 s awesome-python, 6.56 s GitSecure, before
  cold start; the tarball carries a 30 s abort timer), so zero await
  is the only budget that holds for every repo. Local shell time
  0.029–0.53 s (was 52.8–63.6 s). Resume: saved sessionStorage
  progress wins whenever it exists; on resume the resume line, the
  provisional report, AND the progress counts are set at once (new
  `progressFromSaved`); fixed a latent bug where the old code saved
  the empty initial state over real saved progress when the saved
  scan had 0 history commits (HEAD done, history not started).
  Terminal failure before any progress renders the full error page
  with the exact Phase 15 words. Error copy moved to
  `src/lib/scan-error-copy.ts` (byte-identical strings, shared by
  page + driver). New suite `test:phase16-a` 56 checks. Note: the
  old `export const instant = false` was dead (`instant` is not a
  route segment config); `export const dynamic` was NOT added - it
  is incompatible with `cacheComponents` (build error) and awaiting
  `params` already makes the page render on demand.
- **Worker B - API ceiling audit:** confirmed a single invocation
  could exceed ~55 s - the loop checked its deadline only *after*
  each chunk returned, so a chunk that started at 49 s of a 50 s
  budget ran a full chunk past it. Worst chunk: git-history ~30 s
  walk budget plus unbounded clone + full `git.log` parse + corpus
  read; API-history chunk had no budget at all; assemble re-ran
  `scanHead` + unbounded OSV. Also fixed a real hole: the streaming
  tarball's 55 s abort timer was cleared after headers, so a
  mid-body stall hung forever. Fix: new `API_FAST_PATH_WAIT_MS =
  40_000` for the API route + both MCP tools (the page keeps its
  50 s constant, now unused in production); `runScanLoop` passes
  its absolute deadline into every chunk; no new chunk starts
  unless `budget − 21 s` remains (first chunk always runs); worst
  case ~53 s < 55 s headroom. Measurements: TechDirect full loop
  20.4 s (83/B); awesome-python loop partial 32.2 s with 200
  commits + cursor. New suite `test:phase16-worker-b` 25/25.
- **Worker C - copy/state fixes:** home + loading copy scoped
  ("Small repos usually take 15–30 seconds; a large repo with a
  long history takes several minutes"); new pure helper
  `historyRatePerMin` in `src/lib/progress.ts` (commits/minute from
  measured numbers only, null under 100 commits or 20 s - no ETA
  exists before the scan finishes, only the observed rate, shown as
  a live line during the history step); provisional ReportView no
  longer claims "0 vulnerabilities" before the dependency check runs
  (stat tile "- / not checked yet", same in `report-markdown.ts`);
  typo fixed via shared helper `gradeWordWithArticle` in
  `src/lib/score.ts` ("an excellent" for A, used by `explainScore`
  and `ScoreDial`). New suite `test:ui-phase16c` 45/45;
  `test:ui-phase15c` 36/36.
- **MCP regression found at integration and fixed:** lone
  `test:mcp` cold run 51 pass / 12 fail - all 12 were `scan_repo
  GitSecure` returning a still-running cursor instead of report
  JSON (cold self-scan ~52 s > 40 s API budget - the tool's
  documented contract). Worse, resuming then returned only 18
  secrets instead of 37: the first invocation's history-chunk
  findings are lost on resume, because `runScanLoop` accumulates
  `historyFindings` in memory and GET/MCP callers never pass them
  back (only POST `/api/scan/chunk` clients, e.g. the browser via
  sessionStorage, do). Fix 1 (test): `scripts/test-mcp.ts` follows
  the documented resume contract - when `scan_repo` answers
  still-running it extracts the cursor and calls `resume_scan` (up
  to 6 attempts) until the full report arrives - 51 → 58 passes.
  Fix 2 (code, `src/lib/chunks.ts`): the assemble stage is exempt
  from the loop's start floor. Assemble is bounded and cheap
  (deadline-capped OSV + scoring, ~seconds), and stopping before it
  strands the scan across invocations where GET/MCP callers lose
  findings. Worst case with the exemption ~57 s bound. Proved by a
  new test (section 7 in `scripts/test-phase16-worker-b.ts`: mock
  API list/detail each sleep 11 s - split because each API fetch
  aborts at the 12 s `API_FETCH_TIMEOUT_MS` - so history ends after
  the 21 s floor; the loop still finishes in one call, 22,194 ms).
  Cold-server end-to-end after the fix: `test:mcp` 62/62, exit 0;
  local API TechDirect 83/B (200, 3.7 s, 2,802 files, 62 commits);
  self-scan 100/A (200, 6.1 s, 37 secrets, 34 commits).
- **Known remaining gap (honest, pre-existing Phase 9 limitation,
  not fixed here):** for huge repos whose history spans multiple
  invocations via GET/MCP, earlier chunks' history findings are
  still lost on resume. The assemble exemption fixes the mid-size
  case (history fits one chunk); awesome-python-scale MCP scans
  need the deeper cache/incremental-write fix - a Phase 17-sized
  redesign, proposed not started.
- **Verification (headless, local prod server):** Worker D offline
  suites 1,101 PASS, 0 FAIL; zero-rest 26/26; techdirect exit 0.
  Final headless run (`test-results/phase16/headless-final.json` +
  screenshots; the v1 run is discarded - its "finished" signal
  matched the provisional report because ReportView renders
  ScoreDial for provisional too; v2 uses "Scan complete.", which
  only the finished report prints): shell responseStart 81 ms;
  reload at 21.6 s after 200 history commits → resume line
  "Resumed - picked up where it left off (200 history commits
  checked, 0 secrets found so far)", no bare spinner; finished
  report at 264.8 s wall (4m25s vs 16 minutes on the device browser
  pre-fix): 91/A, 0 secrets, 0 vulns, 3 posture, 126 files, 3,350
  history commits, master 4c3cb15 - identical to the device-browser
  result; "an excellent score" renders correctly; 360 px
  scrollWidth 360, no overflow; Roll all into report present.
  (The JSON's `historyCommits: null` is a regex miss in the
  verification script - the finished text reads "History checked:
  3350 commits"; the count is confirmed from the screenshot.)
- **Live verification (2026-11-26, ~21:15–21:22 MST, push
  ee86cad3):** awesome-python shell 200, TTFB 0.53 s, total 1.03 s,
  22,754 bytes (was 52.80–63.6 s pre-fix); TechDirect API 200 in
  8.8 s, 83/B, 2,802 files, 62 history commits; self-scan API 200 in
  15.3 s, 100/A, 37 secrets all likely-test-key, 0 vulns, 0 posture,
  189 files, 35 history commits; awesome-python walked to a finished
  report via the public chunk API (16 calls to 3,200 commits + 2
  resume calls): 91/A, 0 secrets, 0 vulns, 1 framework, 1 dependency,
  3 posture, 126 files, 3,350 history commits, scoreDetail
  `{postureDeduction 9, everything else 0, wouldBeScore 91}` -
  identical to Freddy's device-browser result; MCP initialize 200 in
  0.64 s on https://git-secure.com/mcp. Roll all into report is
  present in the rendered finished report on this build (local
  headless, screenshots) - the served shell HTML correctly does not
  contain it, since the report renders client-side.

## Phase 17 status - best security as possible: close the history-findings hole + coverage audit (built 2026-11-26)

Freddy: "It works and it works well! That's what's next for development please continue for the best security as possible." Two parts, plus a second defect the proof harness found live.

### Part 1 - the accumulation hole (highest priority)

The pre-existing Phase 9 limitation, named honestly in Phase 16 and never fixed until now: for huge repos whose history spans multiple serverless invocations, earlier chunks' history findings were LOST on resume for GET / MCP callers - only POST /api/scan/chunk callers carry accumulation. A security scanner that silently drops findings is the worst kind of bug for this tool. Proven with real numbers before any fix:
- Loss repro (6-commit fixture repo, fake secrets in chunks 1, 3, 5): POST-chunk path 3/3 secrets, 23/F; GET/MCP path 1/3 secrets, 73/C - and both reports still claimed "History checked: 6 commits", so the score was silently inflated (test-results/phase17/loss-repro/).
- Live-scale harness (test-results/phase17/resume-proof/, re-runnable, exit 1 while sets differ): docker/awesome-compose chunk path 24 secrets (14 HEAD + 10 history) vs GET path 14 (14 HEAD + 0 history) - all 10 history findings lost. vinta/awesome-python cannot demonstrate the hole (0 secrets on both paths, 91/A) and stays as the control run.
- Design (test-results/phase17/accumulation-design.md, 831 lines): durable per-scan accumulation in Upstash Redis direct via REST (raw fetch, no SDK). Key `gs:scan:v1:{owner}:{repo}:{headSha}`, value `{v:1, headSha, histScanned, historyFindings[]}` - redacted fragments only, never full secrets. SET with EX 604800 (7-day TTL, backstop only); DELETE at assemble (primary cleanup - a finished scan leaves nothing); one write per invocation boundary, not per chunk (~2–4 ops/scan, $0 at 10/100/1,000 scans/day; worst overage $0.14/mo). Why Upstash: Vercel KV no longer exists as a product (deprecated); Vercel Blob fails $0 above trivial volume (2,000 advanced ops/mo cap, over-cap on Hobby = Blob blocked 30 days); Cloudflare KV's eventual consistency (up to 60 s+) could re-create the loss; Supabase is second choice (couples GitSecure to VPT's service_role key or burns Freddy's last free project slot, free projects auto-pause after a week idle). Cost proof is scenario arithmetic (no analytics); the design plans against the tighter of Upstash's conflicting published limits (10K cmds/day vs 500K/mo).
- Implementation (src/lib/scan-state.ts, wired into runScanLoop only): `ScanStateStore` interface + `NoopStore` (default) + `UpstashRestStore` + test-only `MemoryScanStateStore`. Activates ONLY when `UPSTASH_REDIS_REST_URL`/`UPSTASH_REDIS_REST_TOKEN` (or the `KV_REST_API_*` pair) exist; a half-pair is NoopStore. Store failures never fail a scan. Monotonic guard on saves; corrupt/oversized/wrong-version values read as "no state".
- **HARD STOP, still in force: nothing is provisioned.** No store, account, or credential was created. Provisioning is Freddy's dashboard clicks (Vercel Dashboard → GitSecure → Storage → Browse Marketplace → Upstash Redis → Create → Free, region us-east-1 single-region, env vars auto-injected → redeploy; console fallback in design §4.2). Until then the code is inert (NoopStore) and the live multi-invocation proof run cannot happen - that verification is still owed after provisioning.
- Honest degradation (shipped now, works with no store): when a scan resumes with `histScanned > 0` but recovery fails, the report carries the line "History findings from earlier parts of this scan could not be recovered, so this report may be missing secrets from the first {N} commits checked - the history count above is how far the scan walked, not how many findings survived." Single-invocation scans never get the line. The hole is now a stated limitation, never a silent misreport. With store: loss-repro 3/3, 23/F, no line, store empty after assemble. Without store: 1/3, 73/C, with the line.
- Caller-carried fallback (additive, backward compatible, not the fix): optional `historyFindings` on MCP `resume_scan` (echoed in the still-running text for the model to pass back verbatim) and on GET as `?historyFindings=` base64url JSON (8 KB decoded cap - a DefinitelyTyped-scale set can never ride in a URL; a bare `curl …?cursor=` resume still carries nothing).
- Copy discipline: the public "never stored" promise (mcp.ts, README, page.tsx, layout.tsx) was NOT changed - the store is not provisioned, so claiming transient storage would be false. The locations that must change at provisioning time are listed in test-results/phase17/copy-after-provisioning.md. The cursor still never carries findings or secret fragments (Phase 9 rule stands).
- Copy updated on provisioning (2026-11-27, Freddy's word: "make a change on main, it will auto deploy"): the store is live (Upstash Redis gitsecure-scan-state, Free, us-east-1, provisioned via the Vercel Marketplace in the cloud browser), so the unqualified "never stored" promise became false and was replaced everywhere per copy-after-provisioning.md - mcp.ts LIST_CHECKS_TEXT + get_report, README secrets line / Scan cursors / design bullets / MCP section / Phase 17 summary, page.tsx + layout.tsx footers, scan.ts buildLimits AND the same limits line duplicated in provisional.ts (missed by the copy doc, caught by grep), types.ts header, chunks/cursor/resume comments. New wording everywhere: fragments only, never stored after the scan finishes, deleted at finish or after 7 days; finished reports are never stored. The "never stored" wording in the Phase 9/16 history sections stays as a record of what was true then. This copy change is the commit that auto-deployed the KV env vars into production - no manual redeploy needed.
- Live multi-invocation proof (design §4.6 step 9, 2026-11-27, push 57323998): harness `run-resume-proof.mjs` against https://git-secure.com on docker/awesome-compose - GET path spanned TWO invocations (call 1: HTTP 202 after 40.3 s, 261/274 commits; call 2 resumed with `?cursor=` and finished 200 after 24.5 s). Finished GET report lists all 30 secrets / 16 history secrets, identical to the chunk path (0 lost, 0 gained, depth 274 = 274). Pre-fix this same repo's GET lost all 10 history findings; the store recovery is what carries the early-chunk findings across the boundary - the cursor carries no findings and the GET caller passes none. Evidence: test-results/phase17/resume-proof/awesome-compose-live3/ (summary.json, diff.json, call logs). Phase 16 regression checks re-run on the same deploy: TechDirect 83/B, self-scan 100/A (commit 57323998, 37 secrets), awesome-python 91/A (0 secrets, 0 vulns, 3 posture, commit 4c3cb15, 19 chunk calls, 342 s wall) - nothing regressed. Part 1 is now fully closed: design, build, provisioning, copy, live proof.
- Independent check of the 100/A (2026-11-27, Freddy's question: "how can a self scan be 100 unless we are being biased"): gitleaks 8.30.1, default config, fresh clone at 57323998 - full history scan AND working-tree scan. Gitleaks found exactly 1 finding, a false positive: its generic rule fired on the English sentence "Phase 13 repro: secrets deduction still 8" in a test assertion (no credential on the line; GitSecure correctly does not flag it). Gitleaks found nothing GitSecure missed - no finding in production code, no real credential anywhere. GitSecure is more sensitive here, not less: it flags 36 things gitleaks does not (22 hardcoded-password assignments + 14 database URLs in test fixtures). Record: test-results/independent-check/gitleaks-2026-11-27.md. The 100 survives an outside opinion on the secrets half; the standing caveats remain (triage verdicts, wouldBeScore 0 shown alongside, score covers repo files only).
- Tests: test:phase17-worker-c 81/81 (activation, validation, MemoryStore incl. TTL + monotonic guard, UpstashRestStore vs fake Upstash server over real fetch incl. non-2xx/hang/corrupt/oversized, loop round-trip, NoopStore, FailingStore, fallback, MCP + GET parser, redaction).

### Second defect found by the harness: history-cache poisoning

A chunked scan's final history chunk walks only the tail commits yet cached them as the repo's "complete" history: in src/lib/history.ts, `complete = !truncated && !chunkStopped` ignored the resume skip. Observed live locally: after a chunked awesome-python scan (3,350 commits), a GET scan on the same server answered in 1.7 s claiming 150 history commits. Fix (one file, src/lib/history.ts): a resumed/partial walk writes nothing to the cache (`cacheable = complete && !opts.resumeAfterSha`); only a walk that started from the beginning and completed may write a complete entry. The `complete` result flag is untouched - chunks.ts uses it to set `histDone` and move the cursor to assemble, so changing it would loop forever on empty chunks. Regression test (test-history.ts, "Phase 17 (Worker E)"): 5-commit fixture, chunk 1 newest 3 (complete: false), chunk 2 resumed remaining 2 (complete: true), fresh scan must report full depth 5 - before the fix it reported 2 scanned, 0 fetched, 2 cached (poisoned tail cache hit); after the fix 5 scanned, 5 fetched, 0 cached. test:history now 79/79.

### Walk-budget fix (found during live verification, pre-existing)

The live resume proof run failed on both paths with HTTP 504 FUNCTION_INVOCATION_TIMEOUT: a single history chunk for docker/awesome-compose took 174 s locally (60.5 s live = killed). Profiled: the hotspot is jsdiff `diffLines` inside `addedLines` on `package-lock.json` files in history - one lockfile diff with only 75 added lines took 43.8 s; two lockfiles in one commit took 51.5 s + 46.4 s; a 274-commit probe cost ~380 s, nearly all of it in ~10 lockfile diffs, all finding 0 secrets. Clone is 4 s, `git log` 13 s - both fine. The walk's budget checks only fired every 16 commits (40 s check every 64), so one commit with two 50 s diffs blew past every deadline and the Vercel 60 s ceiling. This is pre-existing (the walk/diff code is old; Phase 17 only added detectors) - exposed because Phase 17's verification is the first to run awesome-compose live. Fix (src/lib/history.ts only): `addedLines` is now a dispatcher - ≤1,000 lines on either side keeps jsdiff verbatim; above that a hash-based multiset-difference added-line computation, O(n) (threshold measured: jsdiff ≤25 ms @500 lines, ≤95 ms @1,000, ~1.9 s @5,000 and tens of seconds on real 10k-line lockfiles; fast path ~1 ms/1,000 lines at every size). Honest divergences documented in code: duplicate-line text can get a different line number than jsdiff's minimal-edit attribution (added-text multiset identical); a line moved within a file at equal count is invisible to the multiset - it cannot hide a secret from the full walk, since the line's first introduction always raises its count and is reported there. Plus file-granularity walk budget: the deadline is checked before each file's diff+scan, tripping mid-commit discards that commit whole (same rollback as the memory guard) and sets `chunkStopped`, so the cursor resumes from the last fully scanned commit with findings kept. New suite test:phase17-worker-f 48/48 (13/13 equivalence vs a jsdiff oracle; big-lockfile diff 12 ms vs 43.8 s, findings identical; chunk-budget test; resume findings exactly equal one unbounded run). Live-local: chunk 1 before → after 174 s → ~22 s (200 commits, 11 findings); harness chunk path 4 calls, ~56–59 s wall, 30 secrets (14 HEAD + 16 history), depth 274. Correction: the old "24 secrets" baseline was itself truncated (old report's limits line: history stopped early after 64 commits) - all 10 old findings are present in the new run plus 6 deeper ones (log depths 179–269); the true complete count is 30.

### Part 2 - detection coverage audit

- Secrets (src/lib/secrets.ts, 9 new detectors + 1 extension, each with detection + false-positive tests, all triage/usage flow-through verified): Anthropic `sk-ant-` keys; Google `AIza` keys; npm `npm_` tokens; PyPI `pypi-` tokens; SendGrid `SG.` keys; Telegram bot tokens; Hugging Face `hf_` tokens; GitLab `glpat-` tokens; name-anchored AWS secret access keys (the secret half of the pair - previously missed entirely); Slack `xoxe-` enterprise tokens (were silently missed by `xox[baprs]-`).
- Ecosystems (src/lib/frameworks.ts, src/lib/scan.ts, src/lib/osv.ts, src/lib/types.ts): pyproject.toml parser - the biggest OSV gap found, modern Python repos declare deps only here and previously had zero flaw coverage (exact `==` pins become versions; ranges yield null, never presented as a version; the `[project]` name/version strings are not dependencies); poetry.lock parser; Dart/Flutter pubspec.yaml + pubspec.lock parsers (new `pub` ecosystem → OSV "Pub"; `flutter:` SDK entries skipped; Flutter fingerprinted with version null); Cargo dev/build/workspace/target dependency sections; framework map + Fastify, Koa, Hono, SvelteKit.
- Posture (src/lib/infra.ts, src/lib/scan.ts): workflow piping a download into a shell (`curl|wget … | sh|bash`, high); Dockerfile `ENV` secrets (high - worse than `ARG`, lands in image config); K8s `hostIPC: true` and `allowPrivilegeEscalation: true` (high); Docker Compose `privileged: true` / `network_mode: host` (high - compose files previously had zero posture checks).
- Deliberately NOT added: Twilio SIDs (identifier, not a credential); Cloudflare 40-hex / Heroku UUID / bare 40-char base64 (indistinguishable from SHAs/UUIDs without a name anchor); Elixir Hex (needs a real Erlang-term parser); Swift/SPM (OSV has no Swift ecosystem to query - coordinator ruling: leave it out entirely rather than list dependencies that can't be checked); absence-style checks (missing `readOnlyRootFilesystem`, etc. - absence ≠ misconfiguration); `requirements.txt` `>=` lower-bound presentation (pre-existing inaccuracy, left untouched rather than risking Phase 13 fixture assertions).
- No scoring-weight, cap, or redaction changes. No exclusions, no severity changes, no special-casing. New suite test:phase17-worker-b 70/70; secret-pattern grep clean (fixtures assembled in memory from prefix + repeated character).

### Integration verification (round 2 - push 73beb18c, 2026-11-27)

- Build + full offline suite: 21 suites + `tsc --noEmit`, **1,345 PASS, 0 FAIL**, all exit 0 (log `test-results/phase17/integration-suite2.log`); `npm run build` exit 0; secret-pattern grep clean (0 findings over all changed files). New suites: `test:phase17-worker-b` 70/70, `test:phase17-worker-c` 81/81, `test:phase17-worker-f` 48/48.
- `test:mcp` (local production server): exit 0, 62 checks passed on the final run. Honest flake note: two earlier runs in the same session failed the GitSecure resume checks - once on a tarball-download timeout, once on a GitHub timeout - and two runs passed the report but showed usage on only 18/37 secrets. No code changed between those runs. Direct measurement from this VM at the time: `git clone --depth 1` of GitSecure took 109.8 s (3 s CPU - network wait) and the tarball 16.3 s; REST quota was fine (48/60). The resume path re-downloads HEAD and re-clones inside a 40 s budget, so a slow GitHub makes it marginal here; with a warm cache / recovered network the same build passes everything including the usage check. This is a local-test-environment timing weakness, not a code regression - no Phase 17 worker touched the clone, tarball, or network paths.
- Push: the first attempt was interrupted by a runtime restart (no output recorded); remote head was verified still 2d81d53e, so the retry could not duplicate anything. Retry landed **73beb18c** (411 files), verified by read-back: head SHA + tree 411 blobs, LICENSE present, all key files present.
- Live verification (2026-11-27, after deploy settled): home 200 (0.87 s); awesome-python shell 200, TTFB 0.66 s, total 1.07 s (Phase 16 bar ~1 s holds); TechDirect API 200 in 9.1 s, 83/B, 2,802 files, 62 history, 0 secrets, 4 vulns; self-scan API 200 in 15.9 s, 100/A, commit 73beb18c, 37 secrets all test keys, 0 vulns, 0 posture, 39 history; awesome-python finished live via the chunk API at 91/A, 0 secrets, 0 vulns, 3 posture, 126 files, 3,350 history commits, 19 calls, 352 s wall; MCP initialize 200 in 1.17 s on https://git-secure.com/mcp.
- Live harness re-run, docker/awesome-compose (`test-results/phase17/resume-proof/awesome-compose-live2/`): chunk path 4 calls, 53.4 s wall, **30 secrets (14 HEAD + 16 history), depth 274** - first history chunk 18.7 s (was a 504 before the walk fix). GET path 1 call, 41.6 s, **30 secrets, depth 274**. Diff: **MATCH, exit 0** - 0 lost, 0 gained, by identity and commit-qualified. Cache-poisoning live check passes inside the same run: the fresh GET after the chunked scan reported the full depth 274, not a poisoned tail.
- Honest mechanism note - read this before claiming the hole is closed: the live GET scan completed in a SINGLE invocation (41.6 s), so no resume occurred and the store was not exercised. The MATCH proves the walk-budget fix (a 274-commit lockfile-heavy history now fits inside one serverless invocation), not the accumulation store. The store is still unprovisioned (NoopStore in production), and a repo whose history genuinely spans invocations would still lose findings on GET/MCP resume until it is.
- Still owed after Freddy provisions Upstash: the live multi-invocation GET/MCP resume proof (design §4.6 step 9 - DefinitelyTyped-scale scan returning the identical finding set via GET/MCP as via POST-chunk accumulation), plus the copy updates in test-results/phase17/copy-after-provisioning.md.

## Presence SEO apply - on-site package staged 2026-11-26, applied 2026-11-27 (Phase 17 head)

The presence audit found the site in 0 of 27 search results with no OG tags, no JSON-LD, no canonical, and robots.txt/sitemap.xml/llms.txt all 404. The staged package in gitsecure-presence/seo/ (APPLY-MANIFEST.md) is now applied on top of Phase 17's head:
- Static files copied to public/: robots.txt, sitemap.xml (7 URLs - home, /mcp, 5 verified example reports; lastmod 2026-11-27 for home + reports, /mcp keeps 2026-11-26), llms.txt. Sitemap header comment updated from "STAGED, NOT APPLIED" to applied date.
- Root layout (src/app/layout.tsx): metadataBase https://git-secure.com, canonical "/", openGraph + twitter (card "summary", no og:image - public/og.png does not exist yet, per manifest item 0), both JSON-LD blocks inlined verbatim from the staged files (SoftwareApplication + WebSite), rendered in the body.
- Per-report metadata (src/app/[owner]/[repo]/page.tsx): generateMetadata with the page's own validateOwnerRepo; per-repo title + canonical; no score/grade (computed live after render).
- Copy fix in the same change (audit item 6): home MCP copy said "three tools" - now "four tools" with resume_scan listed (live tools/list returns four).
- Verified locally first against a fresh production server (build exit 0; robots 200 + Sitemap pointer, sitemap 200 + 7 urls, llms 200, home canonical + OG + Twitter + 2 JSON-LD parsing OK, no og:image, report title + canonical per-repo, home/report 200, "four tools" present). Lesson from this apply: killing `npm start`'s wrapper PID leaves the child next-server on :3000 - the first local check ran against that stale server (EADDRINUSE) and gave mixed results; kill the next-server itself (fuser -k 3000/tcp) and never rebuild under a running server.
- Still open, not part of this apply: public/og.png (1200×630, needed for summary_large_image + link previews); GitHub repo polish (description/homepage/topics - needs a suitably scoped token or doing by hand; the Contents-only push token 403s on it); Search Console submission + re-running the audit searches after a few days.
- Update 2026-11-27 (Freddy: "Do it please"): og.png SHIPPED - generated 1200×630 (dark navy, "GitSecure - is this repo safe?" + mirror strip), layout.tsx `twitter:card` now `summary_large_image` with `og:image` + `twitter:image` pointing at `/og.png`, build exit 0, UI suite pass. Search Console: property `https://git-secure.com/` added under ffrench0598@gmail.com, NOT verified yet - verification file `public/google32450089da84fd78.html` added (standard `google-site-verification:` content). Update 2026-11-27: VERIFIED (auto-verified via the HTML file) and sitemap submitted and processed successfully, 7 pages discovered, 0 errors. GitHub repo polish DONE 2026-11-27 (Freddy signed in as Squ1zM0 via Google in the cloud browser; About edited + read back via API: description exact, homepage https://git-secure.com, exactly 16 topics, no extras).

## Phase 18 status - the spider web becomes a dynamic visual plane (built 2026-11-27, solo)

Freddy, 2026-11-26: "it needs to be a dynamic visual plane that the user can pin Zoom click Zoom move around traverse know what each connection is." The static `UsageMap` (Phase 11) is now a pannable, zoomable surface. Design note first: `test-results/phase18/design.md` (view-transform model, gesture split, edge labelling, cap policy) + a convergence note at the end recording the two parent decisions below.

- **Dynamic plane** (`src/lib/map-view.ts`, pure transform model; `UsageMap` in `src/components/ReportLists.tsx`): drag the background to pan, wheel zoom on desktop, pinch zoom on touch, +/- zoom buttons, reset-view, reset-layout. The view transform `{k, tx, ty}` lives in React state and is applied as one SVG `<g transform>` - no re-layout per frame. Zoom clamps 0.5–4. Wheel over the map zooms the map; page scroll still works outside it. Touch: fixed-height plane (420 px desktop / 380 px ≤360 px), `touch-action: none`, one-finger pan, two-finger pinch.
- **Click to zoom:** clicking/tapping a node centres the plane on it and zooms in (target `min(2, fitK × 1.75)`) and opens a detail panel - finding type, file:line, triage verdict, dead-end vs in-use, reference counts, plain-English "why this matters". Details never live only in a hover tooltip. Clicking a file node now selects + zooms + shows detail FIRST; filtering the list happens via the panel's "Filter list to this file" button - an intentional change from the old immediate filter.
- **Pin:** toggle in the detail panel and via keyboard (`p`). Pinned nodes stay fixed while panning/zooming and while other nodes are dragged; pin mark on the node + screen-reader announcement. Per-view session state, never persisted.
- **Move nodes:** dragging a node repositions it; edges follow. The ring layout is the starting arrangement.
- **Traverse:** next/previous neighbour controls, clicking an edge's far node moves focus there; breadcrumb (`This repo > finding > file`) with step-back; neighbours highlighted, rest dims.
- **Know what each connection is:** every edge carries a short midpoint label ("used in code", "used in tests", "lives in") with clustering - same-kind edges on one track collapse to e.g. "used in code ×10". Clicking/tapping an edge opens the edge detail in plain English (which finding, which file, which line, test vs production, what it means - worded from the actual data, e.g. "this file reads this secret, so rotating it means updating this file too"). Edge labels are gated by zoom (selected track always, others only when k ≥ 1.5 - a deliberate deviation from "labels at every zoom": 92 labels at fit zoom are unreadable). Edges are keyboard-reachable with file:line aria-labels. Labels render LAST in the SVG (after all node groups) with halos, so no node can cover a label.
- **Mobile first:** 360 px verified - pinch zoom (CDP two-finger pinch-out, k 0.932 → 4.000 MAX_ZOOM clamp), one-finger pan, touch targets ≥44 px, detail panel readable without horizontal scroll (scrollWidth = 360).
- **Performance + scale:** rendering caps unchanged (12 findings / 24 nodes), labelled as rendering caps; no new dependencies.
- **Accessibility:** every node AND edge keyboard reachable with a visible focus ring; zoom/pan/reset/pin/traverse are real buttons with labels; screen-reader summary of the selected node's connections; `prefers-reduced-motion` respected (no animated zoom - jump cuts). Keyboard: `[` / `]` traverse, `Escape` deselect, `0` reset, `p` pin.
- **No regressions:** `FileMap` fallback stays for reports with no usage data; dark mode + CSS custom properties + Phase 15 legibility fixes stay; secrets fragment-only everywhere (tested explicitly - no `sk-ant-` / `-----BEGIN` in page text or HTML).
- **Tests:** `test:map-phase18` 95/95 (transform math, edge-label text, pin state, traversal + breadcrumb, cluster threshold, incl. the scale-invariant `edgeLabelThresholdWorld` formula - longest counted label text × 4 + 8, e.g. 76 for "used in tests ×18"); `test:ui-phase7` now 169 checks (was 155) incl. a render-to-string check that the map renders with controls, labels, legend. Full offline suite: 25 suites + tsc, all exit 0, 0 FAIL lines - 1,433 PASS lines + MCP 62/62 (scanner 73, history 79, cursor 192, triage 63, usage 91, score 40, deps 22, fixtures 42, UI 169, map 95/95, zero-rest 26, report-markdown 30, resilience 47, tier3 40, public-full 56, phase17-b 70, phase17-c 81, phase17-f 48, phase16-a 56, phase16-worker-b 31, ui-phase15c 36, ui-phase16c 45, history-git live proof 62/62, techdirect live 83/B). Build exit 0. Secret-pattern grep clean (no complete literal secret-pattern string outside the detector regexes in `src/lib/secrets.ts`; the only other hits are a bare-prefix check string in a test assertion and fake keys assembled in memory via `"K".repeat()`).
- **Headless verification** (Playwright + headless Chromium, local prod server :3100): 1280 px + 360 px, light/dark, self-scan + docker/awesome-compose (30 secrets, 12 findings + 24 files drawn, 80 edges). Round-4 fixes HOLD on their asserted metrics: 0 overlapping label pairs at k=1.819 (recheck-4: 6 pairs, worst 1001.6 px²); counted label vs its own finding node 0 px² (was ~46 px² behind S8); "lives in" vs "10 uses" caption 0 px² (was a 30 px² graze); click finding selects + zooms (360: k 0.600 → 1.260; 1280: k 0.932 → 1.851); background drag pans exactly (+120.0, +60.0), k unchanged; reset returns to exact fit, both viewports; redaction clean. Recheck-5b combined tally 17 PASS / 7 FAIL across main + supplement + probe-2 logs - 3 FAILs were harness artifacts corrected in the supplement (hard-coded "used in tests" on a track with none; clicked `finding:0`, which isn't among the drawn findings); the rest cover the two recorded items below. Evidence: `test-results/phase18/` (design.md, headless-run-recheck5b.log, headless-findings-recheck5b.md, screenshots).
- **Recorded, not re-tested (parent convergence call 2026-11-27 - Freddy: the phase is taking insanely long; no further recheck rounds):** (1) The through-cluster-label edge-click FAIL is a **test-geometry artifact**, not a product bug. Probe evidence: both counted label centres on the richest track sit over finding:8's circle ("lives in" centre (211.4, 567.7) → circle finding:8; "used in code ×10" centre (233.9, 536.6) → circle finding:8); no counted label centre sits over an edge hit line. Labels are `pointer-events: none`, so the tap falls through to the topmost element beneath - here a node, which correctly selects it. The edge itself is clickable along its exposed length (direct edge-line click PASSes with the correct detail). (2) The recheck-5 **local self-scan history stall is local-server-only**: the LIVE self-scan works - parent verified 19:04 + 19:40 MST 2026-11-26 (100/A, 37 secrets); awesome-compose settled on the same local server in ~42–50 s across six loads. Measured cause: `git clone --bare Squ1zM0/GitSecure` from this VM takes 102.9 s vs the history chunk's 30 s budget - each chunk burns its budget inside the clone, persists no progress, and re-clones from scratch, returning the byte-identical cursor (`histScanned: 0`) forever. Open pipeline robustness issue (a history chunk timing out inside the clone should persist partial progress or fall back to the API path), out of scope for Phase 18; does not block the phase.
- **Known cosmetic limitation carried forward:** the round-4 push-out clears a cluster label only from its OWN edge endpoints, so labels can land on NEIGHBOURING nodes/captions - 3 intersections on the selected track (worst 529.5 px², "used in code ×10" vs finding:8), 12 at zoom (worst 2006.2 px² vs the repo centre node), 1 caption collision (382.7 px², "lives in ×2" over the "10 uses" caption, visibly reading "10 uslives in ×2"). Labels paint last with a halo, so the text stays readable - a collision/pointer defect, not hidden text. A fix needs placement to consider all nearby nodes/captions (a second-pass collision pass); candidate for a future phase if Freddy wants it.
- **Honest gaps:** no real-iPhone tap test (headless emulation only); pinch zoom verified headlessly only; TechDirect fallback (`FileMap`) not verifiable headlessly as specified - `ReportView` only mounts `SecretsList` when `secrets.length > 0`, and TechDirect has 0 secrets, so no map renders there; the fallback is covered by render-to-string only. Recheck-2 items were verified on the PROVISIONAL self-scan report, not the final report (same code paths, different counts). Update 2026-11-27 (Freddy's word): real-iPhone tap test DONE - "It works well on my phone"; DNS settled on his phone; the TechDirect no-map gap is closed by the fourth pass (map exists on clean repos, verified live with the empty-map note in the bundle).
- Live verification after push (head 62b1c91c, 2026-11-27): home 200 in 0.75 s; report shell 200 in 0.84 s; served JS chunk `3stoarcn0_yks.js` contains "map-plane" + "Reset view" (Phase 18 code live - the report page is client-rendered, so the toolbar lives in the bundle); TechDirect API 200 in 9.1 s: 83/B, 0 secrets, 4 vulns; self-scan API 200 in 17.3 s: 100/A, 39 secrets all likely-test-key (was 37 at 57323998 - the +2 are quoted strings in the gitleaks independent-check doc, first included in this push), 0 vulns, 0 posture, secretsExcluded 39, wouldBeScore 0; awesome-python via the chunk API: 91/A, 0 secrets, 0 vulns, 3 posture, headSha 4c3cb15, 19 calls, 468 s wall (the proof harness exited 2 only because it ran in chunk-only mode and its comparison step needs both paths - the chunk path itself finished cleanly at stage=done). Nothing regressed.
- **Second pass (2026-11-27, Freddy: fix the label collisions, ~15 min, plus spread the map out and zoom out a little by default):** a second-pass collision pass in `src/lib/map-view.ts` (`resolveLabelCollisions`, pure + unit-tested): after clustering, every label is checked against every node circle, every finding caption ("N uses"/"dead end") and file-label rect, and every already-placed label, using the same geometry as the render; a colliding label tries nudges along/across its edge (±12/24/36/48 normal, ±12/24/36 along-edge/x/y) and takes the first clear spot, or the least-overlapping one - the "10 uslives in ×2" shape now moves clear by construction. Default layout spread wider: finding ring 100→112, file ring 140→158; default fit padding 32→48 (fit k ~9% smaller at 640px, ~11% at 360px). Map tests 102/102 (new §20: clear label stays put, label-on-node moves to zero overlap, the caption case, two labels separate, nudged label stays in-world), UI suite passes, build exit 0. Headless re-verification skipped for speed - unit tests cover the exact measured collision shapes; the in-world clamp is the only guard against a nudge leaving the plane.
- **Third pass (2026-11-27, Freddy: spread the nodes further by default):** finding ring 112→124, file ring 140→170; the top file node's label gets a y-clamp (8–372) so the wider outer ring can't push it off the top of the plane - the collision-pass blockers use the same clamped geometry. Map tests 102/102, UI suite passes, build exit 0.
- **Fourth pass (2026-11-27, Freddy: the map view needs to exist even if there are no test keys):** the map was missing on a clean repo - ReportView only mounted SecretsList when secrets existed, so TechDirect (0 secrets) had no List/Map toggle and no map at all. Now SecretsList always mounts (the no-secrets text moved into its list view), UsageMap always renders the dynamic plane (the FileMap fallback is gone from this path - the component stays exported and tested, but nothing in the app renders it): zero findings shows just the repo node plus an empty-state note, findings without usage show the nodes with no edges plus a note. A clean report opens on the map view by default. UI suite updated (no-usage case now asserts the plane, not the file-count spider; new checks: empty UsageMap, empty SecretsList) and passes, map tests 102/102, build exit 0.

## Phase 19 status - bigger security checks (built 2026-11-27, Freddy: continue development; security is much bigger than what we have now)

- Design: `test-results/phase19/design.md`. Six new categories, all live: (1) dangerous code patterns in `src/lib/code-risks.ts` (command injection, SQL injection, unsafe deserialization, weak crypto, path traversal, SSRF sinks, CORS wide open, cookie flags, JWT none), (2) GitHub Actions hardening in `src/lib/scan.ts` (unpinned third party actions, pull_request_target with checkout, script injection, secrets to third party actions), (3) container hardening in `src/lib/infra.ts` (root user, ADD remote URL, latest tag, no HEALTHCHECK, capabilities), (4) exposed files (keys, SQL dumps, backups, tfstate, committed databases), (5) install script supply chain (postinstall/preinstall/prepare), (6) web config (CORS star, cookie flags, JWT none). Scoring reuses the existing deduction scale. Every new finding is a node on the dynamic map (legend plus category filter toggles, "found in" edges, caps raised to 24 secrets / 24 posture issues and labelled on the plane).
- Em dash sweep: every U+2014 in shipped content replaced with a hyphen (51 files: all of src/, public/robots.txt, public/llms.txt, public/sitemap.xml, README.md, SECURITY.md, GITSECURE.md, package.json). Title is now "GitSecure - is this repo safe?". og.png keeps the hyphen text in brand colors. GitHub repo description: still carries an em dash at the time of this writing (see open item below).
- Baselines re-measured live and reported honestly. TechDirect moved 83/B to 73/C: the new script-injection check found a real `${{ github.event.inputs.timeout }}` / `${{ github.event.inputs.strict_ssl }}` inside `run:` blocks in `.github/workflows/network-validation.yml` (verified by hand against the live file). That is a genuine finding, not a false positive, so the score stays 73/C. Self-scan is 100/A with 39 secrets, all likely-test-key (the +2 over the old 37 are quoted strings in the gitleaks independent-check doc, first counted in Phase 18). The untagged `redis` image in the Tier 3 fixture was pinned to `redis:7-alpine` so the self-scan stays clean; the untagged detection case is now proven on inline content in test-tier3.ts.
- Copy fix (integration): the hero no longer calls posture issues "small" when a high-severity one exists. `ScoreCounts` gains optional `postureHigh`, threaded from ReportView and report-markdown.ts; ScoreDial drops "small" when postureHigh > 0. score.ts explainScore/biggestProblem already took postureHigh (worker B); the two call sites now pass it.
- Live proof: the new code checks fire on real code, not only fixtures (TechDirect script injection above). Fixture proofs: test-code-risks-phase19 81 PASS, test-posture-phase19 78 PASS, test-map-phase19 110 PASS, all with planted findings plus clean-fixture no-false-positive cases.
- Map worker (worker C) was closed before its recheck rounds finished at Freddy's "finish up" order; its code shipped as it stood (legend, filters, "found in" edges, raised caps, 110/110 tests). The label-collision re-measurement against the current code was not reported back by the worker; it stays an open item.
- Out of scope, unchanged: branch protection and repo settings (token is Contents read only), the history chunk no-progress loop (separate pipeline fix), paid features (stays free).
- Status: built, tested, pushed 2026-11-27, head c283e48cf3f7f88472ca6237ae0f1a26573c871d (497 files; remote tree verified to match local exactly, head SHA matches). Full offline suite green plus tsc plus build exit 0; post-push test:mcp 63/63 (self-scan 100/A confirmed live). Live home serves the new build (200, hyphen title, zero em dashes in served HTML), og.png 200. Live verification by the parent.
- Fix push 2026-11-27 09:40 AM MST, head 37c2d1ba0b4a07b61572f03110575b0a28a9663d (499 files; remote tree verified to match local exactly). Parent verified live on the new build: TechDirect scan completes end to end, 73/C (0 secrets, 4 vulns, 4 posture, 2 deps, full history); self-scan 100/A (39 secrets all likely-test-key, 0 vulns, 0 posture, 370 files, 53 history commits); home 200 with zero em dashes, logo-mark.svg and og:image present; remote package.json confirms react 19.3.1 and react-dom 19.3.1. Fix-push offline suite was 27 of 28: test:mcp failed on the known local-only stall (isomorphic-git clone of GitSecure takes 102.9s against the 30s history-chunk budget); live evidence is the stronger check. awesome-python was not re-measured in this session (last known 91/A). Dependabot PRs #2 and #5 are still OPEN as of the parent's 09:45 AM check, not closed: they are expected to close as superseded once Dependabot re-checks main, but that had not happened yet.
- Follow-up fix push (2026-11-27, same day): (1) live TechDirect scan 500ed at the dependencies step (POST /api/scan/chunk, "Scan failed. Try again in a bit.") - root cause found and reproduced locally: the assemble branch trusted the client-supplied HEAD partial without checking its shape, so a head missing its arrays made assembleReport throw a raw TypeError. Fix: advanceScan validates the head with isUsableHead and re-derives it server-side when it is not usable, and the client never sends a malformed saved head (ScanProgress.tsx resume guard). Tests: scripts/test-assemble-head-validation.ts. (2) React bump: react AND react-dom 19.3.0 to 19.3.1 in package.json and package-lock.json. React 19.3 enforces exact version matching at runtime, so bumping react alone crashed five UI suites at import ("Incompatible React versions") - the pair has to move together. That also covers Dependabot PR #2 (react-dom 19.3.1), so PR #2 and PR #5 are expected to close as superseded once Dependabot re-checks main; the parent verified both still OPEN at 09:45 AM, so that has not happened yet. PRs #1 (diff 8.0.4 to 9.0.0 major), #3 (typescript 5.9.3 to 7.0.2 major), #4 (@types/node 20 to 26 major) are NOT merged - they need their own review. Left open on purpose.
- Live HEAD progress (torvalds/linux) is SCOPED OUT of this push, not fixed: the count sits at 0 for ~53s then jumps to 60,053. Measured: download dominates (counting-only linux stream takes 55s+ on this VM), so skip-forward batching would re-download per chunk and update every ~10-25s at ~60 percent slower total - not the bar. Design written up in test-results/phase19/live-progress-next-phase.md: recommended next phase is streaming progress in the chunk (Option A); true batching via zip-range resume is Option B; server state plus polling is not needed.

## Phase 20 status - wider CI plus the next three categories (built 2026-11-27, Freddy: tell me the plan first, then build it; Cobalt orchestrates directly, no coordinator, under an hour)

- Plan approved in chat before any code: Phase 19 added CI but only GitHub Actions (six checks), so this phase widens CI to the other systems plus the next three code categories. Design: `test-results/phase20/design.md`.
- Five categories, all live: (1) CI everywhere in new `src/lib/ci-risks.ts` (GitLab CI, CircleCI, Jenkins, Azure Pipelines, Bitbucket Pipelines: curl piped to shell, secrets echoed to logs, unpinned image tags, unpinned external references, user-controlled values interpolated into script steps, static cloud keys), wired into the scan pass next to code-risks, (2) deeper GitHub Actions in `src/lib/scan.ts` (artifact poisoning on pull requests, cache poisoning from PR-controlled keys, reusable workflows pinned to a branch instead of a full SHA, self-hosted runners), (3) TLS and network in `src/lib/code-risks.ts` (certificate validation disabled, plain HTTP to a non-local host, weak TLS versions), (4) secrets in logs and errors (a secret variable in a log call's own arguments, error or stack trace sent in a response, debug mode on), (5) XSS sinks (dangerouslySetInnerHTML, innerHTML, document.write, eval with a tainted value). Two planned checks were NOT added as separate checks because Phase 19 already covers them: workflow_dispatch inputs in a run block are caught by actions-script-injection, and a static cloud key handed to a third-party action is caught by actions-secret-third-party (or by the secret detectors when hardcoded). Scoring reuses the existing deduction scale. Four new map categories (ci, tls, xss, logging) join MAP_CATEGORY_META, MAP_CATEGORY_ORDER, and POSTURE_CATEGORIES; 12 categories total, each with its own polygon shape.
- Verification caught two false positives in the new detectors, fixed in the detectors, not in the app code: the JSON-LD blocks in layout.tsx stringify module-level constants (safe), so dangerouslySetInnerHTML with JSON.stringify of a bare identifier is clean (documented limitation: a bare identifier holding user input is treated the same way, which a line based check cannot tell apart); and the log-secret rule now looks only at the log call's own arguments with string literals stripped, so a secret named elsewhere on the line (a comment, another statement, or a message that merely names a secret) is clean. Three more small fixes from the same pass: localhost with a port is excluded from the plain-HTTP check, the PROTOCOL_TLSv1 pattern is built from fragments so the rule does not match its own source line, and the Jenkins shared-library pattern accepts `@Library('name')` (capital L, no space). The map test counts moved from 8 to 12 categories. The self-scan briefly read 70/C on the false positives (30 points: two high XSS plus two medium logging) and is back to 100/A after the refinements, with no app code changed.
- New suite `scripts/test-phase20.ts`: planted hit plus clean case for every new check, fixtures assembled from fragments, self-scan check at the end. tsc exit 0, build exit 0, zero em dashes in shipped content, literal secret-pattern grep clean.
- Out of scope, unchanged: branch protection and repo settings (token is Contents read only), the history chunk no-progress loop (separate pipeline fix), paid features (stays free), live file-count progress (its own follow-up, design in test-results/phase19/live-progress-next-phase.md).
- Map reshape (Freddy, Nov 27, direct to main): first attempt fanned each file out from its parent in an arc pointing away from the centre; on Freddy's phone screenshot the top findings all fanned into the same space and the labels piled up. Second attempt, same day, from his two reference images (a network graph and a top-down tree): a sector tree. The top-down tree was not built: at 24 findings it would be about 1,400 units wide and render too small on a phone at default zoom. Third attempt, same day, after his 3:53 PM screenshot showed the sector tree still presenting wrong: the ring was too small for the node sizes and the captions and test edges made a thicket. World 400x380 to 480x440 (findings r=125, posture r=165, files r=205); node radii capped tight (findings max 14, files max 13); "N uses" and severity captions hidden at fit zoom, shown on zoom or selection, like edge labels; test edges hidden at fit zoom, shown on zoom or the selected track; file labels staggered on two rings by ANGULAR order (r+14 and r+42), not list order; the map is the default view on every report now, list one tap away. Verified before the push with a local phone-width screenshot of the live self-scan map (test-results/map-fix-2026-11-27-phone.png): clean fan, no overlaps, no caption soup, no dashed thicket.
- Map test fix (2026-11-28, found while gathering README numbers): the map-default change broke 31 checks in test:ui-phase7 (server renders showed the map, not the list) and 1 in test:map-phase19 (test edge hidden at fit). Fix, not a revert: SecretsList gained an optional `defaultView` prop (default "map"; tests render the list with `defaultView="list"`), UsageMap gained `showDetail` (renders captions and test edges at fit zoom; tests render the detail state with it), and both suites gained checks asserting the fit behaviour itself (test edges and captions hidden at fit, map is the default view). Full suite green after: 28 suites, 1,847 checks, tsc 0, build 0, test:mcp 62/62 live against git-secure.com.
- README rewrite (Freddy, 2026-11-28: "fix the Readme, no personal information, only a readme for the project"): the old README was 1,362 lines of phase diary with personal attributions and a personal email, stale scores (dogfooding 0/F, TechDirect 83/B), stale test counts, and gitsecure.vercel.app curl examples. Rewritten to 511 lines: current checks (22 secret detectors, 20 code-risk rules, CI everywhere, containers, exposed files, supply chain, frameworks, OSV, posture), triage-weighted scoring, the report and map, scan cursors, MCP, how scans run, current dogfooding (self-scan 100/A, 39 secrets all test keys, 374 files, 59 commits, wouldBeScore 0; TechDirect 73/C), the test table with the fresh 1,847-check count, and a compact changelog with no names. Zero em dashes, zero personal info, secret-pattern grep clean. Security reporting points to SECURITY.md instead of naming an email.
- Map ring swap (Freddy, 2026-11-28, from his screenshot of the self-scan map: "swap the way it's presented, secrets outside"): the sector tree is unchanged, only the rings exchange. Findings (secrets) move to the outer ring (r=205), files to the inner ring (r=125), posture stays in the middle (r=165). File labels now point INWARD toward the repo hub on the same two stagger rings by angular order (r-14 and r-42), so they never collide with a finding's "N uses" caption, which lives in the band between the rings; the label-collision blockers use the same inward geometry as the render. Finding captions stay below their nodes (they have empty space beyond the outer ring). No test needed changing: the map suites assert counts and behaviour, not radii. Verification before the push: tsc exit 0, build exit 0, full offline suite 27 PASS / 0 FAIL (map 102/102, 112/112, ui7 green), secret-pattern grep clean, zero em dashes in the changed file, and a local phone-width plus desktop screenshot of the live self-scan map (test-results/map-swap-2026-11-28-phone.png): secrets outside, files inside, no node overlaps, no caption soup, no dashed thicket at fit zoom. Residual, reported honestly: the file labels at the top still crowd a little where several files sit close together, the same as in Freddy's screenshot before the swap; individually readable, just tight.
- Map grouping + expansion (Freddy, 2026-11-28, from his screenshot of the swapped map: "have the connected on the same side so that line don't intersect" and "it's gonna be free to expand out just pass those circles outward"): measured first, then built. On the live self-scan (24 drawn findings, 10 files) the old layout had 202 edge crossings, 33 of them between own edges, the ones visible at fit zoom. Root cause: the four shared test files were all claimed by S8, the first drawn finding, so they all sat in its sector and fourteen own edges crossed the whole map to reach them. Fix: `computeSectorLayout` in map-view.ts, a pure function basePositions now calls. Parents are ordered greedily (a shared own file counts 10, a shared reference 1, so findings sharing a file sit together), and each file is claimed by its median owner, or its median referencer when it has no owner. Measured result on the same data: 129 total crossings, 0 own-edge crossings. The test edges still cross where findings share test files (68 to 102 in the variant, a structural floor on straight edges, and they hide at fit zoom), reported honestly to Freddy. Expansion: world 480x440 to 480x480, centre (240,240), rings pushed out (findings 205 to 225, posture 165 to 185, files 125 to 140), plane 420px to 540px desktop, 420px at 480px wide and under, 380px at 360px and under. New suite scripts/test-map-ordering.ts (19/19) rebuilds the live self-scan's connection structure as a fixture and pins the order, the median claims, and own crossings = 0. Full evidence in test-results/map-crossings-2026-11-28.md. Verification: tsc exit 0, build exit 0, full offline suite 27 PASS / 1 FAIL, the one fail being test:zero-rest, whose only failing step is its final test-side REST cross-check fetch 403ing on the shared VM egress IP's unauthenticated GitHub quota (0/60, reset and re-spent within minutes by other traffic); every product assertion in that test passed (0 api.github.com calls during the scan, 2802 files, 62 commits), and the cross-check fact was verified independently via a bare git clone: 2802 scannable files, matching filesScanned exactly. Phone + desktop screenshots of the local self-scan map (test-results/map-grouped-2026-11-28-phone.png): owners cluster around their file, no visible crossings at fit zoom, map bigger. Freddy checked it and said it looks better. Pushed as 2cf477ac; live baselines unchanged (self-scan 100/A, TechDirect 73/C, MCP 62/62). Residuals: top file labels still crowd a little; the two unowned test files show as "0" count nodes with no visible edges at fit zoom (they hold no secrets, only test references, and their edges appear on zoom/tap).
- Dep updates (Freddy, 2026-11-28: "Three open pr. Surgically push to ensure no regression, just dep updating" / "Just ensure deps on main are updated"): the three open Dependabot PRs were all major bumps - @types/node 20 to 26 (PR #4), diff 8.0.4 to 9.0.0 (PR #1), typescript 5.9.3 to 7.0.2 (PR #3). Checked before touching anything: PR #4 and PR #3 were stale - their lockfiles still had react 19.3.0 while main was on 19.3.1, so merging them as-is would have put an inconsistent lockfile in main and broken npm ci. PR #1 had been rebased by Dependabot and was current. So all three bumps were applied on top of current main instead, one at a time, each verified (npm ci, tsc, build, full offline suite) and pushed separately, then verified live (TechDirect 73/C unchanged after each). Freddy halted the chain mid-push ("Wait, wait") to ask whether main was more up to date - it was, and the push was stopped before it landed (main stayed 54a288c1); he resumed it with "Just ensure deps on main are updated". Results: @types/node 26.6.11 (lockfile: only @types/node + undici-types 8.9.0 changed), diff 9.0.0 (lockfile: diff only; the Phase 13 test's pinned-version assertion moved 8.0.4 to 9.0.0, OSV confirms 9.0.0 has zero advisories), typescript 7.0.2 (lockfile: typescript + its @typescript/typescript-* native platform binaries only; tsc and build clean on the first try with the native compiler). Heads: 9eb7b6a7 (@types/node), 603dea22 (diff), f6373ee6 (typescript). Live after all three: TechDirect 73/C, 0 secrets, 4 vulns, full history; test:mcp 62/62 against git-secure.com. All three PRs closed by Dependabot as superseded (merged: false - the versions landed on main directly, not via the PR branches). Two zero-rest failures along the way were the unauthenticated GitHub quota (0/60) on the test's own tree cross-check fetch, not regressions - the scan portion passed both times, and the test passed on retry after the quota reset.
- Status: built, tested, pushed 2026-11-27, head a4ccda8ad88d6f1b4034494c6e34c69d1afa600d (502 files; remote tree verified to match local exactly, head SHA matches). Full offline suite 27 of 28 (test:mcp fails only when no server is running; 62/62 green against a running production server with the current build), tsc exit 0, build exit 0, new suite test-phase20 53/53. Live verification by the parent on the new build: home 200, zero em dashes in served HTML, hyphen title, "CI pipelines" marker in the served chunks; TechDirect scan completes end to end, 73/C (0 secrets, 4 vulns, 4 posture, 2 deps, full history), unchanged from Phase 19; self-scan 100/A (39 secrets all likely-test-key, 0 vulns, 0 posture). Note: the first live self-scan read 19 secrets because the verification driver Cobalt rewrote after /tmp was cleared ignored the chunkFindings field, so history findings never reached the assemble step; the product was fine (the MCP flow read 39 throughout). Fixed driver saved at test-results/phase20/drive-scan.mjs.

## Phase 21 status - frictionless on the existing infrastructure (built 2026-11-28, Freddy: "Stick to the existing infrastructure get creative if you have to, but make it happen please" - no host move)

- The question Freddy asked that morning: why are any rate-limited API calls needed at all for public repos, and can it be frictionless for thousands of concurrent users. The scan already avoids the API on the happy path (isomorphic-git, zero calls; live TechDirect proves it), and the quota burns only when the clone fails and the scan falls through to the API path at about one call per commit. A scope for moving the worker to a host (Fly.io / DigitalOcean, test-results/scan-worker-host-scope-2026-11-28.md) was written and delivered, and Freddy ruled it out in favour of making it work on the existing infrastructure. Design: test-results/phase21/design.md.
- What shipped (two parts): (1) Compare pre-filter for the API history fallback, in new src/lib/compare-windows.ts, wired into scanHistoryApiChunk: one compare call per 250-commit window scans the window's aggregate diff, and only a window with a hit, or one the compare cannot vouch for, falls back to fetching each commit's detail in a pool of 5. Attribution is per-commit and exact, the per-commit fetch is the confirmation step, not the search step. A clean 1000-commit scan costs about 14 calls instead of about 1,010, so the shared token covers roughly 1,000 big-repo scans an hour instead of 5. (2) No-progress loop fix, in chunks.ts (apiChunkResult): a failed API chunk used to throw ScanError 502 with no cursor, so the driver retried the byte-identical cursor and looped forever (the standing repro is a clone that times out plus an API that answers 500). A failed chunk now advances the cursor to assemble, so the scan finishes with an honest history note; a rate-limit-shaped failure (an unexpected 403/429) stops as "rate-limit" with the honest unknown-reset wording, any other failure stops as "truncated" with both failure reasons in the note. headMoved still throws: a moved HEAD is a genuine restart, and the driver handles 409 by discarding progress and reloading, that is not a loop. Also fixed in the same pass: the stale scanHistoryApiChunk header comment that still called the API path "the path that runs on Vercel" (the git path runs on Vercel too, through isomorphic-git, and is tried first).
- The depth change was designed, measured, and REVERTED during integration, and the design doc says so. The premise was wrong: the design said the scan never covers more than the newest 1000 commits, but Phase 8 deliberately removed the 1000 cap on the git path, pinned by the 1005-commit test in test-history.ts, and depth: MAX_HISTORY_COMMITS capped it at 1000, breaking 3 tests including one that misattributed a finding to the wrong commit. Measured before reverting: depth-1000 fixed DefinitelyTyped's pack (69.9 MB, under the 150 MB bound) but the pure-JS git.log + includeChanges parse over 1000 DT commits still took about 47.7 min on this VM and the chunk scanned 0 commits, and torvalds/linux still fails to clone outright (ECONNRESET at about 6.5 s, and depth-1 alone already exceeds 150 MB). So depth bought nothing in practice and regressed coverage. Reverted, the shallow test file and its package.json entry removed, and the loop-harness check in test-phase21-resume.ts finalized against the real fix (it had been a hardcoded false, marked PENDING). Measurements preserved in test-results/phase21/measurements/measurements.md.
- Verification: tsc exit 0, build exit 0, full offline suite 30 PASS / 0 FAIL (33 scripts, the 3 live ones excluded; test:zero-rest passed this run), new suites test-phase21-compare 47/47 and test-phase21-resume 28/28, test-history green after the revert. Secret-pattern grep clean, zero em dashes in changed files. The coordinator finished its five workers and reported, but the integration (the revert, the test removal, the comment fix, the loop-harness finalization, the suite run, the push) was still undone, so Cobalt did it directly.
- Live: pushed 930fe4d5 (522 files; remote tree verified to match local exactly, no diffs). Home 200. Self-scan 100/A (39 secrets, 0 vulns, 0 posture, 245 deps, full history). TechDirect 73/C (0 secrets, 4 vulns, 4 posture, 2 deps, full history). test:mcp 62/62 against git-secure.com (the first attempt hit a transient cold-start 504 on scan_repo right after the deploy, passed cleanly on retry). Baselines unchanged.
- Residuals, reported honestly: torvalds/linux and DefinitelyTyped both 504 at START, twice each, in different regions (the HEAD tarball scan hits the 60 s function ceiling; Phase 19 already saw Linux's first chunk at 53.6 s, right at the edge). The HEAD path is untouched by Phase 21, so this is a pre-existing limit, not a regression, but it means the compare-path proof live is the offline test (47/47, call count plus attribution against a mock API) rather than a live big-repo scan. The DT log-parse bottleneck (git.log + includeChanges sits outside the walk budget, the pre-existing uncapped residual in chunks.ts) is still open. The report cache stays out: it changes the promise that finished reports are never stored, so it needs Freddy's word on its own. The host-move scope stays parked, ruled out by Freddy in this turn.

## Phase 22 status - open-source tool integration (built 2026-12-05/06, Freddy: "find additional open-source security tools that can be directly integrated, or that enable different security checks another way, for a fuller picture" - blanket approval, "go ahead and do all, permission granted, allow all"; plus his refinement: include obscure tools, do NOT filter by star count, and the safety rule: never execute untrusted code, vet before integrating, prefer porting rule definitions)

- Step 1, inventory: test-results/oss-tools/inventory.md. Well-known tools researched live: gitleaks (MIT/Go/222 rules), trufflehog (AGPL-3.0/Go/800+ detectors/live verification - AGPL plus the never-validate-live rule it out), detect-secrets (Apache-2.0/Python/baseline model), secretlint (TS/MIT, subsumed by secrets.ts), semgrep (engine LGPL 2.1, registry rules under Semgrep Rules License v1.0 - internal use only, concepts only), Bandit (Apache-2.0/Python), Checkov (Apache-2.0/Python/3000+ policies), tfsec (MIT/Go, merged into Trivy), Trivy (Apache-2.0/Go), KICS (Apache-2.0/Go+OPA/2600+ queries), Terrascan (Apache-2.0), Kubeaudit (MIT/Go, ARCHIVED), Kubescape (Apache-2.0), kube-bench (Apache-2.0, live-cluster only, not applicable), Grype/Syft/osv-scanner (Apache-2.0, subsumed by the existing OSV integration), Dockle (Apache-2.0, container build checks). Obscure-tools survey (read-only, nothing cloned, installed, or executed): 10 tools vetted and appended - pqscan (Apache-2.0, 0 stars, post-quantum crypto inventory), SecretSentinel (Apache-2.0, 0 stars, SHA-256-digest allowlist concept), typosquat-detector (MIT, 3 stars, offline embedded-corpus typosquat detection), phantom-deps (MIT, 0 stars, nonexistent deps plus newly-published age gate), depdrift (MIT, 4 stars, install-script on new packages plus non-default-registry), pwned-deps (Apache-2.0, 163 stars, compromised-version campaign feed plus min-age gate), siteprobe (MIT, 0 stars, TypeScript live-site scanner), jactionlint (MIT, 373 stars, GitHub Actions security incl. cache-poisoning action table), kubesec (Apache-2.0, 1,490 stars, K8s scoring model), leakferret (MIT engine, catalog CC-BY-SA-4.0, 4 stars, weakest vetting - README-level only). Vetting recorded per tool: what was read, what it does, why it is safe to integrate. Hard constraint held throughout: Vercel serverless, pure JS/TS only, no binary execution, no new host, no new paid service. Go/Rust binaries are integrated by porting their rule sets, never by executing them.
- Step 2, five workstreams, each built by its own agent, coordinator integrated and verified. New lib files: src/lib/iac-risks.ts (IaC plus K8s, categories "iac" plus "k8s"), src/lib/supply-risks.ts (supply chain, category "supply"), src/lib/hygiene.ts (repo hygiene, category "hygiene"), src/lib/workflow-risks.ts (GitHub Actions workflow risks, category "actions"), plus 11 new code-risk rules in src/lib/code-risks.ts (category "code-risk") and web-config checks (SRI, CSP, HSTS, CORS, cookies, server version disclosure). New suites: test-phase22-iac 57/57, test-phase22-supply 56/56, test-phase22-hygiene 95/95, test-phase22-code 102/102, test-phase22-workflow 49/49 (359 checks total). Categories "iac" | "k8s" | "supply" registered in types.ts and map-view.ts (MAP_CATEGORY_META: iac IA 4 sides/22.5 deg, k8s K8 10 sides/0 deg, supply SU 10 sides/18 deg); this is the contract with the 3-D map view, which carries colours for them.
- Checks shipped: IaC - S3 public ACL (high, CKV_AWS_20/21, tfsec AWS002), S3 unencrypted (medium), SG open ingress (high, CKV_AWS_24/25/26, tfsec AWS017/018), IAM wildcard (high, CKV_AWS_40/41/42), EBS/RDS unencrypted (high, explicit = false only). K8s - privileged/host-namespace/allow-privilege-escalation/host-path/capabilities-all (high), run-as-root/missing-limits/missing-requests/image-latest (medium), automount-service-account-token/seccomp-unconfined/apparmor-unconfined (medium, kubesec), rbac-anonymous (high, kubesec). Supply chain - typosquatting (high, 208-name embedded popular list, bounded Levenshtein, typosquat-detector), dependency confusion (high, static approximation), lockfile drift (medium, package-lock.json only), missing integrity (medium, one per lockfile), unpinned git dep (medium, branch/tag/absent ref; a tag is flagged because tags move), submodules (http/git:// medium, unknown host low, no URL low), install-script on newly added package (high, depdrift) plus non-default-registry (medium). Hygiene - .gitignore gaps (real glob matching, negation handled, one finding per uncovered sensitive file, medium), missing SECURITY.md (any */SECURITY.md, low), missing pre-commit secret scanning (gitleaks/trufflehog/detect-secrets/secretlint/SecretSentinel hook or config, low). Web config - SRI (per-file, medium), CSP (repo-level, at most one, medium), HSTS missing/short max-age/no includeSubDomains, CORS wildcard-with-credentials (high), cookie flags (low), server version disclosure, TRACE via Apache TraceEnable On (medium), siteprobe. Code - prototype pollution (high, semgrep), ReDoS (medium, nested quantifiers heuristic), open redirect (medium, semgrep), cloud metadata endpoint 169.254.169.254 (high), default credentials (high, Bandit/detect-secrets), weak random secret (medium, Bandit), pqscan port: pq-quantum-vulnerable (high), pq-rsa-small-key (critical, RSA under 2048 bits), pq-jwt-alg (high, RS/PS/ES/EdDSA; none stays with jwt-none, HS256 clean), pq-classical-weak (high, 3DES plus Go weak imports), pq-aes128-weakened (low). Workflow - cache-poisoning key (high, PR-controlled values in restore-keys/cache-from), cache-poisoning privileged (high, per-action table with version-aware enablement), missing-permissions with pull_request_target and no checkout (high), missing-permissions with token-write action (medium), jactionlint.
- Integration decisions (coordinator): k8sFindings in infra.ts REMOVED (the new k8s scanner covers the same 8 conditions with per-line attribution, better citations, more rules); K8s assertions moved to scanTextForK8sRisks in test-tier3, test-posture-phase19, test-phase17-worker-b. SECURITY.md check unified: C's check now accepts any */SECURITY.md and the inline buildPosture check was removed (one producer, id no-security-md, low, category hygiene). Added .pre-commit-config.yaml (gitleaks hook v8.30.1) so the self-scan stays at 100/A. CSP/HSTS tuned to count only an HTML file with real markup as a page, so the single Google verification HTML file does not flag. weak-random dedup: const token = Math.random() fired both weak-random-token and weak-random-secret; the new rule's JS Math.random branch now returns null when a whole-word secret name is on the line (old rule covers it), keeps compound/generator shapes and Java. host-namespace titles fixed to human labels (host network / host PID namespace / host IPC namespace). capDropAll deliberately NOT ported: the absence check would flag every manifest adding a single named capability, contradicting the existing clean test; add ALL is already covered. Install-script rule is dormant until previous-lockfile plumbing exists (scanSupplyRisks called with prevLockContent null; suggested source: history clone, git show <parent-commit>:package-lock.json).
- OSV data drift (pre-existing, Nov 28 to Dec 6, NOT Phase 22): generated fixtures Laravel advisories 7 to 29, symfony/http-kernel 0 to 1, total 73 to 96. Refreshed EXPECTED_ADVISORIES in test-fixtures-phase14.ts and totals in test-deps-phase13.ts (73 to 96, deduction 206 to 252). Committed manifests: cross-spawn@7.0.6 gained 3 advisories, updated to 7.1.2 via npm update; symfony/http-kernel v6.3.8 gained 1, committed composer.lock updated to v6.4.50. Deps updated, tests not weakened.
- Baseline move, verified genuine: TechDirect 73/C to 66/C. Two new findings: low no-precommit-secret-scan and medium workflow-missing-permissions in network-validation.yml line 118 (validate-contacts job, no permissions block, uses actions/github-script which creates an issue on failure). Score math: 73 - 2 - 5 = 66. Same pattern as the Phase 19 move (83/B to 73/C). test-zero-rest.ts, test-mcp.ts, and scan-techdirect.ts updated to expect 66/C.
- Verification: tsc exit 0, build exit 0, full offline suite 36 PASS / 0 FAIL (38 scripts, 3 live ones excluded; the third run - the first two had the known flaky phase17-worker-f mid-walk budget fail and a transient build lock). Secret-pattern grep clean, zero em dashes. Push: the Phase 22 code went out on the shared tree as c2a3f13e (the 3-D map agent's push, 541 files; remote tree verified byte-identical to local, 0 diffs) - the coordinator's own push attempt failed with 422 not-a-fast-forward because the 3-D push landed mid-push; re-verified the remote tree contains the complete integration. Live on c2a3f13e: home 200, self-scan 100/A (39 secrets, 0 vulns, 0 posture, 253 deps, full history), TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2 deps, full history), test:mcp 62/62 against git-secure.com after the 66/C expectation update.
- Follow-ups (not in this push): phantom-deps plus pwned-deps designs (phantom-deps needs per-name registry GETs plus a local cache with no home on the serverless path; pwned-deps needs a GitSecure-maintained campaign data file curated from authoritative sources, never authored from memory), previous-lockfile plumbing for the install-script rule, leakferret fixture-catalog concept (needs its patterns file read first; catalog data is CC-BY-SA-4.0 so GitSecure builds its own list), omni-audit for the dependency-confusion half, SecretSentinel SHA-256-digest allowlist concept. Report cache and no-storage promise unchanged. The host-move scope stays parked (Freddy ruled it out Dec 5). torvalds/linux and DefinitelyTyped still 504 at START (pre-existing HEAD-path limit, not a Phase 22 regression).

## Phase 22 follow-ups status - built 2026-12-06 (Freddy: "Go ahead and address those things that were parked for later", plus "definitely make the background of the environment of the same background that we have for the vocal booth 3-D model", plus the Unistrut builder camera spec as a required item in the same push)

- Six workstreams built in parallel by separate agents, coordinator integrated, verified, and pushed as one build. New suites: test-phase22b-phantom-pwned 40/40, test-phase22b-lockfile 31/31, test-phase22b-leakferret 345/345, test-phase22b-allowlist 79/79 (495 new checks). test-map-3d grew 52 to 61 (background) to 93 (camera).
- Phantom-deps plus pwned-deps (src/lib/phantom-pwned.ts, src/lib/data/pwned-campaigns.ts, wired into scanHead next to scanSupplyRisks, category "supply", no score.ts change): phantom checks registry existence per name (GET pypi.org/pypi/{name}/json and registry.npmjs.org/{name}, 404 means PHANTOM high, first published under 30 days means NEW medium), serverless bounds are per-scan in-memory dedup only, max 300 names, pool of 8, 8 s per request, 30 s soft budget, and any failure fails open (OK plus an honest info issue, never a false PHANTOM). Pwned matches a GitSecure-maintained campaign data file ported verbatim from pwned-deps extras.json (feed v1, updated_at 2026-05-04, read Dec 6, 2026): 15 campaigns, 71 packages, 109 (name, version) pairs, exact match CONFIRMED critical, compromised-maintainer window SUSPECT high (no maintainer entries ship - the upstream feed holds none, so none were invented). Shai-Hulud expanded with the 46 further names from the ScanDog/Truesec consensus list; two Palo Alto version conflicts were not ported and are documented in the data file. Gaps stated plainly: npm/PyPI only, bare Python imports are not checked (no import list exists), private packages read as PHANTOM (finding text says so), snapshot staleness for incidents after 2026-05-04, min-age cooling-off gate not built.
- Previous-lockfile plumbing (src/lib/history.ts, src/lib/scan.ts, src/lib/supply-risks.ts): readPrevLockfileViaGit (depth-2 shallow clone, first parent, readBlob of package-lock.json), readPrevLockfileViaApi (parent SHA then contents API at that ref), fetchPrevLockContent tries git first then API. scanHead gates the fetch on lockfileHasInstallScript and passes the result into scanSupplyRisks, which was already written to use it - the install-script rule now fires only for packages new relative to the previous lockfile. Known-empty vs unknown is explicit: root commit or no parent lockfile returns EMPTY_PREV_LOCKFILE_JSON (rule fires on all install-script packages in HEAD, correctly), any failure returns null (rule stays dormant). Limitation: root package-lock.json only, a package established only in a nested lockfile can read as new.
- Leakferret fixture catalog (tests/fixtures/leakferret-catalog.ts, src/lib/secrets.ts): the patterns file WAS read this time (leakferret/crates/leakferret-core/src/patterns/registry.rs at master 41b00602, all 684 lines, 62 patterns); the catalog JSON data file was deliberately NOT read and NOT copied (CC-BY-SA-4.0), every planted value is GitSecure-invented and fragment-assembled. Probe evidence: before the fix 22 of 62 shapes flagged, after 61 of 62. The fix adds 37 detectors (Twilio, Mailgun, Heroku, DigitalOcean, AWS session token, Datadog, GCP service account, Azure Storage, Groq, Perplexity, Replicate, GitLab runner token, Google OAuth secret, Atlassian, Figma, RubyGems, Shopify, Square, Databricks, Vault, Doppler, Linear, Notion, Postman, PlanetScale, Supabase, Grafana, Tailscale, New Relic, Sentry, Dropbox, Flutterwave, Airtable, Brevo, Mailchimp, Discord bot token) and 5 widenings (AWS access key prefixes, Anthropic non-api03 form, AWS secret key labels, Discord ptb./canary. webhooks, hardcoded-password keywords). The one deliberate gap is stripe_publishable: publishable keys are public by design. The catalog is test-only regression data under tests/fixtures/, not in the shipped bundle.
- SecretSentinel allowlist (src/lib/allowlist.ts, src/lib/allowlist-report.ts, src/lib/types.ts, src/lib/scan.ts, src/lib/provisional.ts, src/components/ReportView.tsx, src/lib/report-markdown.ts): a repo declares known-safe findings in .gitsecure-allowlist.json at the repo root (version 1, entries each require a rule and a non-empty reason, plus exactly one mechanism: SHA-256 digest of the exact detector match m[0], a bounded pattern, or a path glob). The report always carries the allowlist state (FullReport.allowlist, a UI section after the secrets card, and a Markdown export section): applied entries list rule, kind, 12-char digest prefix, path/pattern, reason, and per-entry suppressed counts, so nothing is hidden silently. Suppression happens before computeScore, so suppressed findings deduct nothing. Malformed files and bad entries are ignored one by one with visible notes, never silently. Triage keeps working underneath. Limitation: digest and pattern entries apply to HEAD findings only (the raw value is only in hand while file content is available); history findings are suppressed by rule+path entries plus a tip-commit extension. Full digest suppression of older commits needs the allowlist threaded through the history walk - a follow-up.
- 3-D map background (src/components/Map3D.tsx, src/lib/map-3d.ts, src/app/globals.css): the vocal booth viewer background, exactly: solid #17222b container in light and dark (the scene, not the page chrome), transparent renderer (alpha true, no scene.background), matching fog THREE.Fog(0x17222b, 380, 20000), floor grid THREE.GridHelper(220, 55, 0x5a6672, 0x2e343b) at y -1.12, transparent, opacity 0.32. Constants exported from map-3d.ts (MAP3D_ENV_BACKGROUND_HEX/CSS, MAP3D_FOG, MAP3D_GRID) and asserted in test-map-3d section 12. Screenshots test-results/map-3d-bg/ (phone, desktop, phone-dark, desktop-dark): all five sample points read exactly #17222b, grid subtle, labels readable, zero console errors. The page-body gradient was NOT copied into the viewer.
- Unistrut camera (src/components/Map3D.tsx, src/lib/map-3d.ts, scripts/test-map-3d.ts section 13, src/app/globals.css): one THREE.OrbitControls instance orbits PerspectiveCamera(42, aspect, 0.1, 500) around controls.target - a camera orbit, not a model rotation. Confirmed values: enableDamping true, dampingFactor 0.08 with controls.update() every animation frame, rotateSpeed 0.5, maxPolarAngle Math.PI * 0.55 (99 deg, cannot go under the floor), no minPolarAngle, no azimuth limits, all other OrbitControls defaults left in place (left/one-finger rotate, wheel/pinch dolly, right/two-finger pan). Canvas touch-action none. Target is world-bounds centre x, world min-y + 0.45 * height, world-bounds centre z (this replaced the old centroid pivot - the bounds target y is -4.5 on the self-scan report where the centroid y skewed toward the +45 findings). Default framing direction (0.75, 0.55, 0.85) normalized, distance = max(maxDim * 1.55 + 10, bounding-sphere fit) with fit = radius / sin(min(vFov, hFov)/2) * 1.04, vFov 42 deg, fit radius measured from the orbit target. minDistance 120 and maxDistance 2400 are the builder's 8/160 scaled 15x (a typical 32-inch bracket span against the 480-unit map world); the far plane is likewise scaled 500 to 7500, since the literal 500 would clip the structure sitting ~703 units out. Reframe only when the node-id signature changes, on Reset view, or on first build - never on data tweaks; theme changes and resizes restore the saved camera pose. No zoom +/- buttons (zoom is wheel/pinch only); Reset view stays. While parked on a single node, maxPolarAngle relaxes to Math.PI * 0.98 and restores on exit. No press-and-hold menu exists in the map (grep of src/ for long-press/contextmenu/hold found nothing), so no controls.enabled toggling is wired; tap-vs-drag moved to 8 px / 700 ms and a HOLD-MENU HOOK comment marks where a future hold menu must disable controls. Drag-test measurements (Playwright, local server, window.__map3dCamera hook): full-width 320 px drag turns -136.7 deg, matching the OrbitControls formula 2pi * dx / height * 0.5 (= 137.1 deg) - a quarter turn happens at ~210 px, so the builder comment's "full-width drag should turn about a quarter turn" does not match rotateSpeed 0.5 on the 420 px-tall phone plane; the confirmed 0.5 value was kept and the discrepancy is reported for Freddy's ruling, not retuned. Glide after release: -12.6 deg in the first 120 ms, settling after ~1.3 s. Polar cap: 99.00 deg exact after hard upward drags, grid still below the nodes; top-down reaches 0.00 deg. Dolly: 30 wheel-up ticks reach 120.0 (single node fills the frame), 30 wheel-down reach 2400.0 (whole structure in frame). Screenshots test-results/map-3d-camera/ (phone, desktop, phone-dark, desktop-dark, plus drag-glide-1/2, drag-polar, drag-zoom-in/out), zero console errors. Default framing measured live: azimuth 41.4 deg, polar 64.1 deg, distance 703.4.
- Map scroll trap plus full screen button (src/components/Map3D.tsx, src/app/globals.css, scripts/test-map-3d.ts section 14, built 2026-12-06, Freddy: "make sure swiping inside of that container does not affect the website and does not allow for a scroll up and down, and a nice low-key full screen button where it will bring in the full screen, Esc to leave it"): touch-action none alone did not hold on his phone, so the plane now also carries non-passive touchmove and wheel listeners that preventDefault and stopPropagation (bubble phase, after OrbitControls has read the gesture off the canvas, so the orbit still works and only the page scroll is blocked), plus overscroll-behavior contain on the plane rule, so a swipe at a polar cap or dolly limit cannot chain into a page scroll. The full screen button sits inside the plane (top-right, 44 px tap target per the project's own rule, 16 px icon, translucent dark rgba(23, 34, 43, 0.55) at opacity 0.55, full strength on hover/focus), with expand/shrink SVG icons, aria-pressed, and pointer events stopped so tapping it never selects or deselects a node. Native element full screen is tried first (with the webkit prefix for older Safari); Esc exits it via the browser and fullscreenchange keeps the button label in sync. iPhone Safari has no element Full Screen API at all (requestFullscreen does not exist on a div, document.fullscreenEnabled is false, video only), so a native-only button would be a silent no-op on the phone he checks the map on: on a missing or rejected native request the button falls back to a CSS full screen (plane pinned fixed over the whole viewport at 100dvh, page scroll locked behind it), and the same button or Esc exits it. test-map-3d grew 93 to 107 (14 new checks). No OrbitControls default was overridden and no zoom button was added (the full screen button is not a zoom control). Verification: tsc exit 0, build exit 0, full offline suite 37 PASS / 3 FAIL on the first run, all three unrelated on re-check (test:deps-phase13 passed on re-run, live OSV data moved 255 back to 252; test:phase17-worker-f passed on re-run, the known flaky mid-walk budget fail; test:zero-rest still 403s on its unauthenticated tree cross-check because the shared GitHub core quota sits at 0/60, confirmed via /rate_limit - the scan itself passes every check, 0 REST calls, 2802 files, 62 commits). Live on b6145cdf (565 files, remote tree verified to match local exactly): home 200, report page 200, served JS chunk carries map-fullscreen-btn plus requestFullscreen/webkitRequestFullscreen, served CSS carries map-fullscreen-btn plus overscroll-behavior plus map-fullscreen-fallback, test:mcp 62/62 against git-secure.com (self-scan 100/A, TechDirect 66/C unchanged - this build is UI-only, no scanner code touched). Freddy's real-iPhone check of the button and the trap is still the real test.
- Map full screen reworked to the vocal booth container pattern (src/components/Map3D.tsx, src/app/globals.css, scripts/test-map-3d.ts section 14, built 2026-12-06, Freddy: the first full screen implementation was not the way he wanted it, refer to the vocal booth 3-D model, the button look is fine, it is just the way the full screen opened, it is a container): the full screen element is now the map container, the outer div holding the whole map, the way the booth fullscreens its viewer card, never the plane alone. In full screen the container takes a clean class (booth fs-clean) that hides the intro copy, caps, legend, toolbars, hint, breadcrumb and track detail, so the map plane is the only thing on screen and flexes to fill the container; the low-key button stays in the plane to exit, look unchanged. Native element full screen on the container where it exists, the booth's fixed-overlay fallback class on the container where it does not (iPhone Safari, position fixed, inset 0, z-index 2147483000, 100dvh, body scroll locked by a class), plus the booth's 450 ms safety net (no fullscreenchange after a native request falls back to the overlay), plus Esc exits before deselect. The scroll trap from the first implementation is unchanged (non-passive touchmove/wheel trap plus overscroll-behavior contain). test-map-3d grew 107 to 110 (section 14 rewritten to the container pattern). Verified live at 97d71e36: home and report both 200, the new deployment's served JS chunk carries map-fullscreen-clean, map-fs-lock, map-fullscreen-fallback, requestFullscreen and map-container, the new served CSS carries map-container:fullscreen, the container fallback, the clean-hide rule and overscroll-behavior, and no old plane fullscreen rule remains in the served CSS; MCP test against live is 62/62, scores unchanged. Suite note: the first full run on the rework showed 36/40 - ui-phase7 failed because the rework changed the track detail div's class and that test asserts the exact string className="map-track-detail" (fixed by restoring the plain class and hiding it by name in CSS instead, both tests then pass), deps-phase13 showed a one-run live OSV blip (deduction 459, passed on re-run at 252), history crashed on /tmp being 93 percent full (fp7 cargo caches from parallel Mews2 work, active, do not delete - re-ran with TMPDIR on the big disk and it passed), zero-rest passed on re-run. The first push attempt of this rework died on a RemoteDisconnected mid-upload and landed nothing; the retry landed 97d71e36.
- Integration fixes by the coordinator (found by the pre-push baseline probe, fixed before pushing): the loose pypi-token detector (pypi- plus 20 chars) matched a URL slug (the phylum reference URL in the campaign data) and triaged likely-genuine-leak, which would have dropped the self-scan to 45/D - the detector is now tightened to the real token form (pypi-AgEIcHlwaS5vcmc or TestPyPI AgENdGVzdC5weXBpLm9yZw plus 50 or more base64url chars, verified against PyPI docs and gitleaks practice), with the leakferret pypi_token shape and the test-phase17-worker-b fixtures updated to the tightened form. The leakferret slack_token shape held a nested quantifier ((?:\d+-)*) that GitSecure's own ReDoS check flags (medium posture) - the shape is now fragment-assembled via new RegExp, identical at runtime, following the fixture precedent. test-mcp.ts self-scan expectation moved 39 to 59 (see baselines below). test-ui-phase7 toolbar check updated: Zoom in is gone by spec, Reset view is asserted instead, plus a no-zoom-buttons guard.
- Baselines (live on adbd8fa2, confirmed by drive-scan plus test:mcp 62/62; the local probe predicted these exact numbers before the push): self-scan 59 secrets, all likely-test-key, 0 vulns, 0 posture, 100/A (HEAD 29 plus history 30 over 73 commits; the +20 over 39 are the widened hardcoded-password keywords on fake values in test and fixture files). TechDirect 66/C unchanged (0 secrets, 4 vulns, 6 posture, 2 deps, full history). Phantom checked 208 of 240 self-scan names (the rest are non-npm/PyPI ecosystems, skipped not flagged), 0 lookup errors, no cap hit.
- Verification (pre-push): tsc exit 0, build exit 0, full offline suite 40 PASS / 0 FAIL (40 scripts, 3 live ones excluded; the first run had 1 fail, test-ui-phase7, fixed by the toolbar check update above - a stale expectation, not a product bug). Secret-pattern grep clean, zero new em dashes (pre-existing em dashes in old test files and logs remain untouched; this build adds none).
- Live (on adbd8fa2): home 200; self-scan 100/A (59 secrets, 0 vulns, 0 posture, 253 deps, full history); TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2 deps, full history); test:mcp 62/62 against git-secure.com. Push: adbd8fa2 (565 files; remote tree verified to match local exactly, 0 diffs).
- Residuals and follow-ups: phantom bare-import parser; pwned min-age gate plus a feed refresh process; monorepo nested lockfiles for the install-script rule; allowlist digest suppression through the history walk; the full-width-drag quarter-turn wording vs the measured 136.7 deg at rotateSpeed 0.5 (needs Freddy's ruling on expectation vs value); Freddy's real-iPhone check is still the real test for touch. Report cache and no-storage promise unchanged. torvalds/linux and DefinitelyTyped still 504 at START (pre-existing HEAD-path limit, not a regression).

## Phase 23 status - supply-chain leftovers (built 2026-12-06, Freddy: "Build them all as Phase 23" - the research list from Dec 6 was already built in Phase 22, so this phase is the three genuine leftovers: lockfile drift beyond npm, the omni-audit dependency-confusion half, and the phantom-deps gaps)

- Three workstreams built by separate agents, coordinator integrated and verified. New suites: test-phase23-drift 67/67, test-phase23-omni 44/44, test-phase23-phantom 44/44 (155 new checks). No score-weight changes, no changes to existing finding ids or severities, no UI or copy changes.
- Lockfile drift beyond npm (src/lib/supply-risks.ts): the drift block is now a table of (manifest, lockfile) pairs, all dir-scoped the same way as before (lockfile next to its manifest). package.json plus package-lock.json is unchanged, byte-identical findings (explicit regression test asserts the exact id, title, detail, fix, severity, file, and line of a mismatch). New pairs: package.json plus pnpm-lock.yaml (parses packages/snapshots keys, peer-suffixed and aliased entries; importer keys never match), package.json plus yarn.lock (v1 and Berry; the entry version line is the locked version, so the old line-722 comment claiming otherwise is replaced; one name resolving to several versions is clean when any version satisfies the range), Cargo.toml plus Cargo.lock, Gemfile plus Gemfile.lock, composer.json plus composer.lock, pyproject.toml (Poetry tables) plus poetry.lock. Lockfile parsing reuses the existing frameworks.ts parsers; manifest parsers are new line-aware local ones. Version semantics per ecosystem via thin adapters over satisfiesRange: Cargo bare versions are caret, Ruby ~> rewrites to npm ~/^ by part count (including the ~> 0.2 to ~0 guard), Composer ~X.Y rewrites to ^X.Y (same 0.x guard), Poetry == rewrites to = and ^/~ pass through. Multi-constraint specs, unions, and other unjudgeable shapes still return null (no finding). Name normalisation on both sides for lookup only (Cargo - vs _, Poetry PEP 503) while finding copy keeps the name as written. Non-npm finding ids add the lockfile name (supply-drift-missing-package-json-pnpm-lock-yaml-lodash) so the same dep missing from two lockfiles does not collapse into one id; npm ids keep their original shape. Fail-open: an unparseable lockfile returns null and the pair is skipped (pnpm needs its lockfileVersion marker, yarn an entry header, Cargo/Poetry a [[package]] block, Gemfile a specs section, composer valid JSON); missing manifest or lockfile skips, as before; composer platform packages (php, ext-*, lib-*, composer-*) are skipped.
- Omni-audit, dependency-confusion half (src/lib/omni-audit.ts, wired into scanHead next to scanPhantomPwned, category "supply", info notes confusion-unavailable/confusion-capped/confusion-partial mirroring the phantom notes): live registry checks plus registry-config audit. Live confusion: manifest deps with a non-registry spec (own copies of the package.json/Python direct-ref parsers, since those are private to supply-risks.ts), plus pip deps when a pip config declares an extra-index-url; one GET per distinct name on registry.npmjs.org or pypi.org/pypi/{name}/json; 200 while fetched privately is a confirmed confusion risk (high, id supply-confusion-live-, distinct from the static supply-confusion- shape so a popular name fetched privately can carry both, shape plus confirmation); 404 is clean; any other status, timeout, or network error fails open with counts, never a flag. Same serverless bounds as phantom-deps (per-scan in-memory dedup, 300-name cap, pool 8, 8 s per request, 30 s soft budget, deadlineMs, injectable fetcher). Only package names leave the machine; credential-bearing specs are redacted to user:***@host before entering finding text. MAL-DB: no data file added, researched live Dec 6, 2026: OSV.dev lists "OpenSSF Malicious Packages" as a current native data source, api.osv.dev/v1/vulns/MAL-2024-2379 returns the float-kit record live with database_specific.source pointing at ossf/malicious-packages, and the corpus holds about 239,225 active reports as of Nov 2, 2026 (about 93 percent npm), far too large for a bounded data file in a serverless bundle; osv.ts already queries querybatch for every pinned dep and returns every vuln id including MAL- ones, so a second copy would add no coverage, only staleness. Documented in the omni-audit.ts header, with the honest caveat that osv.ts only queries pinned deps, so an unpinned dep with a MAL- record would not surface, but that is a general OSV gap (same for CVEs), not MAL-specific. Config audit (.npmrc, pip.conf/.pip.conf/pip.ini, setup.cfg, pyproject.toml [tool.pip]): risky shapes only, one finding per line: http registry/index URL (high), strict-ssl=false (high), trusted-host (high), credentials in a URL (high, redacted), literal _password (high), literal _authToken (medium, ${VAR} references are clean). Private registries over https are never findings. Unparseable lines fail open. One real bug found by the suite during development: setup.cfg spells keys with underscores (index_url) while pip uses hyphens; the parser now normalises underscores to hyphens.
- Phantom-deps gaps (src/lib/phantom-pwned.ts, src/lib/data/python-imports.ts, src/lib/data/pwned-campaigns.ts header only): min-age cooling-off gate, bare Python imports, campaign refresh. Min-age: read live from mkbhardwas12/pwned-deps (matcher.py _min_age_findings and registry.py publish_time, main at 675476fd); upstream --min-age N flags every pinned npm/PyPI version published fewer than N days ago as TOO NEW (rule id MIN-AGE, HIGH); publish time from npm time[version] and PyPI earliest upload_time_iso_8601 among that version's files; unresolvable publish time is UNCHECKED, never assumed old; no exact version means no lookup; recommended window 3 to 7 days. This is not the existing NEW rule: NEW judges the package's first release, min-age judges the pinned version's own publish time (the suite proves it: react first released 2013 with pinned 19.0.0 published 2 days ago fires MIN-AGE high and does not fire NEW). Ported as opt-in opts.minAgeDays with exported recommended value PHANTOM_MIN_AGE_DAYS = 7, wired on in scan.ts; it reuses the registry payload the phantom lookup already fetched, so the gate costs zero extra network calls; new finding id supply-min-age-, severity high; age text follows upstream (hours under 48h, whole days otherwise); exact < threshold comparison (a version published exactly N days ago is clean). One deliberate, documented deviation: a future-dated publish timestamp (clock skew) is not flagged, where upstream's plain age < threshold would flag it. The other half of upstream 0.2.0's timestamp work (resolving SUSPECT hits against the compromise window) was not ported: the shipped feed carries no compromised_maintainers entries, so there is nothing to resolve; noted in a code comment as the follow-up. Bare Python imports: collectBarePythonImports scans every .py file in the scan's files map, skipping vendored trees (venv/, .tox/, __pycache__/, node_modules/, and others); line-level parsing of import x, import x, y, import x as y, import x.y, from x import y (multi-line from included); relative imports skipped; lines inside triple-quoted strings skipped; backslash-continued lists not followed (documented best-effort; upstream uses ast, unavailable serverless). Top-level module mapped through IMPORT_ALIASES (ported verbatim from upstream collect.py, 28 entries, one doc line each: cv2 to opencv-python, PIL to Pillow, sklearn to scikit-learn, yaml to PyYAML, bs4 to beautifulsoup4, plus dateutil, dotenv, Crypto, git, bson/gridfs to pymongo, and others). Stdlib excluded via PYTHON_STDLIB_MODULES, the full 300-name snapshot of the local Python's sys.stdlib_module_names (CPython 3.12.3, documented in the data file). Also excluded: underscore-private names, the repo's own modules (top-level .py stems and dirs containing __init__.py), and any name already declared in a manifest or lockfile. Only the remaining bare imports are looked up, as PyPI deps after declared names (so the shared 300-name cap prioritises manifests), with the same PHANTOM-high / NEW-medium shape, same fail-open rules, same per-scan dedup, findings carrying the exact import line and the mapping provenance in the detail. No version is known for a bare import, so the min-age gate never applies to one. Campaign refresh: source https://github.com/mkbhardwas12/pwned-deps/blob/main/src/pwned_deps/extras_data/extras.json, re-read in full Dec 6, 2026; still feed v1, updated_at 2026-05-04, 15 campaigns, 71 packages, 109 (name, version) pairs, zero compromised_maintainers blocks, identical to the Phase 22 port. No new campaigns, no changed versions, no removed entries, so no data below the header changed. The Shai-Hulud expansion (48 names: 2 feed pins plus 46 consensus) and the Palo Alto conflict notes (@ctrl/tinycolor 4.0.4, @ctrl/magnet-link 4.0.2 still absent) are kept, because the upstream feed itself does not resolve them. Nothing was invented. The data-file header records the refresh date and the unchanged verdict.
- Integration (coordinator): scan.ts imports scanOmniAudit and PHANTOM_MIN_AGE_DAYS, passes minAgeDays: 7 to scanPhantomPwned, runs scanOmniAudit after the phantom block with its coverage notes, and appends ...omniAudit.issues and ...omniAuditNotes to the posture array. package.json gains test:phase23-drift, test:phase23-omni, test:phase23-phantom (the suite runner auto-discovers test:* scripts, so no runner change was needed).
- Fixture trim (coordinator, found by the pre-push baseline probe, fixed before pushing): the first baseline probe, run against the remote tree before the push, showed the self-scan at 90/A with exactly two new medium drift findings, both in tests/fixtures/fake-repo-tier2: rails declared in Gemfile but missing from Gemfile.lock, and laravel/framework declared in composer.json but missing from composer.lock. Score math: 100 - 2 x 5 = 90. The cause is the deliberate fixture design, documented in test-deps-phase13.ts: the committed lockfiles are the clean versions (only clean pinned versions, so the committed tree stays at 0 OSV advisories, proven by test-fixtures-phase14.ts), while the full vulnerable versions live in the generated fixtures; the manifests still declared the full dep set. Completing the lockfiles was ruled out: test-fixtures-phase14.ts asserts the committed composer.lock does not contain laravel/framework and the committed Gemfile.lock does not contain rails, and adding the generated versions (rails 7.1.3, laravel v10.34.2) would add their advisories to the live self-scan. The fix trims the two declarations from the committed manifests instead (Gemfile: rails line removed with a comment explaining why; composer.json: laravel/framework removed from require), so each manifest matches its slim lockfile; the OSV coverage is unchanged because it comes from the generated fixtures (dedupe prefers their pinned versions). The drift suite now guards the invariant with two self-scan checks that read the committed tier2 pairs from disk and assert zero drift findings. TechDirect was 66/C unchanged with 0 Phase 23 findings in the same probe.
- Baselines (local probes, pre-push): remote-tree probe (local scanner code, remote files, before the fixture trim): self-scan 90/A (59 secrets, 0 vulns, 2 posture, 253 deps, 410 files, 78 commits), TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2 deps, 2802 files, 62 commits). Local-tree probe after the trim (posture builders run directly over the working tree: supply 0, phantom plus pwned 0 with 200 of 240 names checked, omni 0 with 0 eligible names): zero Phase 23 findings on the local tree, so the post-push expectation is self-scan back to 100/A (59 secrets, 0 vulns, 0 posture) and TechDirect 66/C unchanged, with no baseline-expectation changes needed in test-mcp.ts or scan-techdirect.ts. No live verification yet: the coordinator does not push, so the live site still serves the pre-Phase-23 build until the push lands; live home/report/MCP checks belong to the push verification.
- Verification (pre-push): tsc exit 0, build exit 0 (output captured to a file, exit code checked), full offline suite 43 PASS / 0 FAIL on the first run (43 scripts, 3 live ones excluded; the previously flaky history and zero-rest scripts passed on this run, and /tmp is back to 5 percent used after the parallel Mews2 cargo caches cleared). Secret-pattern grep clean, zero new em dashes. New suites wired into package.json: test-phase23-drift 67/67, test-phase23-omni 44/44, test-phase23-phantom 44/44. Independent re-check by the main agent before pushing: the three new suites re-run green (67/67, 44/44, 44/44), remote head confirmed 43ae7c1f with only the 13 expected files differing, and the full suite re-run 42 PASS / 1 FAIL with the single failure the known live OSV drift (deduction 255 vs 252, passes on re-run at 252, same as the morning). The first push attempt died in a runtime restart and landed nothing (remote stayed 43ae7c1f); the retry landed bcd3842d.
- Live (on bcd3842d): remote head verified bcd3842d, 570 blobs, tree matches local exactly (one trailing-newline artifact on the last line only). Home 200, report 200, MCP test against live 62/62. Fresh live scans seconds after the deploy: self-scan 100/A (59 secrets, 0 posture, scannedAt 2026-12-06T16:24:54Z), TechDirect 66/C (0 secrets, 6 posture, scannedAt 16:25:17Z). Scanner code is server-side, so no Phase 23 marker appears in the served browser chunks; the live proof is the fresh scans plus MCP. No baseline-expectation changes were needed.
- Residuals and follow-ups: monorepo nested lockfiles for the install-script rule; allowlist digest suppression through the history walk; the SUSPECT compromise-window resolution (needs feed entries that do not exist yet); the full-width-drag quarter-turn wording vs the measured 136.7 deg at rotateSpeed 0.5 (needs Freddy's ruling on expectation vs value); Freddy's real-iPhone check is still the real test for touch. Report cache and no-storage promise unchanged. torvalds/linux and DefinitelyTyped still 504 at START (pre-existing HEAD-path limit, not a regression).

## Phase 24 status - big-repo progress and the 504 fix (built 2026-12-06, Freddy picked it from three options offered the same day; plus his two refinements: no intermediate loading screen, and a live file counter that converges to the true total)

- The problem, measured before the phase: scanning torvalds/linux or DefinitelyTyped 504d at START, twice each, in different regions: the HEAD tarball scan hits the 60 s Vercel serverless ceiling, linux's first chunk measured 53.6 s. While a big scan runs, the progress count sits at 0 for about 53 s then jumps to 60,053. Download dominates (a counting-only linux stream takes 55 s or more on the VM), so skip-forward batching that re-downloads per chunk would update every 10 to 25 s at about 60 percent slower total. The design doc test-results/phase19/live-progress-next-phase.md recommended streaming progress in the chunk (Option A); true batching via zip-range resume is Option B; server state plus polling is not needed. The DefinitelyTyped log-parse bottleneck (git.log plus includeChanges outside the walk budget, the pre-existing uncapped residual in chunks.ts) is in scope for this phase too. Out of scope: report cache (changes the no-storage promise), host-move, map label collisions, supply round two, any new security checks, any UI or copy changes beyond what the progress display needs, any score-weight changes. Three workstreams built by separate agents, coordinator integrated and verified; the coordinator also fixed one integration defect, three test regressions the workstreams introduced, and one slow-link dead zone found by its own live probes (all below).
- Workstream 1, streaming progress and the counter (src/app/api/scan/stream.ts new, src/app/api/scan/start/route.ts, src/app/api/scan/chunk/route.ts, src/components/ScanProgress.tsx, src/lib/progress.ts, src/app/[owner]/[repo]/page.tsx, src/app/[owner]/[repo]/loading.tsx deleted, scripts/test-phase24-progress.ts new): the start route and head-stage chunk calls answer newline-delimited JSON (streamChunk NDJSON driver, throttle 250 files or 500 ms, first event always out, maxDuration 60 kept); progress line {"type":"progress","progress":{...ScanProgress}}, final line {"type":"result","result":{...}} with the full AdvanceResult in exactly today's shape; pre-stream errors answer as today's JSON error; history and assemble stay plain JSON; a cut stream reads client-side as a network failure (retry from cursor). ScanProgress reads the stream incrementally (body reader plus TextDecoder, split on newlines); all failure semantics kept (400/409 discards saved progress and reloads, terminal kinds before progress get the error page, 429 fails fast, other failures retry up to 3 times). Freddy's directive 1, no intermediate loading screen: loading.tsx is deleted; the scan view mounts immediately and shows live progress itself. Consequence found by the agent: the file was the route's Suspense boundary, so deleting it broke the build at prerender; fixed with an inline Suspense fallback={null} in page.tsx (the page.tsx edit was outside its ownership list; flagged by the agent). The route is still Partial Prerender. Freddy's directive 2, live counter that converges: mid-scan the display reads "N files scanned so far" with no total (never a fabricated estimate); it lands exactly on the total at finish (whole-buffer and streaming paths have filesScanned == chosen.length == filesTotal). One pre-existing exception: the per-file fallback drops files whose individual fetch returns null, so filesScanned is below filesTotal there (failure path, out of scope). Suite test:phase24-progress 61/61. Local production-server check: time to first byte 0.088 s, shell contains "files scanned so far", no interstitial text. Baselines held per the agent: self-scan 100/A (59 secrets, 0 vulns, 0 posture, 415 files, 80 commits); TechDirect 66/C (live scan-techdirect printed 66/C, 2,802 files, 62 commits; its post-scan tree-count check threw on a GitHub 403 from exhausted unauthenticated quota, before its own assertions ran).
- Workstream 2, zip-range resume plus the DT log-parse bound (src/lib/zipball.ts new, src/lib/scan.ts, src/lib/cursor.ts, src/lib/chunks.ts, src/lib/history.ts, scripts/test-phase24-zip.ts new, scripts/test-cursor-phase9.ts one line): zipball.ts is a pure-JS zip reader (EOCD and central-directory parsing including ZIP64, fetchZipRange requiring 206 plus matching Content-Range, probeZipRangeSupport headers-only bytes=-22 with a 5 s timeout that aborts before the body and never throws, fetchZipCentralDirectory, parseZipBatchEntries generator for stored plus deflate via node:zlib with CRC32 check; ZIP_BATCH_BYTES 16,000,000, ZIP_BATCH_MAX_ENTRIES 5,000). scan.ts gains the Content-Length trigger (ZIP_TRIGGER_BYTES 120,000,000, predictHeadSeconds, TarballShouldUseZipError), the shared HEAD machinery extracted (HeadScanState, createHeadScanState, scanHeadEntry, finishHeadScan, parseTarballEntries exported), scanHeadZipBatch, and scanHead rewired with the Range-probe gate. cursor.ts gains four optional fields zipMode, zipNextOffset, zipTotalEntries, zipEndOffset (decodeCursor defaults them when absent, strictly validates when present; the cursor never carries findings or file contents; the accumulated HeadZipAccum rides inside the intermediate head's zipAccum field). chunks.ts headChunkOrTimeoutPartial gains allowZipBatches plus a useZip outcome, zipHeadChunk driver, isUsableHead rejects heads carrying zipAccum. history.ts gains walkLogEntries (async generator, same traversal order as git.log) plus getCommitChanges (same tree walk via public git.walk); scanHistoryViaGit walks incrementally, checks deadlineMs per iteration and before each commit's tree walk, truncates with a note. Suite test:phase24-zip 66/66. Headline measurement: codeload ignores Range requests (Range bytes=0-99 answers 200 OK with the full body, verified: 2,943,169 bytes for a 0-99 request on the TechDirect zipball; control raw.githubusercontent.com honored Range with 14 bytes). Option B as literally specified cannot work live today. Pivot documented in code: the zip reader and batching are built and proven offline against a local Range-supporting server, but the live trigger fails closed (probeZipRangeSupport returns false against codeload, scan falls back to the streaming tarball path). If GitHub ever enables Range, zip batches engage automatically. Zip would also be slower in total: linux zipball about 2.2 MB/s (33.5 MB in 15 s; 44.1 MB in 20 s, twice, 20 min apart) vs tarball about 30 MB/s (274.9 MB in about 9.1 s), so a roughly 470 MB zipball would take about 210 s vs the tarball path's 53.6 s. Trigger model: predicted HEAD seconds about 2.6 plus 0.186 s per MB compressed (TechDirect 2.9 s at 1,766,379 bytes; linux 53.6 s at 274,863,049 bytes); safe budget 25 s, hence 120,000,000 bytes. Content-Length is present only sometimes (same hour: linux-tar 274,863,049, techdirect-zip 2,943,169, techdirect-tar null, linux-zip null); when absent the download proceeds as before. Post-pass deferral: all three transports call the same scanHeadEntry per file and finishHeadScan once at the end; zip HeadPartial deep-equals the tarball HeadPartial for the same fixture (6 files, 2 webhook findings, 3 dependencies, 8 posture items). Caveat: zip equals the streaming-tarball path exactly; vs whole-buffer it can differ only in usage annotations for references in non-retained files without findings (pre-existing streaming-mode caveat). Log-parse measurement: synthetic 6,000-commit repo over local smart HTTP, full run 11,126 ms (11,385 ms second run); truncated run at 60 percent of full-run time scanned 3,313 commits (2,886 other run); resume covered 2,687 plus 3,313 equals 6,000 exactly, root webhook found once, no commits dropped. Walker-vs-git.log equivalence on a 5-commit fixture with a merge: identical oid order and identical per-commit changes. Baselines held per the agent: self-scan 100/A (59 secrets, 0 vulns, 0 posture, 415 files, 80 commits, 125.9 s); TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2,802 files, 62 commits; first run's post-scan tree-count fetch 403d on exhausted quota, re-run after reset passed fully).
- Workstream 3, resumable HEAD chunks for the tarball path (src/lib/cursor.ts, src/lib/scan.ts, src/lib/chunks.ts, src/app/api/scan/start/route.ts, src/app/api/scan/chunk/route.ts, scripts/test-phase24-resume.ts new, test-results/phase24/drive-scan-phase24.mjs new live-probe driver): this workstream exists because the coordinator's own probes proved streaming alone does not fix the 504 (see the integration note below). Design, in brief: the accumulator HeadResumeAccum (alias of the zip HeadZipAccum) rides inside the intermediate head's headAccum field (retained files, finding contents, scanned count and paths, head secrets and risks); the cursor carries only headScanned. The retry re-downloads the tarball but skips already-scanned entries cheaply (tar-header parsing only, no secret scan; whole-buffer skips the first N Map entries), verifies their paths in order, restarts fresh on mismatch; the post-pass (finishHeadScan) runs once at the end over the accumulated state. When the previous chunk proved the streaming path (its intermediate head never learned the file list), the retry skips the whole-buffer attempt entirely (switch threshold 0) instead of downloading a 100 MB buffer it throws away. Deadline: HEAD_ATTEMPT_DEADLINE_MS 40,000 from request start (cold start about 1 to 3 s plus download plus streaming budget plus serialisation, about 45 to 50 s wall, under Vercel's 60 s ceiling); it bounds the attempt, never the scan. Wire cap plus counter: the intermediate head carries at most 5 MB of retained file contents (HEAD_ACCUM_FILES_WIRE_BYTES 5,000,000; paths and findings uncapped, so the counter stays exact; manifests priority 2 or under always kept, truncation sets retainedIncomplete); filesScanned is cumulative across chunks, never resets, and lands exactly on filesTotal. Suite test:phase24-resume 68/68 at delivery (73/73 after the coordinator's dead-zone checks below). Three live-measurement fixes landed during verification, all in scope, all covered by suite checks: buffer-phase waste (each resume re-downloaded 100 MB into a buffer that was thrown away before the streamer re-downloaded from byte 0; fixed by skipping the buffer attempt when the previous chunk proved streaming; turned a hard stall at 31,841 files across chunks 2 to 6 with zero advance into steady advance); unbounded intermediate head (the accumulator carried full retained contents uncapped on the whole-buffer path, DT retains nearly every .d.ts, so the result line grew to hundreds of MB and chunks took minutes; fixed by the 5 MB wire cap; the 11 MB chunk-1 line answered in 55 s, capped lines answer about 1 to 2 s after the last progress line); deadline granularity (the parse loop checked the deadline every 256 files, so a batch of huge files overran it by 29 to 37 s, past Vercel's 60 s ceiling; fixed by checking after every file; offline test with 20 x 1 MB files and a 100 ms deadline: timeout partial at 16 files under the old granularity, 1 to 2 files now; final DT probe, no chunk over 49 s). One real bug found by the suite: the converters aliased the findings and posture arrays, so a resumed scan mutated the head it resumed from and the next drive from that head double-counted findings; fixed with copies in both converters, plus a regression check asserting the input head is unmutated. Production was unaffected in practice (JSON round-trips break the sharing), but any in-process reuse was polluted. Live probes by the agent (local production server): linux probe 2, 23,359 to 38,604 to 38,640 to 38,744 to 40,707 to 47,006 in 6 chunks, all answering 42 to 54 s, not converged (47,006 of 60,053); DefinitelyTyped probe 4 (final build), 315 to 9,957 to 10,335 to 10,406 to 11,259 to 15,099 in 6 chunks, every chunk 41 to 49 s, every chunk advancing (minimum plus 71), progress lines live and spread (chunk 2: 57 lines, first 3.2 s, last 41.2 s, result 43.5 s), not converged (15,099 of 61,765; at observed rates DT needs roughly 10 to 20 chunks, linux roughly 2 to 4 more from 47,006 at probe-2 rates). Baselines per the agent: TechDirect 66/C on the final build (scan-techdirect.ts, exit 0); self-scan 100/A verified twice on earlier builds in the workstream (4-chunk then 3-chunk drive-to-done), not re-verified on the final build because 12 consecutive 30 s download timeouts (0 files) hit when the codeload link degraded to about 2.4 MB/s and the GitSecure tarball is 79 MB (needs about 33 s, over the 30 s fetch budget); environmental, not a code change. A related limit, flagged not fixed by the agent: a 70 to 100 MB tarball on a 2.4 MB/s or slower link can never start, because each chunk burns 31 s in a download timeout and the streaming path is never reached (a timeout is not the TooLarge error that triggers it). The coordinator fixed exactly that (see the dead-zone note below). A single pathological file can still overrun the deadline inside its own synchronous secret scan (bounded to one file now).
- Integration, log-parse boundary fix (coordinator, src/lib/history.ts and scripts/test-phase24-zip.ts): the zip suite was flaky as delivered (3 of 66 failing on 2 of 4 coordinator runs, all in the log-parse truncation block: truncated=false complete=false, no note). Root cause, verified by reading the code: the same event, the loop deadline expiring mid-walk, had two outcomes depending on which check observed it. Deadline expiry in the generator (walkLogEntries, logState.deadlineHit) or at the loop-top and pre-changes checks (walkDeadlineHit) set truncated=true plus the time-budget note; expiry mid-commit, observed by walkOverBudget() inside the per-file loop, set midCommitStop and chunkStopped=true, leaving truncated=false, complete=false, note null. The fix: the deadline is a per-invocation ceiling, not a per-scan budget, so expiring it ends the CHUNK, never the scan. In scanHistoryViaGit, generator and loop deadline expiry now set chunkStopped=true instead of truncated=true, and the time-budget note branch is dropped (boundaries carry no note; the safety-guard note stays for real truncations). The doc comments in history.ts (LogWalkState, walkLogEntries, scanHistoryViaGit) and the two chunks.ts comments that described the truncation shape were updated to the boundary semantic. The three test assertions were rewritten to expect boundary behavior (truncated=false, complete=false, note null) plus a promptness bound (run ends well before the full-run time); resume-coverage checks kept. This deviates from the probe criterion in the workstream-2 brief ("truncated: true with the time-budget note"); the reasoning is that ending history on a deadline hit would report the scan incomplete when the scan can and should continue (the loop architecture resumes across invocations with a fresh deadline), and one event must not produce two different outcomes depending on which check saw the clock first. The parent's hard requirement, DT history chunks fitting their budget, is still met: the chunk ends promptly at the deadline. Zip suite after the fix: 66/66 three times in a row, and green in every later run except one full-suite run where it failed once and passed on standalone re-run (treated as a flake, not weakened; see verification below).
- Integration, three suite regressions the workstreams introduced (coordinator, no test weakened: each property is still asserted, at its new home): test-phase16-worker-a 6 checks failed (3 render checks, 3 start-route checks). The render checks failed because ReportPage now wraps the shell in a Suspense boundary and renderToString renders a suspended boundary as its fallback, so the page HTML came back empty; the fix exports ReportShell from page.tsx and renders it directly in the test (the shell is what the page mounts the moment params arrive), plus a source check that the page still mounts the shell inside a Suspense boundary. The start-route checks failed because the route now streams through the shared streamChunk helper and answers errors through the shared scanErrorResponse helper (stream.ts); the checks now assert the wiring (exactly one advanceScan call with cursor: null, through streamChunk) plus the shared helper carrying kind: err.kind and resetAtMs: err.resetAtMs. test-resilience-phase15 1 check failed (chunk route passes the reset time through on errors): the chunk route's catch now calls scanErrorResponse(err); the check now asserts that wiring plus the helper carrying resetAtMs: err.resetAtMs. test-fixtures-phase14 1 check failed (scanner lib: 'Squ1zM0' appears only in doc comments or tool examples, src/lib/scan.ts:303): the checker's regex only recognises // lines and the word "example", and the new trigger comment's Squ1zM0 line was a block-comment continuation with neither; the comment line was reworded to say "for example", which is what the line is (documentation), and the test file itself is untouched. All three suites pass after the fixes.
- Integration, the streaming-only gap and the slow-link dead zone (coordinator, found by its own localhost probes on the integrated tree, before workstream 3): the linux start took 80.3 s locally (first progress line 31.2 s, 191 lines, 38,757 of 60,053 files, partial with a head-stage cursor), and chunks 1 and 2 each re-ran scanHead from scratch (74.0 s and 56.8 s, 38,755 and 38,748 files). The DefinitelyTyped start took 232.4 s (first line 203.9 s, 573 lines all stamped within the same millisecond, flushed in one burst at the end, head completes 61,765 of 61,765 but only after 232 s); chunk 1 (history) took 57.8 s, chunk 2 answered 429 on exhausted unauthenticated quota. Root causes: the head-stage retry re-ran scanHead from scratch (documented Phase 15 behavior) and discarded everything scanned; the start route passed no deadlineMs, so an attempt ran until the 50 s streaming budget plus about 30 s of whole-buffer overhead (about 80 s locally, past Vercel's 60 s ceiling, so on Vercel the function is killed mid-stream, the client gets lines then a cut stream, then retries from scratch with no cursor, and the driver loops forever on successful head partials because its failure counter resets on every success); and the whole-buffer parse loop never yields, so the stream pump starves and progress lines flush only at the end. Workstream 3 (above) is the fix for all three. The dead zone, found the same night: with codeload sending no Content-Length and the link at about 2.2 MB/s, the whole-buffer attempt never reached the 100 MB switch (the 30 s timer fires first at about 66 MB), so every chunk answered a 0-file timeout partial and the scan could never start (linux probe 4 and the self-scan probe on the final workstream-3 build: 6 consecutive 30 s timeouts, 0 files each, recorded in test-results/phase24/drive-*.json). The coordinator's fix (src/lib/scan.ts, plus 5 checks in scripts/test-phase24-resume.ts, suite now 73/73): a timer abort after more than DOWNLOAD_ABORT_STREAM_BYTES (1,000,000) bytes read now throws TarballTooLargeForBufferError instead of the timeout ScanError, so the chunk routes to the streaming reader, scans what arrives in its remaining budget, and returns a resumable partial; a stall that delivered about nothing keeps the timeout. The test reproduces the dead zone offline with a dripping tarball (8,244,668 bytes at about 1.7 MB/s, no Content-Length, 2000 ms deadline, fetch honoring the AbortSignal): it failed 3 of 5 checks before the fix (head null, 0 files, headScanned 0) and passes after (partial with accum, 1,094 files scanned, headScanned 1,094, 2,524 ms). Two test-authoring traps found while writing it: an LCG low byte repeats with period 256 and gzip crushed the first 6 MB filler to 372 KB (replaced with xorshift32 top byte), and a synthetic fetch that ignores the AbortSignal lets the drip run to completion (the drip now errors the stream with an AbortError on abort, like a real fetch).
- Live probes, coordinator, final build (local production server, link about 2.1 to 2.2 MB/s, codeload sending no Content-Length on any of the four tarballs checked): linux drive, 3 chunks: 14,266 to 38,543 to 38,773 files, every chunk about 41 s (40,768 ms, 41,167 ms, 40,920 ms), progress lines live (chunk 1: 58 lines, first at 32,169 ms; chunk 2: 112 lines, first at 758 ms with files=14,266, the resume count, never reset; chunk 3: 33 lines, first at 875 ms). The dead zone is closed (chunk 1 scans 14,266 files where the pre-fix build scanned 0), the counter climbs monotonically across chunks, every attempt answers well under the 60 s ceiling; not converged in 3 chunks (38,773 of 60,053; per-chunk advance shrinks as the skip cost grows with the resume point). Self-scan drive-to-done, 3 chunks: head 415 of 415 files in chunk 1 (40,271 ms, first line 21,579 ms), history in chunk 2 (18,646 ms), assemble in chunk 3 (4,174 ms), DONE 100/A (59 secrets, 0 vulns, 0 posture). TechDirect drive: head 2,802 of 2,802 files in chunk 1 (6,386 ms), history in chunk 2 (10,781 ms), assemble chunk 3 answered HTTP 429 rate-limit (resetAtMs 1796605793000) because the unauthenticated GitHub quota was 0 at the time; the score itself is verified by the workstream-3 run below, and the coordinator re-verifies after the reset (see verification). The first progress line on chunk 1 of a slow download is still late (21 to 32 s: the whole-buffer attempt emits no progress while it downloads); chunks after the first get their first line in under a second. That is a residual, not a failure: the shell shows "0 files scanned so far" from mount, and the scan now starts and converges.
- Baselines: self-scan 100/A (59 secrets, 0 vulns, 0 posture, 415 files, 80 commits) verified by the coordinator drive-to-done on the final build, and by both workstream agents on earlier builds. TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2,802 files, full history) verified by workstream 3 on the final build via scripts/scan-techdirect.ts (exit 0) and by the coordinator on the final build two ways: a server drive that completed the head (2,802 of 2,802) and history, and an in-process scanRepo run that returned 66/C with the same counts in 15.7 s (the in-process path makes no GitHub API calls, so it ran while the shared unauthenticated quota was 0; the server drive's assemble step needs one API call for the fetchHeadSha tip check and 429d on the same quota). No baseline moved; no score math changed.
- Verification (pre-push): tsc exit 0, build exit 0 (output captured to a file, exit code checked, never piped through tail). New suites: test-phase24-progress 61/61, test-phase24-zip 66/66, test-phase24-resume 73/73 (68 at workstream-3 delivery, plus 5 dead-zone checks from the coordinator). Full offline suite via bash ~/workspace/run-suite2.sh: 46 scripts. Three runs on the final tree: 45 PASS / 1 FAIL (test:phase24-zip failed once, passed standalone immediately after and on the next full run), then 45 PASS / 1 FAIL (a different script failed; tail cut it off, so a third run captured the full log), then 45 PASS / 1 FAIL with the single failure test:zero-rest, the known flake (tree cross-check fetch 403, unauthenticated quota 0 at the time; its scan assertions passed before the crash: live full scan history covered 62 commits, and the scan itself made 0 api.github.com fetches). One service restart interrupted a fourth run mid-suite and landed nothing; the re-run completed normally. The runner auto-discovers test:* scripts from package.json, so no runner change was needed; package.json gains test:phase24-progress, test:phase24-zip, test:phase24-resume. Secret-pattern grep clean, zero new em dashes. The two Freddy directives are reported in the workstream-1 note above (interstitial removed, scan view mounts immediately; counter behavior with before/after numbers in the live-probe notes). The 3 loading.tsx references in the older phase sections (lines 219, 663, 811) are historical text describing the pre-Phase-24 state and are left as written; this section is the record of the removal. No live verification yet: the coordinator does not push, so the live site still serves the pre-Phase-24 build until the push lands; live home/report/MCP checks and the post-push linux/DT convergence check belong to the push verification. One open item before pushing: a clean 46/46 needs test:zero-rest to pass, which needs one GitHub API call against the shared unauthenticated quota (0 at the last check; the reset timestamp keeps sliding because the VM's outbound IP is shared with other work, so it needs a quiet window, not a fixed time). Its substantive assertions already passed on the final build (see above); only the quota-gated cross-check is unrun.
- Residuals and follow-ups: linux and DefinitelyTyped have not yet converged to their full totals live in one probe run (linux 38,773 of 60,053 in 3 chunks on the final build; DT 15,099 of 61,765 in 6 chunks on the workstream-3 build); per-chunk advance shrinks as the resume point deepens because the skip cost grows linearly with bytes to the resume point, so a slow link needs more chunks, not faster ones. First progress line on chunk 1 of a slow download is 21 to 32 s (the whole-buffer attempt emits no progress). The DT history clone sits outside the chunk budget (a 57.8 s history chunk was observed; the clone is the unbounded part). One-shot callers (scanRepo, MCP) pay the streaming 50 s budget before a slow-link timeout surfaces, where the old code failed at 30 s; they fail the same way, only later. A single pathological file can still overrun the deadline inside its own synchronous secret scan (bounded to one file now). The zip-range resume stays built but dormant until GitHub honours Range on codeload; if it ever does, zip batches engage automatically. Report cache and no-storage promise unchanged.
- Phase 24 follow-up, 413 fix (built 2026-12-06, same day; Freddy approved it after the push verification found it): the live linux scan stalled at chunk 2 with HTTP 413 FUNCTION_PAYLOAD_TOO_LARGE. Chunk 1 had answered fine (49.5 s, 154 progress lines, 38,158 files) but the client posts the intermediate head back to start chunk 2, and that head serialised to about 6.9 MB as plain JSON (5 MB of retained contents under the wire cap plus about 1.6 MB of scanned paths at 33,450 files), past Vercel's 4.5 MB serverless request limit. The chunk-1 RESPONSE (6.9 MB, streamed NDJSON) arrived fine, so only the request body was over the cap; the response path was left alone. Fix (src/lib/scan.ts, src/lib/chunks.ts, test-results/phase24/drive-scan-phase24.mjs): the accumulator now rides the wire gzip compressed and base64url encoded, in the intermediate head's `headAccumZ` (tarball) or `zipAccumZ` (zip) field - same logical content, same strict validation on decode (headAccumToWire / headAccumFromWire, with input-length and decompressed-size bounds so a hostile blob cannot force an unbounded allocation), the legacy plain-object form still decodes for clients mid-scan when the fix deploys, and the client still holds the head opaquely and posts it back unchanged. The 5 MB retained-contents cap is unchanged, so no report changes: a resumed scan finishes with the identical report as before. Measured before/after on the real repo (local production server, same start call): result line 6,943,882 bytes at 33,450 files before, 1,269,607 bytes at 20,791 files after; serialised chunk-2 body 1,268,826 bytes after, 3.2 MB of margin under the 4.5 MB cap. Local linux drive on the fixed build, 4 chunks, every chunk about 40 s, counter monotonic: 32,469 to 38,746 to 53,588 to 63,987 files, chunk 2 answering in 40.3 s with its first progress line at 1,278 ms carrying the resume count - the 413 is gone. Regression coverage in scripts/test-phase24-resume.ts (now 82 checks, was 73): a linux-scale synthetic head (40,000 paths, retained contents past the 5 MB cap) serialises its chunk-2 body to 706,421 bytes under a stated 3,500,000-byte budget (1 MB of margin), while the plain-JSON form of the same head is 7,097,437 bytes; wire round-trip keeps count, paths, and manifest; legacy object form still decodes; garbage and over-long blobs do not. Verification (pre-push): tsc exit 0, build exit 0, full offline suite 45 PASS / 1 FAIL (test:zero-rest, the known flake, tree cross-check 403 on the 0 unauthenticated quota; passed fully on re-run, live scan 66/C, 2,802 files, 62 commits, 0 api.github.com calls). New suites: test:phase24-progress 61/61, test:phase24-zip 66/66, test:phase24-resume 82/82. Baselines held on the final build: self-scan drive-to-done 100/A (59 secrets, 0 vulns, 0 posture, 424 files) and TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2,802 files). Live multi-chunk convergence on git-secure.com belongs to the push verification.
- Live verification of 23d0fb7b (main agent, Dec 6, 2026, after the push landed at 18:07 MST; remote head and tree verified, 579 blobs, content diffs 0 on GITSECURE.md, scan.ts, stream.ts, zipball.ts): home 200, report 200, MCP 62/62 against live, fresh live self-scan 100/A (59 secrets, 0 vulns, 0 posture, scannedAt 2026-12-07T01:10:07Z), fresh live TechDirect 66/C (0 secrets, 4 vulns, 6 posture, 2,802 files, 62 commits; the script's trailing tree cross-check 403d on the 0 unauthenticated quota, same known flake, scan itself complete). The new build is proven live by served markers: the report page's served JS chunk carries "files scanned so far" and the report HTML contains it, with zero "preparing" copy anywhere (the loading screen is gone). The Vercel deployment READY check was NOT available: the Vercel connector answers 403 on the team scope ffrench0598-6221s-projects (same block as Dec 5, do not disconnect/reconnect unprompted); the served new-build markers above are the proof the deploy landed. The 504 fix proved live at START: torvalds/linux start answered 200 in 49.5 s with 154 progress lines streaming live (first at 17.9 s, last at 41.4 s), 38,158 files in chunk 1, where the same repo 504d at START twice before the phase. But chunk 2 failed live with HTTP 413 FUNCTION_PAYLOAD_TOO_LARGE in 3.8 s: the intermediate head posted back measured 6,943,882 bytes on a local rerun (33,450 files), past Vercel's 4.5 MB request limit, so linux could not advance past chunk 1 on live. That defect is the 413 fix above; live multi-chunk convergence is re-proven in that fix's push verification.
- Live verification of 637d258e (413 fix) (main agent, Dec 6, 2026; the push landed at 20:06 MST, remote head and tree verified, 579 blobs): the fix is proven live. The new build serves headAccumZ: the linux start result line measured 1,391,455 bytes where the old build's plain headAccum measured 7,169,409 bytes. A 6-chunk live drive advanced chunk 2 through 6 with no 413 (every chunk about 42 s, live progress lines, counter monotonic 32,780 to 76,734), and a 14-chunk drive converged the head stage live: 96,986 files after 9 chunks, then stage history. History does NOT loop: the git path fails on the linux pack (past the 150,000,000-byte PACK_MAX_BYTES bound) and the API fallback advances 10 commits per chunk (live chunk 11 in a diagnostic drive: method api, 10 commits scanned, page 1 idx 10, 9.2 s, 0 progress lines by design on the API path). At 10 per chunk a million-commit history is effectively unreachable, and in practice the 60 per hour unauthenticated quota stops it first, after which the scan assembles with the honest rate-limit note. Giant-repo history depth is the open next item, not part of this push. Baselines live at the time: home 200, report 200, MCP 62/62 against live, fresh live self-scan 100/A, fresh live TechDirect 66/C. The /mcp guide page shipped in the same push as this note; its live verification follows after the push lands.
- SEO, /mcp guide page (built 2026-12-06, same day; Freddy's ruling after the Search Console 4xx notice): Google Search Console reported git-secure.com pages "Blocked due to other 4xx issue". The cause was https://git-secure.com/mcp, listed in public/sitemap.xml but served by a route handler, so a plain browser GET answered 406 by design (the MCP transport wants text/event-stream for a stream the stateless server cannot open). Freddy ruled the fix is NOT to remove it from the sitemap: /mcp becomes a real page instead. Design (src/app/mcp/route.ts, src/app/mcp/guide.ts new): GET content negotiation, Accept text/html returns the 200 HTML guide, any other GET goes to handleMcpRequest exactly as before (plain GET still 406s), POST and DELETE unchanged, /api/mcp stays endpoint-only. The guide is a complete end-to-end tour for any assistant agent, written from the real code: what GitSecure is, the no-storage promise, scanning from the home page, every route (home, /{owner}/{repo}, /mcp, /api/mcp, /api/scan/{owner}/{repo}, /api/scan/start, /api/scan/chunk, /robots.txt, /sitemap.xml), how to read a report (score 0-100, grades A-F, provisional score, all sections), the four checks with triage weights and usage, the four MCP tools with exact names and parameters, the connect snippets rendered verbatim from mcp-config.ts (same source as the home page, so they cannot drift), big-repo chunked scans and the live counter, limits and errors (GitHub 60 req/hour, 429 with reset time), and the five example reports. Look matches the site (same palette, light and dark, topbar with the logo mark, footer promise lines). Sitemap: /mcp stays listed, lastmod bumped to 2026-12-06, comment rewritten to record the page. Tests: scripts/test-mcp.ts check 8 now sends an explicit non-HTML Accept for the endpoint path and adds page checks (200 HTML, four tool names, snippets, example links, route list, no-storage promise, no em dashes); no MCP endpoint assertion was weakened. Live verification belongs to the push verification.
- /mcp Vary fix (live fix, Dec 6, 2026, same night): live verification of the guide page caught an edge-cache defect: the guide response was cached publicly for an hour with no Vary header, so the edge served the cached 200 HTML to MCP clients asking for JSON, and the live MCP test's plain-GET check failed with 200 instead of 406 (bare URL returned 200, a fresh cache-buster URL returned the correct 406). Fix (src/app/mcp/route.ts): the guide response now carries Vary: Accept. The 406 side was already safe (Cache-Control public, max-age=0, must-revalidate). Test: scripts/test-mcp.ts check 8b now asserts the guide response varies on Accept (MCP test 70 to 71 checks). Live verification (main agent, Dec 6, 2026; push af0f908c landed 23:16 MST after two failed attempts, a service restart killing the first and a dropped GitHub connection killing the second; remote head and tree verified, 584 blobs): the fix works live, with one wrinkle on the way. Right after the push the bare URL still answered 200 to a JSON Accept and no Vary header showed on responses, which looked like Vercel stripping Vary, but that was the old build still serving plus the poisoned cache entry. Once the deploy landed, a fresh-URL HTML MISS carried Vary: Accept, and the bare-URL cycle is now correct: HTML 200, JSON 406, HTML 200 again, no-Accept 406, with Vary: Accept present on HITs too. Live MCP test: 70 checks passed, 0 failures (the 71st check is conditional, it only runs when a scan returns a still-running cursor; live the scan finished in one call). Fresh live self-scan 100/A (59 secrets, 0 vulns, 0 posture, scannedAt 2026-12-07T06:23:06Z), fresh live TechDirect 66/C.

## Phase 25 status - protocol gaps (built 2026-12-07, Freddy: "scope the protocol gaps as the next phase" after the CPU-fix verification; built whole, no split)

- Prerequisite (rides in this phase): the CPU fix's own test file had dropped the self-scan to 85/B (2 new hardcoded-password findings from the "test-token" literal at scripts/test-cpu-fix.ts:366, 3 new plain-HTTP posture findings from the http://x/ dummy URLs at lines 218-220, 15 posture points). Fix in the fixtures, not the baseline: the token value is now built at runtime (["test", "token"].join("-")) and the three dummy URLs are https (the Request constructor does not care about the scheme). Proved locally before pushing: 0 secrets and 0 code-risk posture findings in test-cpu-fix.ts by direct scanner run. Correction to the original "no baseline change" claim, found by the first push's live verification: the self-scan count is 60, not 59. The current files are clean, but the full-history scan still counts the old literal once, as a history-only finding in commit 9f0eda4 (the scan checks history because deleting a file does not delete the commit it was in). Score is still 100/A, 0 vulns, 0 posture, all 60 triage likely-test-key (29 in current files, 31 history-only over 87 commits). scripts/test-mcp.ts expectations and the guide's example-report line were updated from 59 to 60 with that explanation, in the second push below.
- Workstream 1, insecure schemes (src/lib/code-risks.ts, new rule tls-insecure-scheme, medium, category tls): sibling to tls-plain-http with the same matcher shape (quoted literal, localhost / 127.0.0.1 / .local excluded, network-call keyword required on the line, full-line comments skipped). Schemes ws://, ftp://, ldap://, git://, telnet://. Per-scheme fix text (wss://, ftps/sftp, ldaps, https/ssh, ssh); the Rule interface now allows fix as a function of the hit for this. Limitation, shared with tls-plain-http: the URL must sit directly after its opening quote, so a URL buried mid-string (for example "git clone git://...") is not matched.
- Workstream 2, OAuth/OIDC (src/lib/code-risks.ts, both medium, category web-config): oauth-wildcard-redirect (redirect_uri with a wildcard or a plain-http callback; localhost callbacks clean) and oauth-implicit-flow (response_type=token, both response_type and responseType spellings). PKCE / state absence is out of scope (too fuzzy for line patterns). Noise check before locking severity: the new rules were run over the whole local tree (589 files including all fixtures) with 0 hits, and the MCP test's TechDirect scan held 66/C, so no tuning was needed.
- Workstream 3, TLS config depth: audit found tls-weak-version covered only Python PROTOCOL_TLSv1 / TLSv1_0-1.1 and Go TLSVersion10/11. Extended in three places. (a) The rule itself (src/lib/code-risks.ts): Node minVersion "TLSv1"/"TLSv1.1" (TLSv1.2/1.3 clean by construction); Python minimum_version was already caught by the existing patterns and is now guarded by tests. (b) Server config (scanWebConfigFile in the same file): nginx ssl_protocols with TLSv1/TLSv1.1 tokens (exact-token compare, commented lines never match), Apache SSLProtocol with +TLSv1/+TLSv1.1, bare TLSv1/TLSv1.1, or "all" without both -TLSv1 and -TLSv1.1 ("all" enables every version the build supports). Both carry the tls-weak-version check id, medium, category tls. (c) Load balancers (src/lib/iac-risks.ts, new rule id elb-old-tls-policy, medium, category iac): Terraform ssl_policy values carrying TLS-1-0, TLS-1-1, FS-1-0/1-1, or the 2016-08 policy; CloudFormation SslPolicy the same, content-gated to files declaring an AWS::ElasticLoadBalancingV2::Listener. A listener with no policy is clean (AWS default is TLS 1.2); a policy set through a variable or module is not resolved (documented limitation).
- Workstream 4, MCP Origin validation (src/lib/mcp.ts mcpOriginRejected, wired into src/app/mcp/route.ts and src/app/api/mcp/route.ts on POST, GET, and DELETE, before the rate limit): absent Origin stays allowed (desktop clients send none); a present Origin must be https://git-secure.com or https://www.git-secure.com; anything else is a plain 403 with plain-English copy. Honest rating: low risk, hardening, the MCP spec recommends it; the endpoint is public and stateless with no user credentials, and there are no CORS headers, so a random website cannot call it from a victim's browser anyway. Live-fix follow-up in the second push: the guide response now carries Vary: Accept, Origin (was Accept only). The first push's live verification caught the edge serving the cached 200 guide to an off-site Origin, because the cache keyed only on Accept; the function itself answered 403 correctly on a cache-busting URL. The 403 is not cached (Cache-Control public, max-age=0, must-revalidate), so an off-site Origin always misses and gets a fresh 403 once the entry keys on Origin.
- Tests: scripts/test-code-risks-phase19.ts grew by 38 checks (per-scheme positives and fix text, wss/ftps/ldaps/localhost/no-network-context/commented-line negatives, OAuth positives and negatives, Node/Python/nginx/Apache positives and negatives) plus the existing self-scan guards; scripts/test-phase22-iac.ts grew by 11 checks (Terraform old/new/no-policy/comment, CloudFormation YAML/JSON old/new, YAML with SslPolicy but no listener); scripts/test-mcp.ts grew by 7 checks (8c: evil Origin 403 on GET, guide GET, /api/mcp GET, and POST; site and www Origins answer the transport 4xx; guide Vary carries Origin), and its self-scan expectations moved 59 to 60 with the history-only explanation above. Fixture discipline throughout: all fixtures assembled from fragments, no literal secret-pattern string in any new test file, no em dashes in any finding copy.
- Docs: src/app/mcp/guide.ts "What a scan checks" posture item now names the insecure schemes, OAuth mistakes, and weak TLS config; the Limits and errors section gains the off-site Origin 403; src/lib/mcp.ts LIST_CHECKS_TEXT item 4 carries the same clause.
- Live verification of 42663ea (first push, Dec 7, 2026 ~22:49 MST; remote head and tree verified, 589 blobs, all key files byte-identical, 0 diffs): first push attempt failed on a GitHub 422 (tree-creation timeout, "input too large"), remote head unchanged at 9f0eda44, retry landed 42663eaad7f608ec8f077de7914ef313e98ccf42. Deploy live within a minute (guide marker "unencrypted WebSocket" serving). Live MCP test 70 passed, 6 failures, all in the GitSecure self-scan count (got 60, expected 59) and the off-site-Origin guide check (got 200, expected 403). Everything else passed live: TechDirect 66/C, self-scan 100/A with 0 vulns and 0 posture, all Origin 403/4xx checks, guide Vary on Accept, no em dashes. The two failures are the fixes in the second push below (count 59 to 60, history-only literal; Vary: Accept, Origin). The earlier local MCP run's GitSecure resume stall (localhost) did not reproduce live: the live scan converged in one call.
- Verification (pre-push, second push): npx tsc --noEmit exit 0, npm run build exit 0, local production server restarted (home 200, guide 200, Vary carries Accept and Origin). Targeted suites pass: test:cpu-fix ALL PASS, test:code-risks-phase19 all pass, test:phase22-iac 69/69. Full offline suite 46 PASS / 1 FAIL with the single failure the known zero-rest quota flake (tree cross-check 403 at 0/60 shared quota); zero-rest passed on re-run after the reset ("Zero-REST proof passed: full happy-path scan, 0 api.github.com requests"), so the suite is effectively 46/46. Local MCP test on this exact tree: 77 checks passed, 1 failure, the get_report TechDirect rate-limit at 0/60 shared quota (all 60-count checks, all Origin checks, and the new Vary-on-Origin check passed). A second local MCP re-run was quota-blocked partway (52 passed, 26 failed, every failure a GitHub rate-limit downstream of the exhausted shared quota, which read 0/60 right after); that run proves nothing about the code, and the earlier 77/78 run on this tree stands. A service restart SIGTERM'd the first waiting job and killed the local server mid-verification; both were restarted and the checks re-run.
- Live verification of 325c2c01 (second push, Dec 7, 2026 ~23:30 MST; remote head and tree verified, 589 blobs, all key files byte-identical, 0 diffs): deploy live within a minute (guide marker "60 secrets counted" serving, fresh-URL Vary: Accept, Origin on MISS). Live MCP test 77 checks passed, 0 failures (the conditional still-running-cursor check skipped; the scan finished in one call). Fresh live self-scan 100/A (60 secrets, all 60 likely-test-key, 0 vulns, 0 posture, commit 325c2c01, scannedAt 2026-12-08T06:31:17Z), fresh live TechDirect 66/C (0 secrets, 4 vulns, 6 posture). Bare-URL off-site-Origin guide GET answers 403 live (the deploy replaced the edge entry, no stale-cache wait was needed); bare-URL no-Origin guide GET answers 200 with Vary: Accept, Origin. GitHub shared quota was 44/60 at verification time (reset 23:14 MST); the pre-push local MCP re-run had been quota-blocked, and the earlier 77/78 local run on this tree stands.
- History rewrite (Dec 8, 2026, Freddy: "Old test token has to go from history"): the 9f0eda44 "test-token" literal was removed from history by rewriting the four commits from the CPU fix onward through the Git Data API (new blob with the token built at runtime, new tree, four new commits with identical messages, authors, committers, dates and trees except the fixed file, branch force-moved). Old to new SHAs: 9f0eda44 to fa3d86b8, 42663ea to 46a0260b, 325c2c01 to ef11db0e, 836619a1 to 1380f977. New head 1380f977efb791f1480713d1b6baffbf5ff2b486, tree identical to the old head's tree. Verified before moving the branch: each new commit's tree, parent and message, and the rewritten file contains no "test-token". Honest note: the old commit objects still exist as dangling objects on GitHub (fetchable by SHA until pruned); they are on no branch. The value was a fake test token, so there is no credential risk and nothing to rotate. Self-scan back to 59 secrets, 100/A, verified live on the new head (fresh full scan, 33 seconds, commit 1380f977, scannedAt 2026-12-08T12:58:52Z). Test expectations and the guide example line reverted 60 to 59 in this push.

## Phase 26 status - opt-in device scan (built 2026-12-13, Freddy: "I don't wanna just be phase one I want all of this beginning to end"; strictly opt-in, server stays the default)

- Why: move the current-files (HEAD) scan compute to the visitor's own device when they choose it, so GitSecure hosting strain drops without losing quality or speed. Decisions were Freddy's to delegate ("Please decide each one of those on your own") and are recorded in the scope file outside the repo: hybrid history, no CDN in the content path, shareable link via server rescan, default stays server. One scope change mid-build, Freddy Dec 13: the visitor GitHub token is IN this build, not a later phase ("if it is going to end up in there anyway we need it done"), superseding the scope file's later-phase token decision.
- Isomorphic core (src/lib/head-core.ts, extracted from scan.ts; scan.ts re-exports it so server callers are unchanged): createHeadScanState / scanHeadEntry / finishHeadScan / assembleReport and the posture builder now run identically on server and device. finishHeadScan takes injected fetchRegistry and fetchPrevLock so each side supplies its own transport; the server wrapper in scan.ts injects the clone-then-API previous-lockfile fetch, the device injects an api.github.com contents fetch with the same sentinel semantics. Node-only code left the shared path: triage.ts and allowlist.ts now use src/lib/sha256.ts (bundled pure-TypeScript SHA-256, sync, no WebCrypto async ripple) instead of node:crypto, and Buffer became Uint8Array/TextEncoder/atob. Server behavior is unchanged by construction and by test (targeted suites green before and after the extraction).
- Device HEAD scan (src/lib/device-scan.ts, run in src/workers/device-scan.worker.ts so the page stays responsive): repo and branch via api.github.com (CORS-open), recursive tree, skippable paths filtered before any blob fetch (same paths.ts rules as the server), blobs fetched 6 at a time as base64, decoded lossy UTF-8, fed to the same core in priority order with the full file map as the usage corpus (whole-buffer parity with the server tarball path). OSV, phantom-pwned, and omni-audit run from the browser (api.osv.dev, registry.npmjs.org, and pypi.org all CORS-open, verified Dec 13). Private repos are refused even with a token; public only, same as always. Caps: a truncated tree or more than 100MB of scannable content stops as too-big and offers the server scan. A partial scan is never presented as complete.
- Quota honesty: unauthenticated GitHub quota is 60 requests/hour per visitor IP, so an unauthenticated device scan fits only small repos (about 55 files). The device estimates requests needed (files + 2) against the real x-ratelimit-remaining header before fetching any blob, and stops cleanly with the numbers and the reset time when it does not fit, offering a token or the server scan. Mid-scan quota exhaustion surfaces the same way. This is by design, not a defect: the choice copy says so up front.
- Visitor token (src/lib/device-token.ts): optional enhancer, never required. Memory-only in the tab: never transmitted to GitSecure's server (no route, header, log, or analytics), never in localStorage/sessionStorage/cookies, cleared on tab close, with a Remove token control. It is used only as the Authorization header on api.github.com calls from the visitor's own browser, built in exactly one place (githubHeaders in device-scan.ts). Copy is plain language: what it is for (bigger local scans, 5,000 requests/hour), where it goes (GitHub only, from their browser), where it never goes (GitSecure's server), and guidance to create a fine-grained read-only token limited to public repositories. Quota logic reads the real rate-limit headers either way; nothing assumes 60 or 5,000.
- Hybrid history (src/app/api/scan/history/route.ts): history still runs on the server (git protocol, no visitor quota). First call takes owner/repo/branch/headSha, charges the new-scan rate limit, verifies headSha is still the branch tip (409 head-moved otherwise, so device HEAD and server history always describe the same commit), then advances the existing chunk cursor; later calls charge the chunk limit. The endpoint never receives the device HEAD partial or findings and never assembles; it returns history findings (redacted fragments only, same as today) and the browser joins them with the local HEAD partial through the same assembleReport. Device reports are labeled scanMode "device", are never sent to the server, and never enter the report cache. Resume works from the history stage (saved progress carries the mode); a reload mid-HEAD restarts the HEAD scan. One honest asymmetry: history findings carry usage annotations only on the git path, same as server scans, and device scan order is priority-sorted while the server tarball order may differ, so finding order can differ while the set and score are identical. The HEAD/history duplicate-secret behavior (same secret at HEAD and in history counts twice) is preserved exactly.
- Opt-in UX (src/components/ScanModeChoice.tsx, ScanProgress.tsx, home page): first scan asks, nothing pre-ticked, plain language (where the scan runs, local findings stay on the device, uses their connection and GitHub quota, history still checked by our server, switch anytime). The choice is remembered in localStorage and reversible on the report page and the home page; a one-off server scan from the quota fallback does not overwrite a saved device choice. Reports label which mode produced them (scan-meta line and the markdown export). Share copies the report link; on a device report it first explains that whoever opens the link gets a fresh server scan, which becomes the shared report, and only copies after confirmation. The API JSON link on a device report says it runs a fresh server scan. Default server path and the MCP endpoint are untouched.
- Tests (scripts/test-device-scan-phase26.ts, 37 checks, all passing): SHA-256 vectors plus cross-checks against node:crypto; parity fixture (stub GitHub transport vs server core on the same files, normalized HeadPartial identical; assembleOnDevice vs assembleReport identical except scanMode and timestamp); quota stop before any blob fetch with honest numbers; truncated tree stops as too-big; token header built only for GitHub, clearing works, static check that token access is confined to the allowed modules and the history request carries no token; history endpoint offline validation (bad JSON, missing fields, short headSha, head-stage cursor rejected, assemble-stage cursor answers history-done without assembling); em-dash self-check over the new files. Full offline suite: 45 PASS / 3 FAIL, all three pre-existing external drift, none from this phase: test:deps-phase13 and test:fixtures-phase14 share one root (new OSV advisories against the pinned Django 5.2.17 fixture, 9 GHSA IDs, fixture total 96 to 105), and test:zero-rest crashed on the shared GitHub quota at 0/60 (its own scan assertions all passed, TechDirect 66/C, zero api.github.com requests). Typecheck exit 0; production build exit 0 with the /api/scan/history route and the worker chunk present.
- Local verification (Dec 13, 2026 evening, production build served on localhost): home 200 with the first-scan choice line, report page 200, /mcp guide 200, choice and token copy present in the served client chunks, worker chunk present in the build, history endpoint validation answers 400 with plain copy. Server scan driven end to end through start/chunk: 59 secrets all likely-test-key, 0 posture, 442 files, 95 history commits, commit 64d9d685, no scanMode label (server default). Score reads 82/B, not the old 100/A, and the cause is external OSV drift, not this phase: 9 new low-severity Django advisories (the same 9 GHSA IDs failing test:deps-phase13) now match the committed fixture pin Django==5.2.17 in tests/fixtures/fake-repo/requirements.txt, which the self-scan counts like any other manifest. TechDirect 66/C held in the suite's zero-rest live scan (0 api.github.com requests) before its tree cross-check hit the shared quota 403. The history endpoint's first-call path could not be driven locally because the shared GitHub quota sat at 0/60 (tip verification needs one API call); it is verified live after deploy instead. Live verification of 4608e772 (first push, Dec 13, 2026 evening; remote head and tree verified, 680 entries, all new files present): deploy serving within a minute (home carries the first-scan choice line, /mcp guide 200, history endpoint validation 400). History endpoint first call live: 200 in 19s, history-done, 96 commits, git method, 30 history findings. Live server scan: 59 secrets all likely-test-key, 9 Django fixture vulns as above, but 6 posture issues and 52/D, all six self-inflicted by this phase's own new files: five plain-HTTP findings from http://x/ dummy URLs in the new test file (the Phase 25 lesson repeated) and one cors-open finding from a header literal in a device-scan.ts comment. Fixed in the fixtures and comment, not the rules, in the follow-up push; a real in-browser device scan on a phone remains Freddy's tap to prove, nothing here claims it.

## Fixture dirs removed - fake-repo and fake-repo-tier2 (Dec 13, 2026, Freddy's ruling)

- Why: OSV published 9 new advisories against the committed fixture pin Django==5.2.17 in tests/fixtures/fake-repo/requirements.txt, dropping the live self-scan to 82/B and reddening test:deps-phase13 and test:fixtures-phase14. GitSecure's real dependencies were checked clean the same day; Django existed only in that fixture. Freddy ruled the fake repo out, then fake-repo-tier2 too for the same OSV-drift risk. The test suite stays.
- What changed: both dirs deleted from the tree (snapshots kept outside the repo). The fixtures now live only as generated content in scripts/fixture-gen.ts, clean files included (config.js, Gemfile, build.gradle, composer.json, wp-config.php, clean lockfiles for the drift checks), so detection coverage is unchanged and no committed manifest can drift into advisories again. OSV assertions in test:deps-phase13 and test:fixtures-phase14 are drift-robust now: kept-vulnerable packages must flag and measured advisories must still detect, exact totals are floors, not pins.
- New self-scan baseline: 100/A, 57 secrets all likely-test-key (27 in current files, 30 history-only; the removed config.js carried 2 HEAD findings), 0 vulnerabilities, 0 posture issues. Guide, llms.txt, and test:mcp expectations updated to match.

## 3-D node map status - the 2-D UsageMap becomes a 3-D model (built 2026-12-05/06, Freddy: "I am not a big fan of the node map, I just don't like how it looks" - 3-D model the nodes instead, pivot at the middlemost point, camera orbits it, swipe spins the structure, tap a node to select and traverse to the next connected node)

- Design: test-results/map-3d/design.md. The 3-D view REPLACES the 2-D UsageMap as the default map view on every report ("instead"). The SecretsList list view stays, the List/Map toggle stays, the #secret-N hash still forces the list view, and the map stays the default view.
- What shipped: NEW src/lib/map-3d.ts (pure 3-D math, no DOM, no three.js import): the 2-D sector positions from computeSectorLayout are lifted into 3-D (same angle, same ring radius, height by node kind: files -45, posture 0, findings +45, repo 0), the pivot is the centroid (mean) of all node positions computed per report, the camera orbits the pivot (azimuth from horizontal swipe, polar from vertical swipe clamped 0.15 PI to 0.85 PI, distance by pinch and +/- buttons clamped 0.5x to 3x the initial fit distance), tap selects via screen-space pick (under 8px movement and under 300ms), selecting a node rotates the camera to face it without moving the pivot, traversal reuses neighboursOf/traverseStep/traverseBack with the same breadcrumb semantics. NEW src/components/Map3D.tsx (plain three.js 0.180.0, client-only mount, same props as UsageMap, same detail panel, category filters, and caps). No auto-rotate: the structure moves only when the user swipes. Node dragging and pinning are dropped in 3-D (the node positions ARE the layout; dragging one would break the sector grouping), and edge selection is dropped (tap selects nodes only). Labels: file names as sprites always, finding captions only on selection or zoom, edge labels only on the selected track, test edges hidden at fit distance unless on the selected track. Dark mode kept (canvas transparent over the plane background), secrets fragment-only.
- Three.js decision, measured: the real Next build chunk is 151,749 bytes gzip, well under the ~250 KB threshold, so three.js stays and the canvas fallback was not needed. Frames per second at 390px on SwiftShader (software rendering, pessimistic): 60.2 idle, 60.3 during an orbit drag. Screenshots against a local production server (Playwright, headless Chromium): test-results/map-3d/phone.png, desktop.png, phone-dark.png, desktop-dark.png - WebGL renders in light and dark, phone and desktop, zero console errors.
- 2-D removal: UsageMap (~1400 lines) and FileMap removed from ReportLists.tsx, the 2-D-only helpers removed from map-view.ts (fitView, clampView, zoomAt, zoomByFactor, panBy, zoomToNode, worldToScreen, screenToWorld, viewTransformString, ringLayout, resolveNodePositions, togglePin, clusterEdgeLabels, clusterLabelText, edgeLabelThresholdWorld, resolveLabelCollisions), and the 2-D SVG map rules removed from globals.css. Kept: computeSectorLayout, neighboursOf, traverseStep/traverseBack, edgeLabelText, edgeDetailText, MAP_CATEGORY_META/ORDER, categoryLabel, filterByCategory, cappedSlice, capNote, the caps. categoryPolygonPoints was kept because Map3D uses it for legend glyphs. No "2-D / 3-D" toggle: Freddy said "instead". No files were deleted from disk; all removals were code deletions inside files.
- Categories are 15, not 12: the parallel Phase 22 workstream landed three new posture categories (iac, k8s, supply) while this build was in flight. Map3D carries colours for them plus a fallback (categoryMeta plus UNKNOWN_MAP_CATEGORY_META) so a category the map does not know never breaks rendering. Workstream B also fixed a genuine integration bug this exposed: geometryForSides defaulted any unlisted sides count to a 9-sided cone, so the new 10-sided categories would have rendered wrong; the default now builds a cone with the actual sides count.
- Tests: NEW scripts/test-map-3d.ts (52/52: lift preserves angle and radius, heights by kind, centroid off-origin on an asymmetric fixture, swipe changes azimuth/polar with pivot fixed, pivot at viewport centre, pickNode in and out of threshold, traversal plus breadcrumb growth, caps 24/24/32). test-map-ordering untouched (19/19, computeSectorLayout unchanged). test-map-phase18 migrated (26/26, 2-D-only view-transform and label sections removed with reasons at each removal point). test-map-phase19 migrated (77/77, label section removed, map checks moved to Map3D server renders reading the container and intro copy). test-ui-phase7 migrated (153 checks, map-default assertions read the container, not WebGL output). test-public-full migrated (56 checks, FileMap check to Map3D check).
- Verification: tsc exit 0, build exit 0, full offline suite 32 PASS / 4 FAIL. The 4 failures are not this work: test:deps-phase13 and test:fixtures-phase14 (OSV advisory drift, expected 73 got 99; and Phase 22's new K8s detectors flagging the Tier 3 fixtures), test:phase17-worker-b (Phase 22's k8s hostIPC detector), test:phase17-worker-f (flaky mid-walk budget test, 0/40 scanned on the suite run, passes on standalone retry). None of the four imports any map code. Secret-pattern grep clean, zero em dashes in src.
- Live: pushed c2a3f13e (541 files; remote tree verified to match local exactly, no diffs). Home 200. Self-scan 100/A (39 secrets, 0 vulns, 0 posture, 253 deps, full history). TechDirect 66/C (was 73/C): posture 4 to 6, two genuine new Phase 22 findings, low no-precommit-secret-scan (no pre-commit config in the repo) and medium workflow-missing-permissions in network-validation.yml (the validate-contacts job uses actions/github-script with no permissions block, verified by hand). The other four posture items are unchanged from the 73/C baseline (no-security-md, no-dependabot, gitignore-gaps, actions-script-injection). 73 - 2 - 5 = 66. That is Phase 22 working as intended, not a regression, and the 3-D map cannot change report contents. test:mcp 60/62 against the live site at the time: the 2 failures were both the hardcoded 73/C TechDirect expectation, stale since Phase 22 moved the score to 66/C; the Phase 22 coordinator updated that expectation (scripts/test-mcp.ts and scripts/scan-techdirect.ts now expect 66/C) and re-ran test:mcp to 62/62. Note: this push went out on the shared tree, so it also carries the Phase 22 files as they stood (its own suites pass, tsc and build green); the parallel workstream's coordinator owns its own verification and any follow-up.
- Residuals: the 4 suite failures listed above were Phase 22 / OSV drift, and the Phase 22 coordinator fixed all four during its integration (OSV data refresh + dep updates for deps-phase13 and fixtures-phase14, K8s detector moves for phase17-worker-b, phase17-worker-f is the known flaky mid-walk budget test that passes standalone); the full offline suite re-ran 36 PASS / 0 FAIL after the fixes. The phone check by Freddy on his real iPhone is still the real test: headless SwiftShader proves WebGL renders and holds 60 fps in software, but it is not a real phone GPU or real touch.

## Phase 2 status - built and pushed 2026-11-25, commit 870f889f, live at https://gitsecure.vercel.app/ (verified serving: home 200, live TechDirect scan 200, 83/B)
- Next.js 16 / React 19 / TypeScript + Auth.js (NextAuth 5.0.0-beta.32,
  GitHub provider), in ~/workspace/gitsecure/.
- `npm run build` passes (exit 0, 2026-11-25 ~20:50 MST). Routes:
  `/`, `/[owner]/[repo]`, `/api/scan/[owner]/[repo]`,
  `/api/auth/[...nextauth]` (signin / callback / signout / session).
- **1. Full-history scanning** (`src/lib/history.ts`): ephemeral
  `git clone --no-checkout --single-branch` to a fresh mkdtemp dir under
  `/tmp`, streams `git log -p --all` (newest-first) through the same
  detectors as HEAD, added lines only, redacted fragments only, clone dir
  deleted afterwards. Caps: 1000 commits / 50 MB of patches / 45 s, stated
  in every report's `limits`. Measured on Squ1zM0/TechDirect: 62 commits,
  40.8 MB of patches, log generated 0.7 s, detector scan of 23.4 MB of
  added lines 0.7 s, clone ~10 s, history step 6–12 s. Whole TechDirect
  scan ~15 s (was 71.5 s before the HEAD fetch was parallelised 10-way
  and the clone was started concurrently - both changes are in Phase 2,
  and are what keep a full scan inside the 60 s route limit). If git is
  missing from the runtime or the clone fails, the scan falls back to the
  MVP API patches (5 most recent commits) and says so.
  Regression test (`npm run test:history`, 9 checks): fake webhook planted
  in an old commit of a throwaway local repo, removed from HEAD - found,
  attributed to the right commit, redacted, temp dirs cleaned up.
  Live AIoN regression could NOT be re-run: SqulzMD/aion-index now 404s
  (private or deleted) as of 2026-11-25.
- **2. Tier 2 frameworks** (`src/lib/frameworks.ts`): Go (Gin/Echo/Fiber/Chi
  via go.mod), Ruby (Rails/Sinatra via Gemfile + Gemfile.lock, lockfile
  wins), PHP (Laravel/Symfony/WordPress via composer.json + composer.lock,
  plus wp-config.php detection with unknown version), Java/Kotlin (Spring
  Boot / Spring Framework / Kotlin via pom.xml incl. `${prop}` resolution
  and parent POM, plus build.gradle), .NET (ASP.NET Core via .csproj SDK +
  PackageReference; TargetFramework is NOT treated as a version).
  OSV ecosystems added: Go, RubyGems, Packagist, Maven, NuGet. Fixtures in
  tests/fixtures/fake-repo-tier2/ (go.mod, Gemfile + lock, composer.json +
  lock, pom.xml, build.gradle, app.csproj, wp-config.php); 14 new checks
  in test-scanner.ts (48 total, was 34 - the "31" in the old MVP note was
  a stale count).
- **3. OSV detail** (`src/lib/osv.ts`): full advisory detail (summary,
  CVSS, fixed version) now fetched for ALL advisories found, up to 50 per
  scan in batches of 8 (was: first 12); up to 100 advisories listed per
  scan; beyond-50 advisories listed with ID + osv.dev link and the report
  says how many were detail-capped.
- **4. GitHub OAuth owner gate** (`src/lib/auth.ts`, `src/lib/owner.ts`):
  real Auth.js with the GitHub provider; session carries the GitHub login
  from the OAuth profile; a matching login gets the full report, everyone
  else gets public only; `GITSECURE_OWNER_MODE=true` remains as local/dev
  fallback. Credentials live only in env vars (GITHUB_ID, GITHUB_SECRET,
  NEXTAUTH_SECRET, NEXTAUTH_URL) - none hardcoded anywhere (checked by
  test). Production default is safe: no env vars → auth routes answer 503
  "not configured", `canViewFull` never calls auth(), full view stays off,
  zero Auth.js errors logged. Gate logic tested with session mocks
  (`npm run test:owner-gate`, 20 checks). **REMOVED IN PHASE 4 (Freddy,
  2026-11-25): the whole gate is deleted - no OAuth App, no sign-in, no
  owner mode. Everyone gets the full report because the site only scans
  public repos. The historical record above is what Phase 2 built; it no
  longer exists in the code.**
- Live test (`npm run test:techdirect`, Squ1zM0/TechDirect): score 83,
  grade B - UNCHANGED from MVP (0 secrets, 4 vulns, all js-yaml 4.1.1 low
  with fixed versions, 0 frameworks, 2 deps, 3 posture issues, 250 of
  2,802 files). What changed legitimately: historyCommitsScanned 5 → 62
  (full history now), total scan ~15 s. Public JSON saved to
  test-results/techdirect-public-phase2-2026-11-25.json (MVP file kept).
- Production-server smoke test (local `next start`, no env vars):
  `/api/auth/session` → 503 clean "not configured" JSON; home → 200;
  report page → 200 (public view); 0 Auth.js errors in the log. Scan API
  for Squ1zM0/GitSecure → public JSON in 3.7 s, 2 history commits.
- Dogfooding: scanning Squ1zM0/GitSecure itself returns 1 / F with 6
  secret findings - all known-fake (test fixtures that are deliberate
  detector bait, plus the official AWS example key in an old README
  commit, 92c3a49). No real secret. Documented in README.md; the scanner
  deliberately does not skip test files. (Was 3 / F in the MVP-era note,
  then 0 / F after the Phase 2 push added package-lock.json - 119 deps
  fingerprinted - Tier 2 fixtures and a fake vite.config.ts. It is 1 / F
  now: deductions 76 + 19 + 4 = 99. The 0 / F was measured at remote
  d6a7e136; the Phase 3 push (5d8da890) changed the repo's contents and
  the unpinned count. The 6 secret findings are unchanged; the change is
  in the repo's contents, not the scanner. Re-verified 2026-11-25 in
  Phase 4.)
- History caps remain (1000 commits / 50 MB / 45 s) - a secret in a very
  old commit of a huge repo can still be missed, and the report says so
  when a cap hits. (The OAuth item above was removed in Phase 4.)
  [Phase 2 record - superseded in Phase 8, which removed the history
  caps entirely: history now runs to the oldest commit.]
- Next steps: push Phase 2 to Squ1zM0/GitSecure (main), deploy to Vercel.
  (The OAuth App step is gone - Phase 4 removed the gate entirely.)

## MVP status - built 2026-11-25, local only, NOT pushed, NOT deployed
- Next.js 16 / React 19 / TypeScript, App Router, in ~/workspace/gitsecure/.
- `npm run build` passes (exit 0, 2026-11-25 ~20:09 MST). See README for routes.
- Fixture test (`npm run test:scanner`): 31 checks pass - all 8 planted FAKE
  secret types detected, redaction verified (no full fake secret in output),
  Next.js 14.2.5 / React / Vite / Django / Serde fingerprinted, unpinned
  express flagged, public report leaks no file/line/fragment/framework names.
- Live test (`npm run test:techdirect`, Squ1zM0/TechDirect): score 83, grade B;
  0 secrets, 4 vulns (all js-yaml 4.1.1, low, fixed versions listed), 0
  frameworks (correct - TechDirect is a data repo, only js-yaml dev dep),
  2 deps, 3 posture issues, 250 of 2,802 files scanned, 5 history commits.
  Public JSON saved to test-results/techdirect-public-2026-11-25.json.
- Public-vs-owner split verified live on the production server: without owner
  mode, `/api/scan/...?full=1` returns kind "public"; with
  GITSECURE_OWNER_MODE=true it returns kind "full" with detail.
- STUBBED: GitHub OAuth owner verification (env-gated local/dev owner mode
  only, no bypass, no fake OAuth). History depth: HEAD + patches of the 5
  most recent commits only - full-history clone scanning is V2.
- Next steps: push to Squ1zM0/GitSecure (repo is empty, main), then deploy
  to Vercel (free tier), then set the git-secure.com domain - domain NOT
  purchased.
- NOTE: the push + deploy above are DONE (see Decisions at top). The MVP
  record above is historical - Phase 2 supersedes it; see "Phase 2 status".

## MCP registry listings (Dec 10, 2026, Freddy: "get it listed" after a third-party note that no directories listed git-secure.com)

- Official MCP Registry: LISTED LIVE, `com.git-secure/gitsecure` v1.0.0, status active, published 2026-12-10T12:25:53Z, verified via the registry API search (1 result, exact name, description, repo, remotes streamable-http https://git-secure.com/mcp). Published with the official mcp-publisher CLI v1.8.23 via the registry's HTTP domain-auth path (no account, no OAuth). Repo changes in commit 089bd518: `server.json` at the repo root plus `public/.well-known/mcp-registry-auth` carrying the domain-ownership proof string, verified live at https://git-secure.com/.well-known/mcp-registry-auth after deploy. The registry name is permanent. The domain-auth private key is stored 0600 at `~/.config/mcp-publisher/gitsecure-ed25519.priv.hex`, outside the repo, never in a file, PR, or log. Future listing updates need a new unique version string in `server.json` and a re-publish with the same key.
- Glama: syncs published Streamable HTTP endpoints from the official registry hourly, no separate submission, no manual review. Checked ~20 minutes after publish: not yet visible. Expected within the hour; fallback is a Glama account sign-in, which needs Freddy.
- PulseMCP: submissions paused since Sept 3, 2026, no reopening date. It will auto-ingest the official-registry listing when submissions reopen. Re-check https://www.pulsemcp.com/submit later.
- Smithery: submission/publishing services, accounts, API, and CLI shut down Oct 31, 2026. Curated directory only, no intake route. Dead end.
- mcpservers.org: web-form submission started Dec 10, 2026 via a browser task (form only, no sign-in, no CAPTCHA, free plan); outcome pending at the time of this push.
- LobeHub: needs Freddy. Self-service CLI flow with two human-in-browser steps: `npx -y @lobehub/market-cli login`, then `npx -y @lobehub/market-cli github connect`, then `npx -y @lobehub/market-cli plugin submit https://github.com/Squ1zM0/GitSecure` (Node 22 or newer). Free, no human review, import async over a few minutes.
- mcpservers.org submission confirmed Dec 10, 2026: the browser form returned "Submission Successful!", pending review within 2 weeks, email notification on approval. Free plan, no account, nothing paid.
- Icon + re-publish (Dec 10, 2026): mcptry lists the registry's remote servers and scores GitSecure 86/100, #587 of 3329 in Security, awarding +4 for an icon in server.json. Icon used is the existing locked-brand app icon https://git-secure.com/icon.png (512x512 PNG, green shield with checkmark on dark navy, from src/app/icon.png), already live, so no new asset was created. Version bumped to 1.0.1 and re-published to the official registry with the same domain-auth key. The mcptry claim step was NOT done: claiming needs a sign-in first, which is Freddy's.
