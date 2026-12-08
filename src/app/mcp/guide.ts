// The /mcp guide page (SEO fix, Dec 2026): the same URL is both the
// MCP server endpoint and a human-readable page. A GET that asks for
// text/html gets this full HTML guide; every other GET goes to the MCP
// transport (see src/app/mcp/route.ts). The guide is written for an AI
// assistant that has never seen the site: it tours the whole website
// beginning to end, with the exact tool names, routes, and promises,
// all read from the real code (page.tsx, McpSection, ReportView,
// ScanProgress, mcp.ts, the scan routes, sitemap.xml). The config
// snippets come from mcp-config.ts, the same source as the home page,
// so the two can never drift apart. No em dashes in this file.
import { MCP_PLAIN_LINE, MCP_SNIPPETS, MCP_URL } from "@/lib/mcp-config";

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function snippetBlock(id: string, client: string, where: string, json: string): string {
  return (
    `<div class="snippet" id="snippet-${id}">` +
    `<p><b>${client}</b> <span class="muted small">- ${escapeHtml(where)}</span></p>` +
    `<pre>${escapeHtml(json)}</pre></div>`
  );
}

/** The full standalone HTML document for GET /mcp with Accept text/html.
 *  Self-contained (inline CSS mirroring globals.css, light and dark via
 *  prefers-color-scheme) because the /mcp route is a route handler, not
 *  a Next page, so it cannot use the app layout. */
export function renderMcpGuideHtml(): string {
  const snippets = MCP_SNIPPETS.map((s) => snippetBlock(s.id, s.client, s.where, s.json)).join("\n");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GitSecure MCP - guide for AI assistants</title>
<meta name="description" content="GitSecure is the security mirror for GitHub. This page is the complete guide for an AI assistant: what the site scans, every route, the four MCP tools, how to read a report, and how to connect at https://git-secure.com/mcp.">
<link rel="canonical" href="https://git-secure.com/mcp">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebPage","description":"Complete guide to GitSecure for AI assistants: every route, the four MCP tools, how to read a report, and how to connect.","name":"GitSecure MCP guide","url":"https://git-secure.com/mcp"}</script>
<style>
:root { color-scheme: light; --bg: #f6f6f3; --surface: #ffffff; --surface-muted: #efefeb; --text: #1a1a18; --muted: #5b5b55; --line: #e0e0da; --accent: #0b6e4f; --accent-ink: #095c42; --accent-soft: #e2f2ea; --code-bg: #111311; --code-text: #d8ffd8; }
@media (prefers-color-scheme: dark) { :root { color-scheme: dark; --bg: #141514; --surface: #1e1f1e; --surface-muted: #262726; --text: #f0f0ec; --muted: #b3b3aa; --line: #343633; --accent: #4cc38a; --accent-ink: #7ed6a8; --accent-soft: #16382a; --code-bg: #111311; --code-text: #d8ffd8; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; line-height: 1.6; }
a { color: var(--accent-ink); text-underline-offset: 2px; }
.topbar { display: flex; align-items: baseline; gap: 10px; padding: 14px 20px; border-bottom: 1px solid var(--line); background: var(--surface); }
.brand { display: inline-flex; align-items: center; gap: 8px; font-weight: 700; font-size: 1.15rem; color: var(--text); text-decoration: none; }
.tagline { color: var(--muted); font-size: 0.95rem; }
.container { max-width: 860px; margin: 0 auto; padding: 28px 20px 60px; }
.card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 20px 22px; margin: 18px 0; }
h1 { font-size: 1.9rem; line-height: 1.25; margin: 0.4em 0 0.3em; }
h2 { font-size: 1.3rem; margin: 1.4em 0 0.5em; }
h3 { font-size: 1.05rem; margin: 1.2em 0 0.4em; }
p { margin: 0.6em 0; }
ul, ol { margin: 0.6em 0; padding-left: 1.4em; }
li { margin: 0.3em 0; }
code.inline { background: var(--surface-muted); padding: 1px 6px; border-radius: 6px; font-size: 0.92em; }
pre { background: var(--code-bg); color: var(--code-text); padding: 14px 16px; border-radius: 10px; overflow-x: auto; font-size: 0.88rem; line-height: 1.5; }
.muted { color: var(--muted); }
.small { font-size: 0.88rem; }
.lede { font-size: 1.1rem; }
.endpoint { background: var(--accent-soft); border: 1px solid var(--line); border-radius: 10px; padding: 12px 16px; }
.endpoint code { font-size: 1.05rem; }
.toc { columns: 2; }
.toc li { margin: 0.15em 0; }
.footer { border-top: 1px solid var(--line); padding: 20px; color: var(--muted); font-size: 0.9rem; }
.footer p { max-width: 860px; margin: 0.5em auto; }
table { border-collapse: collapse; width: 100%; font-size: 0.95rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
</style>
</head>
<body>
<header class="topbar">
<a href="/" class="brand"><img src="/logo-mark.svg" alt="" width="26" height="26">GitSecure</a>
<span class="tagline">is this repo safe?</span>
</header>
<main class="container">
<h1>GitSecure MCP: guide for AI assistants</h1>
<p class="lede">This page is two things at once. For an AI assistant, it is the complete guide to GitSecure: what the site does, every route, the four MCP tools, and how to read a report. For an MCP client, this same URL is the server endpoint. If you are a client, POST here. If you are reading this page, start at the top and work down: it tours the whole site beginning to end.</p>
<div class="endpoint"><p><b>MCP server endpoint:</b> <code>${MCP_URL}</code></p><p class="small muted">Streamable HTTP transport, stateless, no session. MCP clients use POST. A plain GET that asks for HTML returns this page; any other GET goes to the MCP transport, which answers 406 because a stateless server holds no stream open. The alias <code>https://git-secure.com/api/mcp</code> serves the same endpoint for clients that expect an /api path.</p></div>
<nav class="card" aria-label="On this page">
<h2>On this page</h2>
<ol class="toc">
<li><a href="#what-it-is">What GitSecure is</a></li>
<li><a href="#promise">The promise</a></li>
<li><a href="#start-here">Start here: scan a repo</a></li>
<li><a href="#site-map">Every route on the site</a></li>
<li><a href="#read-a-report">How to read a report</a></li>
<li><a href="#what-it-checks">What a scan checks</a></li>
<li><a href="#mcp-tools">The four MCP tools</a></li>
<li><a href="#connect">Connect your assistant</a></li>
<li><a href="#big-repos">Big repos and long scans</a></li>
<li><a href="#limits">Limits and errors</a></li>
<li><a href="#examples">Example reports</a></li>
<li><a href="#crawlers">For crawlers and site builders</a></li>
</ol>
</nav>

<section id="what-it-is">
<h2>What GitSecure is</h2>
<p>GitSecure is the security mirror for GitHub. Take any public repo, swap <code class="inline">github.com</code> for <code class="inline">git-secure.com</code>, and get a plain-English security report. No install, no sign-up, no login. The home page says it in one line: "Is this repo safe?"</p>
<p>Example: <s>github.com/Squ1zM0/GitSecure</s> becomes <a href="/Squ1zM0/GitSecure">git-secure.com/Squ1zM0/GitSecure</a>.</p>
<p>Everyone gets the full report: the score (0-100) and counts, plus the full detail, file names, line numbers, redacted secret fragments, framework versions, and vulnerability IDs with the version that fixes each one. That works because the repo is public: the detail is information already public in the repo.</p>
</section>

<section id="promise">
<h2>The promise</h2>
<ul>
<li><b>Public repos only.</b> GitSecure scans public GitHub repos. A private repo is never scanned: the scan answers "Repository not found (or it is private)" in plain English.</li>
<li><b>No sign-up, no login.</b> There is no account flow anywhere on the site. The full report is available to anyone, including MCP clients.</li>
<li><b>Secrets are never shown in full.</b> A finding carries a redacted fragment only, never the whole secret value.</li>
<li><b>Secrets are never stored in full.</b> A finished report is cached for up to 7 days for the exact repo version it was scanned from, holding only the redacted fragments the report already shows. A scan in progress keeps its partial findings in a short-lived server store (redacted fragments only), deleted when the scan finishes or after 7 days. A restart never loses a scan.</li>
<li><b>Secrets are never live-validated.</b> GitSecure never tries a key against a live service to see if it works.</li>
<li><b>Not a replacement for GitHub Advanced Security.</b> GitSecure is a public mirror and a triage aid, not a replacement for GitHub's own security tooling.</li>
</ul>
</section>

<section id="start-here">
<h2>Start here: scan a repo</h2>
<p>On the <a href="/">home page</a>, type a repo as <code class="inline">owner/repo</code> and press "Scan repo". You can also paste a full URL: a github.com URL or a git-secure.com URL, with or without a trailing path (such as /tree/main), a trailing slash, or a .git suffix. The form takes the first two path segments, so a pasted issue or file URL still lands on the right repo. A bare owner/repo with extra segments is treated as a typo, not guessed.</p>
<p>Owner and repo names can only use letters, numbers, dots, hyphens, and underscores. Anything else is rejected with a plain-English error before any scan starts.</p>
<p>After you submit, the report page opens immediately and shows live progress while the scan runs. Small repos usually take 15-30 seconds; a large repo with a long history takes several minutes. See <a href="#big-repos">Big repos and long scans</a> for how the progress works.</p>
</section>

<section id="site-map">
<h2>Every route on the site</h2>
<table>
<tr><th>Route</th><th>What it is</th></tr>
<tr><td><a href="/">/</a></td><td>Home page: the scan form, what the scan checks, what you get, and the MCP section with setup snippets.</td></tr>
<tr><td><a href="/Squ1zM0/GitSecure">/{owner}/{repo}</a></td><td>Report page for one public repo. Opens the progress view immediately, then shows the finished report. Example: <a href="/Squ1zM0/TechDirect">/Squ1zM0/TechDirect</a>.</td></tr>
<tr><td><a href="/mcp">/mcp</a></td><td>This page for browsers and agents (GET with Accept text/html), and the MCP server endpoint for clients (POST). The canonical MCP URL.</td></tr>
<tr><td><a href="/api/mcp">/api/mcp</a></td><td>Alias for the MCP endpoint, for clients that expect an /api path. Endpoint only, no HTML page.</td></tr>
<tr><td><code>/api/scan/{owner}/{repo}</code></td><td>Full JSON report for a repo, no sign-in. Answers 200 with the finished report, or 202 with a cursor and partial results while the scan is still running; resume with ?cursor=. Accepts an optional ?historyFindings= parameter (base64url JSON, capped at 8 KB).</td></tr>
<tr><td><code>/api/scan/start</code></td><td>POST { owner, repo }. Runs the first chunk of a scan (the current-files step) and answers as newline-delimited JSON: progress lines, then a final line carrying the full chunk result.</td></tr>
<tr><td><code>/api/scan/chunk</code></td><td>POST { cursor, head, historyFindings }. Advances a scan by exactly one chunk and returns the partial results plus the next cursor, or the finished report. The server holds no state between calls: everything needed to continue lives in the cursor, and everything accumulated lives with the caller.</td></tr>
<tr><td><a href="/robots.txt">/robots.txt</a></td><td>Crawler rules. All crawlers are allowed, and the sitemap is listed here.</td></tr>
<tr><td><a href="/sitemap.xml">/sitemap.xml</a></td><td>Sitemap: the home page, this page, and five verified example reports.</td></tr>
</table>
</section>

<section id="read-a-report">
<h2>How to read a report</h2>
<p>Every report opens with a score hero: a dial with the score from 0 to 100, a grade chip, a one-line verdict, and a one-paragraph summary. The grade words are: A excellent, B good, C fair, D poor, F needs urgent attention.</p>
<p>Below the hero, count tiles show possible leaked secrets (with how many look like test keys), dependency vulnerabilities, frameworks detected, dependencies checked, posture issues, and files scanned. A line under the tiles gives the scan date and how many history commits were checked, newest first.</p>
<p>The sections, in order:</p>
<ul>
<li><b>Leaked secrets.</b> Every secret found, with file name, line number, and a redacted fragment. Each finding carries a triage verdict (likely-test-key, likely-genuine-leak, or uncertain) and a usage note (in use vs dead end). A likely-test-key deducts nothing from the score, an uncertain finding deducts at half weight, and a likely-genuine-leak, or a finding with no triage annotation, deducts at full weight. The report shows the breakdown and the score the old full-weight rule would have given, so the adjustment is always checkable.</li>
<li><b>Allowlist.</b> Shown only when the repo declares an allowlist file. Suppressed findings do not count toward the score and are listed nowhere else in the report, so the entries are listed here and nothing is hidden silently.</li>
<li><b>Frameworks.</b> What the repo is built with, with exact versions from lockfiles where possible. Unpinned versions are flagged; when a version cannot be determined, the report says so instead of guessing.</li>
<li><b>Dependencies.</b> Every dependency found, direct and transitive.</li>
<li><b>Dependency vulnerabilities.</b> Known flaws with a plain summary, a severity score, and the version that fixes each one. On a provisional report this section says "not checked yet" instead of showing 0, because the dependency check runs when the scan finishes.</li>
<li><b>Security posture.</b> Hygiene issues such as a missing SECURITY.md, no Dependabot config, .gitignore gaps, and risky GitHub Actions patterns.</li>
<li><b>About this scan.</b> The limits that applied to this scan, in plain English, plus a link to the full JSON report for the repo at <code class="inline">/api/scan/{owner}/{repo}</code>. The same detail as the page, no sign-in.</li>
</ul>
<p><b>Provisional score.</b> While a scan is still running, the page shows a provisional score that counts the current files only (secrets plus posture, no vulnerabilities yet) and says so next to the dial. A provisional score is never presented as finished: it updates when the rest of the scan finishes.</p>
<p><b>Download.</b> "Roll all into report" downloads the whole scan as Markdown.</p>
</section>

<section id="what-it-checks">
<h2>What a scan checks</h2>
<ol>
<li><b>Leaked secrets.</b> Discord and Slack webhooks, AWS keys, GitHub tokens, Stripe and OpenAI keys, database URLs, private keys, committed .env files, and hardcoded passwords. Checked in the current files AND in the full history (newest first), because deleting a file does not delete the commit it was in. There is no cap on the number of results in a report: every secret finding is listed.</li>
<li><b>Frameworks.</b> What the repo is built with (Next.js, React, Vite, Django, Flask, FastAPI, Rust crates, Go, Rails, Laravel, Spring, ASP.NET Core, and more), with exact versions taken from lockfiles where possible.</li>
<li><b>Dependency flaws.</b> Known vulnerabilities in direct and transitive dependencies, checked against OSV.dev, a free public database of known software flaws. Each one comes with a plain summary, a severity score, and the version that fixes it. The flaw check covers every pinned dependency, and full advisory detail is fetched for every advisory found.</li>
<li><b>Security posture.</b> Missing SECURITY.md, no Dependabot config, .gitignore gaps, risky GitHub Actions patterns (pull_request_target, write-all permissions, secrets echoed into logs, unpinned third-party actions, script injection, secrets passed to third-party actions), dangerous code patterns, insecure transport schemes (plain HTTP, unencrypted WebSocket, FTP, LDAP, git and telnet URLs in network calls), OAuth redirect and implicit-flow mistakes, weak TLS versions in code and in nginx, Apache, and load-balancer config, container hardening, exposed files, and install scripts.</li>
</ol>
<p><b>How history is scanned.</b> History is scanned newest first via the git protocol, falling back to the GitHub API if the git path fails. The report says which path was used and exactly how many commits were checked. Every file in the repo tree is scanned, manifests and configs first; binary, dist, node_modules, and .next paths are skipped because they are generated or vendored, not source files.</p>
<p><b>Secret usage.</b> Every secret finding carries a usage note, in use vs dead end: whether anything in the repo still references the key, by the key's own name (its variable or env name, key filename, or config key) and never by the secret value itself. A reference from non-test code means the key is in use and can upgrade a test-key verdict when it comes from production code; references from tests alone do not count as in use; a key nothing anywhere references is a dead end. For secrets found in history, usage is checked against the current files only.</p>
</section>

<section id="mcp-tools">
<h2>The four MCP tools</h2>
<p>The MCP server is named <code class="inline">gitsecure</code>, version 0.1.0. It offers four tools, all read-only. No tool accepts a <code class="inline">full</code> parameter: full detail is the default for everyone.</p>
<h3>scan_repo</h3>
<p>Run a live security scan of a public GitHub repo and return its full report. Parameters: <code class="inline">owner</code> (string, the GitHub owner, for example Squ1zM0) and <code class="inline">repo</code> (string, the repo name, for example TechDirect). Returns the full report: score, grade, counts, summary, and the full detail. A small repo takes about 15 seconds. A large repo keeps running in chunks: the tool answers with its live progress and a cursor instead of a report, and calling resume_scan with that cursor continues it. If the repo does not exist or is private, or GitHub's request limit is hit, the tool returns a plain-English error instead of a result.</p>
<h3>get_report</h3>
<p>Read (or refresh) the full security report for a public GitHub repo. Same parameters as scan_repo: <code class="inline">owner</code> and <code class="inline">repo</code>. It returns the cached report when the repo has not changed since the last scan, and runs a fresh live scan when it has. If a scan is already running, resume it with resume_scan and the cursor instead of starting over. Returns the same full report as scan_repo.</p>
<h3>resume_scan</h3>
<p>Continue a scan that is still running, from the cursor scan_repo or get_report returned. Parameters: <code class="inline">cursor</code> (string, required) and <code class="inline">historyFindings</code> (optional array). Use this instead of starting a new scan when a scan came back as still running. The cursor carries the whole resume position, so the scan continues from the last finished chunk instead of starting over, even if the server restarted since. If the previous call's still-running message listed accumulated history findings, pass them back verbatim as historyFindings so findings from earlier chunks survive the resume; without them, a scan resumed from a cursor alone can lose earlier history findings when no server store is available. Returns the full report when the scan finishes, or another still-running message with a fresh cursor when it needs more chunks. A bad or old cursor returns a plain-English error, never a crash.</p>
<h3>list_checks</h3>
<p>List what GitSecure checks when it scans a repo, in plain English, plus the scan notes. Takes no arguments. Use it before running a scan, or to explain a score. It does not scan anything and returns no score.</p>
</section>

<section id="connect">
<h2>Connect your assistant</h2>
<p>${escapeHtml(MCP_PLAIN_LINE)}</p>
<p>Server URL: <code class="inline">${MCP_URL}</code></p>
<p>Paste one of these into your assistant's MCP config. Each one is the exact snippet shown on the home page.</p>
${snippets}
</section>

<section id="big-repos">
<h2>Big repos and long scans</h2>
<p>A scan runs as stateless chunks. Small repos answer in one call, about 15 seconds. A large repo keeps running, and the caller drives it chunk by chunk from a cursor: the cursor pins the repo and the resume position, so a chunk that lands on a different server instance, or after a restart, simply continues from the last finished chunk.</p>
<p>While a scan runs, the page shows live progress: a running file count that reads "N files scanned so far" and climbs as files are actually processed, landing exactly on the total when the scan finishes. It never shows a made-up estimate. Progress arrives as a stream of newline-delimited JSON lines during the current-files step, then the final line carries the full chunk result. The current-files attempt is bounded at 40 seconds and each history chunk at 30 seconds, both inside the 60 second serverless function ceiling: the bound limits the attempt, never the scan.</p>
<p>The stages, in order: current files, then history (newest first, up to 200 commits per chunk over the git protocol, or 10 per chunk over the GitHub API), then assemble, which merges everything, runs the dependency flaw check, and returns the finished report. The one-shot API (<code class="inline">GET /api/scan/{owner}/{repo}</code>) drives chunks in-process for up to about 40 seconds and answers 202 with a cursor when the scan needs more time.</p>
<p>If a chunk fails partway (a network drop, or a 429), the scan is not lost: retry from the same cursor and it picks up from the last finished chunk. A rate-limit failure fails fast on the first 429 instead of burning retries, because no quick retry will clear it. Other failures retry up to 3 times.</p>
</section>

<section id="limits">
<h2>Limits and errors</h2>
<ul>
<li><b>GitHub request limit.</b> Unauthenticated GitHub API access allows 60 requests per hour. A scan uses roughly 7 API calls plus raw file fetches. If the limit is hit, scans fail with a plain-English rate-limit error that says when the limit resets; try again then. The reset time travels with the error, so callers can say honestly how long to wait.</li>
<li><b>Private repos.</b> Only public repos are scanned. A private or missing repo answers "Repository not found (or it is private)" in plain English, never a stack trace.</li>
<li><b>Bad names.</b> Owner and repo names that use characters outside letters, numbers, dots, hyphens, and underscores are rejected with a plain-English error (400, kind bad-format).</li>
<li><b>Bogus cursors.</b> A cursor that cannot be decoded, or is from an older scan, answers 400 with plain English. The caller discards it and starts a fresh scan.</li>
<li><b>Off-site Origin.</b> The MCP endpoint only answers requests with no Origin header, or an Origin of git-secure.com or www.git-secure.com. A request from any other website answers 403 in plain English. Call the endpoint directly, not through another site.</li>
<li><b>What the scan cannot catch.</b> A scan reads public files and history only. It cannot see private code, runtime behaviour, or secrets that were never committed. A clean report means nothing was found in the public repo, not that the repo is proven safe.</li>
</ul>
</section>

<section id="examples">
<h2>Example reports</h2>
<p>These five reports are also in the sitemap. The first two carry the scores measured live by the project's own test suite.</p>
<ul>
<li><a href="/Squ1zM0/GitSecure">Squ1zM0/GitSecure</a> - the project itself. Live score 100/A: 60 secrets counted, all triaged likely-test-key (deliberate fixtures, 29 in the current files and 31 history-only, one of them the old test-token literal from an earlier commit), 0 vulnerabilities, 0 posture issues.</li>
<li><a href="/Squ1zM0/TechDirect">Squ1zM0/TechDirect</a> - the long-standing live test case. Live score 66/C: 0 secrets, 4 dependency vulnerabilities, 6 posture issues, 2,802 files, 62 history commits.</li>
<li><a href="/torvalds/linux">torvalds/linux</a> - the Linux kernel, the large-repo case: tens of thousands of files across many chunks.</li>
<li><a href="/DefinitelyTyped/DefinitelyTyped">DefinitelyTyped/DefinitelyTyped</a> - the other large-repo case, with a long history.</li>
<li><a href="/actions/checkout">actions/checkout</a> - a well-known GitHub Action, a small fast example.</li>
</ul>
</section>

<section id="crawlers">
<h2>For crawlers and site builders</h2>
<p>The sitemap at <a href="/sitemap.xml">/sitemap.xml</a> lists the home page, this page, and the five example reports above. Report URLs exist for every public GitHub repo at <code class="inline">/{owner}/{repo}</code>, so the URL space is effectively unbounded and no sitemap can enumerate it: only add a report URL after verifying it returns 200. API routes (<code class="inline">/api/scan/...</code>, <code class="inline">/api/mcp</code>) are not listed in the sitemap: they are not pages and should not be crawled as content. This page is the one MCP URL in the sitemap because it is a real page now: a GET that asks for HTML returns 200 with this guide.</p>
</section>
</main>
<footer class="footer">
<p>GitSecure scans public repos only. Secrets are never shown in full, never stored in full, and never live-validated. It is not a replacement for GitHub Advanced Security.</p>
<p>Everyone gets the full report - score, counts, file names, line numbers, and redacted secret fragments - because the repo is public. No sign-up, no login.</p>
</footer>
</body>
</html>`;
}
