// Phase 22 tests: repo hygiene (.gitignore gaps, SECURITY.md,
// pre-commit secret scanning config) and web config extensions
// (SRI on external scripts and stylesheets, Content-Security-Policy).
// Run: npx tsx scripts/test-phase22-hygiene.ts
//
// Fixture discipline (Phase 14): no literal secret-pattern string is
// committed anywhere in this file. HTML fixtures are assembled from
// fragments at runtime so the self-scan check at the end proves the
// file is clean.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanRepoHygiene } from "../src/lib/hygiene";
import { scanRepoWebConfig, scanTextForCodeRisks } from "../src/lib/code-risks";
import { scanTextForCiRisks } from "../src/lib/ci-risks";
import type { PostureIssue } from "../src/lib/types";

function j(...parts: string[]): string {
  return parts.join("");
}

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

const byId = (list: PostureIssue[], id: string): PostureIssue | undefined => list.find((f) => f.id === id);
const hasId = (list: PostureIssue[], id: string): boolean => list.some((f) => f.id === id);

// A repo that is clean on every hygiene check, so each test varies
// exactly one thing. A later entry with the same path wins; omit
// drops a CLEAN path.
const GITLEAKS_YAML = [
  "repos:",
  "  - repo: https://github.com/gitleaks/gitleaks",
  "    rev: v8.18.0",
  "    hooks:",
  "      - id: gitleaks",
  "",
].join("\n");

const FULL_GITIGNORE = [".env", ".env.*", "node_modules", "*.pem", "*.key", "*.p12", "id_rsa", "credentials*.json", ""].join("\n");

const CLEAN: [string, string][] = [
  ["SECURITY.md", "Report issues to security@example.com.\n"],
  [".pre-commit-config.yaml", GITLEAKS_YAML],
  [".gitignore", FULL_GITIGNORE],
];

const m = (extra: [string, string][] = [], omit: string[] = []): Map<string, string> =>
  new Map([...CLEAN, ...extra].filter(([p]) => !omit.includes(p)));

// ---------------------------------------------------------------------------
// 1. .gitignore gaps (hygiene.ts)
// ---------------------------------------------------------------------------

const gapEnv = scanRepoHygiene(m([[".env", "X=1\n"], [".gitignore", "node_modules\n"]]));
check(
  "hygiene gitignore: uncovered .env flagged",
  gapEnv.length === 1 && hasId(gapEnv, "gitignore-gap-env") && byId(gapEnv, "gitignore-gap-env")?.severity === "medium" && byId(gapEnv, "gitignore-gap-env")?.category === "hygiene" && byId(gapEnv, "gitignore-gap-env")?.file === ".env",
  gapEnv.map((f) => f.id).join("; "),
);

const gapPem = scanRepoHygiene(m([["certs/server.pem", "placeholder\n"], [".gitignore", ".env\n"]]));
check("hygiene gitignore: uncovered .pem flagged", gapPem.length === 1 && hasId(gapPem, "gitignore-gap-certs-server-pem"), gapPem.map((f) => f.id).join("; "));

const gapCreds = scanRepoHygiene(m([["config/credentials-prod.json", "{}\n"], [".gitignore", ".env\n"]]));
check("hygiene gitignore: uncovered credentials JSON flagged", gapCreds.length === 1 && hasId(gapCreds, "gitignore-gap-config-credentials-prod-json"), gapCreds.map((f) => f.id).join("; "));

const gapKey = scanRepoHygiene(m([["id_rsa", "placeholder\n"], [".gitignore", ".env\n"]]));
check("hygiene gitignore: uncovered id_rsa flagged", gapKey.length === 1 && hasId(gapKey, "gitignore-gap-id-rsa"), gapKey.map((f) => f.id).join("; "));

const gapP12 = scanRepoHygiene(m([["app.p12", "placeholder\n"], [".gitignore", ".env\n"]]));
check("hygiene gitignore: uncovered .p12 flagged", gapP12.length === 1 && hasId(gapP12, "gitignore-gap-app-p12"), gapP12.map((f) => f.id).join("; "));

const gapEnvLocal = scanRepoHygiene(m([[".env.local", "X=1\n"], [".gitignore", ".env\n"]]));
check("hygiene gitignore: .env does not cover .env.local", gapEnvLocal.length === 1 && hasId(gapEnvLocal, "gitignore-gap-env-local"), gapEnvLocal.map((f) => f.id).join("; "));

const gapNegated = scanRepoHygiene(m([["server.pem", "placeholder\n"], [".gitignore", "*.pem\n!server.pem\n"]]));
check("hygiene gitignore: negated pattern re-exposes the file", gapNegated.length === 1 && hasId(gapNegated, "gitignore-gap-server-pem"), gapNegated.map((f) => f.id).join("; "));

check("hygiene gitignore: covered .env is clean", scanRepoHygiene(m([[".env", "X=1\n"]])).length === 0);
check("hygiene gitignore: *.pem covers a .pem file", scanRepoHygiene(m([["server.pem", "placeholder\n"]])).length === 0);
check("hygiene gitignore: .env.* covers .env.local", scanRepoHygiene(m([[".env.local", "X=1\n"]])).length === 0);
check("hygiene gitignore: .env.example is not a sensitive file", scanRepoHygiene(m([[".env.example", "X=\n"]])).length === 0);

const missingGitignore = scanRepoHygiene(m([[".env", "X=1\n"], ["server.pem", "placeholder\n"]], [".gitignore"]));
check(
  "hygiene gitignore: no .gitignore at all flags once, not once per file",
  missingGitignore.length === 1 && hasId(missingGitignore, "gitignore-missing-sensitive") && (byId(missingGitignore, "gitignore-missing-sensitive")?.detail.includes(".env") ?? false) && (byId(missingGitignore, "gitignore-missing-sensitive")?.detail.includes("server.pem") ?? false),
  missingGitignore.map((f) => f.id).join("; "),
);

check("hygiene gitignore: no .gitignore and no sensitive files is clean", scanRepoHygiene(m([], [".gitignore"])).length === 0);

// ---------------------------------------------------------------------------
// 2. SECURITY.md (hygiene.ts)
// ---------------------------------------------------------------------------

const noSecurity = scanRepoHygiene(m([], ["SECURITY.md"]));
check(
  "hygiene security: missing SECURITY.md flagged",
  noSecurity.length === 1 && hasId(noSecurity, "no-security-md") && byId(noSecurity, "no-security-md")?.severity === "low" && byId(noSecurity, "no-security-md")?.category === "hygiene",
  noSecurity.map((f) => f.id).join("; "),
);

check("hygiene security: root SECURITY.md is clean", scanRepoHygiene(m()).length === 0);
check("hygiene security: .github/SECURITY.md is clean", scanRepoHygiene(m([[".github/SECURITY.md", "Report issues here.\n"]], ["SECURITY.md"])).length === 0);
check("hygiene security: docs/SECURITY.md counts (GitHub recognises docs/, and buildPosture accepts any location)", !hasId(scanRepoHygiene(m([["docs/SECURITY.md", "Report issues here.\n"]], ["SECURITY.md"])), "no-security-md"));

// ---------------------------------------------------------------------------
// 3. Pre-commit secret scanning config (hygiene.ts)
// ---------------------------------------------------------------------------

const noPrecommit = scanRepoHygiene(m([], [".pre-commit-config.yaml"]));
check(
  "hygiene precommit: no config flagged",
  noPrecommit.length === 1 && hasId(noPrecommit, "no-precommit-secret-scan") && byId(noPrecommit, "no-precommit-secret-scan")?.severity === "low",
  noPrecommit.map((f) => f.id).join("; "),
);

check("hygiene precommit: gitleaks hook is clean", scanRepoHygiene(m()).length === 0);

const plainHooksYaml = [
  "repos:",
  "  - repo: https://github.com/pre-commit/pre-commit-hooks",
  "    rev: v4.5.0",
  "    hooks:",
  "      - id: trailing-whitespace",
  "",
].join("\n");
check("hygiene precommit: config with no secrets hook flagged", hasId(scanRepoHygiene(m([[".pre-commit-config.yaml", plainHooksYaml]])), "no-precommit-secret-scan"));

const TRUFFLEHOG_YAML = [
  "repos:",
  "  - repo: https://github.com/trufflesecurity/trufflehog",
  "    rev: v3.0.0",
  "    hooks:",
  "      - id: trufflehog",
  "",
].join("\n");
check("hygiene precommit: trufflehog hook is clean", scanRepoHygiene(m([[".pre-commit-config.yaml", TRUFFLEHOG_YAML]])).length === 0);

const DETECT_SECRETS_YAML = [
  "repos:",
  "  - repo: https://github.com/Yelp/detect-secrets",
  "    rev: v1.5.0",
  "    hooks:",
  "      - id: detect-secrets",
  "",
].join("\n");
check("hygiene precommit: detect-secrets hook is clean", scanRepoHygiene(m([[".pre-commit-config.yaml", DETECT_SECRETS_YAML]])).length === 0);

const SECRETLINT_YAML = [
  "repos:",
  "  - repo: https://github.com/secretlint/secretlint",
  "    rev: v1.0.0",
  "    hooks:",
  "      - id: secretlint",
  "",
].join("\n");
check("hygiene precommit: secretlint hook is clean", scanRepoHygiene(m([[".pre-commit-config.yaml", SECRETLINT_YAML]])).length === 0);

check("hygiene precommit: .gitleaks.toml is clean", scanRepoHygiene(m([[".gitleaks.toml", "[extend]\n"]], [".pre-commit-config.yaml"])).length === 0);
check("hygiene precommit: .secrets.baseline is clean", scanRepoHygiene(m([[".secrets.baseline", "{}\n"]], [".pre-commit-config.yaml"])).length === 0);
check("hygiene precommit: .secretlintrc.json is clean", scanRepoHygiene(m([[".secretlintrc.json", "{}\n"]], [".pre-commit-config.yaml"])).length === 0);
check("hygiene precommit: .secretsentinelignore is clean", scanRepoHygiene(m([[".secretsentinelignore", "fixtures/\n"]], [".pre-commit-config.yaml"])).length === 0);

const SECRETSENTINEL_YAML = [
  "repos:",
  "  - repo: https://github.com/macorifice/secretsentinel",
  "    rev: v0.1.0",
  "    hooks:",
  "      - id: secretsentinel",
  "",
].join("\n");
check("hygiene precommit: secretsentinel hook is clean", scanRepoHygiene(m([[".pre-commit-config.yaml", SECRETSENTINEL_YAML]])).length === 0);

// ---------------------------------------------------------------------------
// 4. SRI: external script and stylesheet without integrity (code-risks.ts)
// ---------------------------------------------------------------------------

const EXT_JS = j("ht", "tps://cdn.example.com/lib.js");
const EXT_CSS = j("ht", "tps://cdn.example.com/site.css");
const scriptTag = (src: string, extra = ""): string => j("<scr", "ipt src=", '"', src, '"', extra, "></scr", "ipt>");
const linkTag = (rel: string, href: string, extra = ""): string => j("<li", "nk rel=", '"', rel, '"', " href=", '"', href, '"', extra, ">");
const htmlDoc = (body: string): string => ["<!doctype html>", "<html>", "<head>", body, "</head>", "<body></body>", "</html>", ""].join("\n");

const sriScript = scanTextForCodeRisks({ path: "index.html", content: htmlDoc(scriptTag(EXT_JS)) });
check(
  "sri: external script without integrity flagged",
  sriScript.length === 1 && sriScript[0].id.startsWith("code-risk-sri-no-integrity-") && sriScript[0].severity === "medium" && sriScript[0].category === "web-config" && sriScript[0].file === "index.html" && sriScript[0].line === 4 && sriScript[0].title.includes("script"),
  sriScript.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("sri: script with integrity is clean", scanTextForCodeRisks({ path: "index.html", content: htmlDoc(scriptTag(EXT_JS, ' integrity="sha384-FAKE"')) }).length === 0);
check("sri: relative script src is clean", scanTextForCodeRisks({ path: "index.html", content: htmlDoc(scriptTag("/app.js")) }).length === 0);

const sriLink = scanTextForCodeRisks({ path: "index.html", content: htmlDoc(linkTag("stylesheet", EXT_CSS)) });
check(
  "sri: external stylesheet without integrity flagged",
  sriLink.length === 1 && sriLink[0].severity === "medium" && sriLink[0].category === "web-config" && sriLink[0].title.includes("stylesheet"),
  sriLink.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("sri: stylesheet with integrity is clean", scanTextForCodeRisks({ path: "index.html", content: htmlDoc(linkTag("stylesheet", EXT_CSS, ' integrity="sha384-FAKE"')) }).length === 0);
check("sri: icon link without integrity is clean", scanTextForCodeRisks({ path: "index.html", content: htmlDoc(linkTag("icon", EXT_CSS)) }).length === 0);
check("sri: protocol-relative script flagged", scanTextForCodeRisks({ path: "index.html", content: htmlDoc(scriptTag(j("/", "/cdn.example.com/lib.js"))) }).length === 1);
check("sri: empty integrity counts as missing", scanTextForCodeRisks({ path: "index.html", content: htmlDoc(scriptTag(EXT_JS, ' integrity=""')) }).length === 1);

const twoScripts = scanTextForCodeRisks({ path: "index.html", content: htmlDoc(`${scriptTag(EXT_JS)}\n${scriptTag(EXT_JS)}`) });
check("sri: two bad scripts give two findings", twoScripts.length === 2 && twoScripts[0].line === 4 && twoScripts[1].line === 5, twoScripts.map((f) => String(f.line)).join("; "));

const multiTag = [j("<scr", "ipt"), `  src="${EXT_JS}">`, j("</scr", "ipt>")].join("\n");
const multiDoc = ["<!doctype html>", "<html>", "<head>", multiTag, "</head>", "<body></body>", "</html>", ""].join("\n");
const sriMulti = scanTextForCodeRisks({ path: "index.html", content: multiDoc });
check("sri: tag spanning lines flagged at its first line", sriMulti.length === 1 && sriMulti[0].line === 4, sriMulti.map((f) => String(f.line)).join("; "));

const commented = htmlDoc(j("<!-- ", "<scr", "ipt src=", '"', EXT_JS, '"', "></scr", "ipt> -->"));
check("sri: commented-out script is clean", scanTextForCodeRisks({ path: "index.html", content: commented }).length === 0);
check("sri: .htm files are covered", scanTextForCodeRisks({ path: "page.htm", content: htmlDoc(scriptTag(EXT_JS)) }).length === 1);
check("sri: tag text in a .js file is not an SRI finding", scanTextForCodeRisks({ path: "app.js", content: scriptTag(EXT_JS) }).length === 0);
check("sri: page with no external tags is clean", scanTextForCodeRisks({ path: "index.html", content: htmlDoc("<title>t</title>") }).length === 0);

// ---------------------------------------------------------------------------
// 5. Content-Security-Policy, at most once per repo (code-risks.ts)
// ---------------------------------------------------------------------------

const PLAIN_HTML = "<!doctype html>\n<html><head><title>t</title></head><body></body></html>\n";
const CSP_META = j("<me", "ta http-equiv=", '"', "Content-Security-Policy", '"', " content=", '"', "default-src 'self'", '">');
// A _headers file with a good HSTS header, used in the CSP maps so
// the missing-HSTS check stays quiet while the CSP check is under
// test.
const HSTS_HEADERS = "/*\n  Strict-Transport-Security: max-age=63072000; includeSubDomains\n";

const cspMissing = scanRepoWebConfig(
  new Map([
    ["index.html", PLAIN_HTML],
    ["about.html", PLAIN_HTML],
    ["public/_headers", HSTS_HEADERS],
  ]),
);
check(
  "csp: HTML with no CSP anywhere flagged exactly once",
  cspMissing.length === 1 && hasId(cspMissing, "no-content-security-policy") && byId(cspMissing, "no-content-security-policy")?.severity === "medium" && byId(cspMissing, "no-content-security-policy")?.category === "web-config",
  cspMissing.map((f) => f.id).join("; "),
);

check("csp: CSP meta tag is clean", scanRepoWebConfig(new Map([["index.html", htmlDoc(CSP_META)], ["public/_headers", HSTS_HEADERS]])).length === 0);
check(
  "csp: CSP in vercel.json is clean",
  scanRepoWebConfig(
    new Map([
      ["index.html", PLAIN_HTML],
      ["vercel.json", '{"headers": [{"key": "Content-Security-Policy", "value": "default-src \'self\'"}, {"key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains"}]}'],
    ]),
  ).length === 0,
);
check(
  "csp: CSP in _headers is clean",
  scanRepoWebConfig(
    new Map([
      ["index.html", PLAIN_HTML],
      ["public/_headers", "/*\n  Content-Security-Policy: default-src 'self'\n  Strict-Transport-Security: max-age=63072000; includeSubDomains\n"],
    ]),
  ).length === 0,
);
check(
  "csp: CSP in netlify.toml is clean",
  scanRepoWebConfig(
    new Map([
      ["index.html", PLAIN_HTML],
      ["netlify.toml", '[[headers]]\n  for = "/*"\n    [headers.values]\n      Content-Security-Policy = "default-src \'self\'"\n      Strict-Transport-Security = "max-age=63072000; includeSubDomains"\n'],
    ]),
  ).length === 0,
);
check("csp: repo with no HTML files and no web config is clean", scanRepoWebConfig(new Map([["package.json", "{}"]])).length === 0);
check(
  "csp: CSP named only in a _headers comment does not count",
  scanRepoWebConfig(
    new Map([
      ["index.html", PLAIN_HTML],
      ["public/_headers", "# Content-Security-Policy: default-src 'self'\n/*\n  X-Frame-Options: DENY\n  Strict-Transport-Security: max-age=63072000; includeSubDomains\n"],
    ]),
  ).length === 1,
);

// ---------------------------------------------------------------------------
// 6. HSTS: missing (repo level) and weak values (per config file)
// ---------------------------------------------------------------------------

const hstsMissing = scanRepoWebConfig(
  new Map([
    ["index.html", htmlDoc(CSP_META)],
    ["public/_headers", "/*\n  X-Frame-Options: DENY\n"],
  ]),
);
check(
  "hsts: missing HSTS flagged",
  hstsMissing.length === 1 && hasId(hstsMissing, "missing-hsts") && byId(hstsMissing, "missing-hsts")?.severity === "medium" && byId(hstsMissing, "missing-hsts")?.category === "web-config",
  hstsMissing.map((f) => f.id).join("; "),
);

check("hsts: HSTS in _headers is clean", scanRepoWebConfig(new Map([["index.html", htmlDoc(CSP_META)], ["public/_headers", HSTS_HEADERS]])).length === 0);
check(
  "hsts: HSTS in vercel.json is clean",
  scanRepoWebConfig(
    new Map([
      ["index.html", htmlDoc(CSP_META)],
      ["vercel.json", '{"headers": [{"key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains"}]}'],
    ]),
  ).length === 0,
);
check(
  "hsts: HSTS in nginx config is clean",
  scanRepoWebConfig(
    new Map([
      ["index.html", htmlDoc(CSP_META)],
      ["nginx/nginx.conf", 'server {\n  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;\n}\n'],
    ]),
  ).length === 0,
);
check("hsts: no trigger without HTML or web config is clean", scanRepoWebConfig(new Map([["package.json", "{}"]])).length === 0);

const hstsShort = scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Strict-Transport-Security: max-age=86400\n" });
check(
  "hsts: short max-age without subdomains gives two findings",
  hstsShort.length === 2 &&
    hstsShort.some((f) => f.id === "code-risk-weak-hsts-maxage-public-headers-2" && f.severity === "low" && f.category === "web-config") &&
    hstsShort.some((f) => f.id === "code-risk-hsts-no-subdomains-public-headers-2" && f.severity === "low"),
  hstsShort.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("hsts: max-age of exactly one year with subdomains is clean", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n" }).length === 0);
check("hsts: max-age one second under a year is short", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Strict-Transport-Security: max-age=31535999; includeSubDomains\n" }).length === 1);
check("hsts: header with no max-age is flagged", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Strict-Transport-Security: includeSubDomains\n" }).length === 1);
check("hsts: short max-age with subdomains gives one finding", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Strict-Transport-Security: max-age=86400; includeSubDomains\n" }).length === 1);
check("hsts: long max-age without subdomains gives one finding", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Strict-Transport-Security: max-age=63072000\n" }).length === 1);
check("hsts: short max-age in vercel.json flagged", scanTextForCodeRisks({ path: "vercel.json", content: '{"headers": [{"key": "Strict-Transport-Security", "value": "max-age=3600"}]}' }).length === 2);
check("hsts: short max-age in nginx config flagged", scanTextForCodeRisks({ path: "nginx/nginx.conf", content: 'server {\n  add_header Strict-Transport-Security "max-age=3600" always;\n}\n' }).length === 2);

// ---------------------------------------------------------------------------
// 7. Cookie flags in config (code-risks.ts)
// ---------------------------------------------------------------------------
// The cookie header name is split across fragments in these fixtures
// so no source line holds the literal header name next to a value,
// which would trip the cookie-flags code rule in the self-scan.

const cookieBare = scanTextForCodeRisks({ path: "public/_headers", content: j("/*\n  Set-", "Cookie: session=abc; Path=/\n") });
check(
  "cookie config: cookie without flags flagged",
  cookieBare.length === 1 && cookieBare[0].severity === "low" && cookieBare[0].category === "web-config" && cookieBare[0].title === "Cookie set without security flags" && cookieBare[0].line === 2 && cookieBare[0].detail.includes("HttpOnly") && cookieBare[0].detail.includes("Secure") && cookieBare[0].detail.includes("SameSite"),
  cookieBare.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("cookie config: cookie with all flags is clean", scanTextForCodeRisks({ path: "public/_headers", content: j("/*\n  Set-", "Cookie: session=abc; HttpOnly; Secure; SameSite=Lax\n") }).length === 0);

const cookiePartial = scanTextForCodeRisks({ path: "public/_headers", content: j("/*\n  Set-", "Cookie: session=abc; HttpOnly\n") });
check(
  "cookie config: cookie with only HttpOnly names the missing flags",
  cookiePartial.length === 1 && cookiePartial[0].detail.includes("Secure") && cookiePartial[0].detail.includes("SameSite") && !cookiePartial[0].detail.includes("HttpOnly"),
  cookiePartial.map((f) => f.detail).join("; "),
);

const cookieVercel = scanTextForCodeRisks({ path: "vercel.json", content: j('{"headers": [{"key": "Set-', 'Cookie", "value": "session=abc; HttpOnly; SameSite=Lax"}]}') });
check("cookie config: vercel cookie without Secure flagged", cookieVercel.length === 1 && cookieVercel[0].detail.includes("Secure"), cookieVercel.map((f) => f.detail).join("; "));

check("cookie config: nginx cookie without flags flagged", scanTextForCodeRisks({ path: "nginx/nginx.conf", content: j('server {\n  add_header Set-', 'Cookie "session=abc; Path=/";\n}\n') }).length === 1);

// ---------------------------------------------------------------------------
// 8. CORS wildcard with credentials in config (code-risks.ts)
// ---------------------------------------------------------------------------
// The origin header name is split across fragments in the _headers
// and netlify.toml fixtures so no source line holds the literal
// header name next to a wildcard, which would trip the cors-open
// code rule in the self-scan.

const corsHeaders = scanTextForCodeRisks({ path: "public/_headers", content: j("/*\n  Access-Control-Allow-Or", "igin: *\n  Access-Control-Allow-Credentials: true\n") });
check(
  "cors: wildcard origin with credentials flagged",
  corsHeaders.length === 1 && corsHeaders[0].severity === "high" && corsHeaders[0].category === "web-config" && corsHeaders[0].line === 2,
  corsHeaders.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("cors: wildcard origin without credentials is clean here", scanTextForCodeRisks({ path: "public/_headers", content: j("/*\n  Access-Control-Allow-Or", "igin: *\n") }).length === 0);
check("cors: named origin with credentials is clean", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Access-Control-Allow-Origin: https://example.com\n  Access-Control-Allow-Credentials: true\n" }).length === 0);

const corsVercel = scanTextForCodeRisks({ path: "vercel.json", content: '{"headers": [{"key": "Access-Control-Allow-Origin", "value": "*"}, {"key": "Access-Control-Allow-Credentials", "value": "true"}]}' });
check("cors: wildcard with credentials in vercel.json flagged", corsVercel.length === 1 && corsVercel[0].severity === "high", corsVercel.map((f) => f.id).join("; "));

check("cors: wildcard with credentials in netlify.toml flagged", scanTextForCodeRisks({ path: "netlify.toml", content: j('[[headers]]\n  for = "/*"\n    [headers.values]\n      Access-Control-Allow-Or', 'igin = "*"\n      Access-Control-Allow-Credentials = "true"\n') }).length === 1);
check("cors: wildcard with credentials in nginx config flagged", scanTextForCodeRisks({ path: "nginx/nginx.conf", content: 'server {\n  add_header Access-Control-Allow-Origin "*";\n  add_header Access-Control-Allow-Credentials "true";\n}\n' }).length === 1);

// ---------------------------------------------------------------------------
// 9. Server version disclosure, in config and in code (code-risks.ts)
// ---------------------------------------------------------------------------

const serverVersionHeaders = scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Server: nginx/1.25.4\n" });
check(
  "server version: Server header with version in _headers flagged",
  serverVersionHeaders.length === 1 && serverVersionHeaders[0].severity === "low" && serverVersionHeaders[0].category === "web-config" && serverVersionHeaders[0].line === 2,
  serverVersionHeaders.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("server version: Server header without version is clean", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  Server: nginx\n" }).length === 0);
check("server version: powered-by header with version flagged", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  X-Powered-By: PHP/8.1.2\n" }).length === 1);
check("server version: powered-by header without version is clean", scanTextForCodeRisks({ path: "public/_headers", content: "/*\n  X-Powered-By: Express\n" }).length === 0);
check("server version: Server header with version in vercel.json flagged", scanTextForCodeRisks({ path: "vercel.json", content: j('{"headers": [{"key": "Ser', 'ver", "value": "ng', 'inx/1.25.4"}]}') }).length === 1);
check("server version: nginx server_tokens on flagged", scanTextForCodeRisks({ path: "nginx/nginx.conf", content: "http {\n  server_tokens on;\n}\n" }).length === 1);
check("server version: nginx server_tokens off is clean", scanTextForCodeRisks({ path: "nginx/nginx.conf", content: "http {\n  server_tokens off;\n}\n" }).length === 0);

// The code fixture is built line by line so no source line holds a
// quoted header name next to a version, which would trip the new
// rule in the self-scan.
const codeServerVersionSrc = [
  j("res.setHeader("),
  j('"Ser', 'ver"'),
  ", ",
  j('"ng', 'inx/1.25.4"'),
  ")",
].join("");
const codeServerVersion = scanTextForCodeRisks({ path: "app.js", content: codeServerVersionSrc });
check(
  "server version: code sets Server header with version flagged",
  codeServerVersion.length === 1 && codeServerVersion[0].severity === "low" && codeServerVersion[0].category === "web-config" && codeServerVersion[0].id.startsWith("code-risk-server-version-disclosure-"),
  codeServerVersion.map((f) => `${f.id}@${f.line}`).join("; "),
);

const codeServerBareSrc = [j("res.setHeader("), j('"Ser', 'ver"'), ", ", j('"ng', 'inx"'), ")"].join("");
check("server version: code sets Server header without version is clean", scanTextForCodeRisks({ path: "app.js", content: codeServerBareSrc }).length === 0);

const codePoweredBySrc = [j("header("), j('"X-Powered-', 'By: PHP/8.1"'), ")"].join("");
check("server version: PHP header string with version flagged", scanTextForCodeRisks({ path: "app.php", content: codePoweredBySrc }).length === 1);

// ---------------------------------------------------------------------------
// 10. TRACE method enabled in server config (code-risks.ts)
// ---------------------------------------------------------------------------

const traceFindings = scanTextForCodeRisks({ path: ".htaccess", content: "# comment\nTraceEnable On\n" });
check(
  "trace: TraceEnable On flagged at its line",
  traceFindings.length === 1 && traceFindings[0].severity === "medium" && traceFindings[0].category === "web-config" && traceFindings[0].line === 2 && traceFindings[0].id.startsWith("code-risk-trace-enabled-"),
  traceFindings.map((f) => `${f.id}@${f.line}`).join("; "),
);

check("trace: TraceEnable Off is clean", scanTextForCodeRisks({ path: ".htaccess", content: "TraceEnable Off\n" }).length === 0);
check("trace: TraceEnable On in httpd.conf flagged", scanTextForCodeRisks({ path: "apache/httpd.conf", content: "TraceEnable On\n" }).length === 1);
check("trace: nginx config without TraceEnable is clean", scanTextForCodeRisks({ path: "nginx/nginx.conf", content: "server {\n  listen 80;\n}\n" }).length === 0);

// ---------------------------------------------------------------------------
// Self-scan: this file must not trip any of the detectors it tests.
// ---------------------------------------------------------------------------

const selfPath = fileURLToPath(import.meta.url);
const selfContent = readFileSync(selfPath, "utf8");
const selfCodeRisks = scanTextForCodeRisks({ path: selfPath, content: selfContent });
const selfCiRisks = scanTextForCiRisks({ path: selfPath, content: selfContent });
check("self-scan: this test file is clean", selfCodeRisks.length === 0 && selfCiRisks.length === 0, [...selfCodeRisks, ...selfCiRisks].map((f) => `${f.id} line ${f.line}`).join("; "));
check("self-scan: no em dash in this test file", !/\u2014/.test(selfContent));
check("self-scan: no literal external script tag in this test file", !/<script[^>]*src\s*=\s*"https?:/i.test(selfContent));
check("self-scan: no literal external stylesheet link in this test file", !/<link[^>]*href\s*=\s*"https?:/i.test(selfContent));

const hygieneSrc = readFileSync(fileURLToPath(new URL("../src/lib/hygiene.ts", import.meta.url)), "utf8");
check("self-scan: hygiene source has no findings on itself", scanTextForCodeRisks({ path: "src/lib/hygiene.ts", content: hygieneSrc }).length === 0);
check("self-scan: no em dash in hygiene source", !/\u2014/.test(hygieneSrc));

const codeRisksSrc = readFileSync(fileURLToPath(new URL("../src/lib/code-risks.ts", import.meta.url)), "utf8");
const codeRisksSelf = scanTextForCodeRisks({ path: "src/lib/code-risks.ts", content: codeRisksSrc });
check("self-scan: code-risks source has no findings on itself", codeRisksSelf.length === 0, codeRisksSelf.map((f) => `${f.title}@${f.line}`).join("; "));
check("self-scan: no em dash in code-risks source", !/\u2014/.test(codeRisksSrc));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
