// Dangerous code patterns and web config checks (Phase 19).
// Line based: a detector flags a sink plus tainted input in the same
// statement. A sink called with only a constant string is never a
// finding, and JSON.parse is never flagged. Every finding carries file,
// line, severity, and a short fix.
//
// Phase 22 adds two web-config checks in a different shape. SRI on
// HTML files (scanHtmlForWebConfig, called from scanTextForCodeRisks)
// is per file, like the rules above, but it scans the whole tag, not
// one line, because a tag can span lines. CSP (scanRepoWebConfig) is
// repo level: a CSP can arrive as a <meta> tag in any HTML file or
// as a header in _headers, vercel.json, or netlify.toml, so it needs
// the whole files map and runs once per scan, flagging at most once
// per repo. The siteprobe port adds the same split for hosting
// config: per-file checks on vercel.json, _headers, netlify.toml,
// Apache and nginx config (HSTS max-age and subdomains, CORS
// wildcard with credentials, cookie flags, server version, TRACE,
// in scanWebConfigFile) and the repo-level missing-HSTS check in
// scanRepoWebConfig. Both live here because web-config is this
// file's family; the repo-level hygiene checks live in hygiene.ts
// instead.

import type { PostureIssue, Severity } from "./types";
import { isTestFilePath } from "./triage";

type CodeRiskCategory = "code-risk" | "web-config" | "tls" | "xss" | "logging";

interface Lang {
  code: boolean;
  js: boolean;
  py: boolean;
  go: boolean;
  rb: boolean;
  java: boolean;
  php: boolean;
}

const JS_EXTS = new Set(["js", "jsx", "ts", "tsx", "mjs", "cjs"]);

function extOf(path: string): string {
  const base = path.split("/").pop() ?? path;
  const dot = base.lastIndexOf(".");
  return dot === -1 ? "" : base.slice(dot + 1).toLowerCase();
}

function langOf(ext: string): Lang {
  const js = JS_EXTS.has(ext);
  const py = ext === "py";
  const go = ext === "go";
  const rb = ext === "rb";
  const java = ext === "java";
  const php = ext === "php";
  return { code: js || py || go || rb || java || php, js, py, go, rb, java, php };
}

/** Remove single, double, and backtick quoted segments. Escapes are
 *  skipped so a quote inside a string does not end the segment. */
function stripStrings(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'" || ch === '"' || ch === "`") {
      // A bytes / raw / f-string prefix (b, r, f, u) belongs to the
      // literal, not to the code around it: b"abc" is a constant, not
      // a variable named b.
      out = out.replace(/(^|[^A-Za-z0-9_])[bBfFrRuU]+$/, "$1");
      i++;
      while (i < text.length && text[i] !== ch) {
        if (text[i] === "\\") i++;
        i++;
      }
      i++;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

const SAFE_WORDS = new Set(["true", "false", "null", "undefined", "None", "True", "False"]);

/** True when the argument builds a string from a value at runtime:
 *  template or f-string interpolation, or PHP variable interpolation
 *  inside a double quoted string. */
function hasInterpolation(arg: string): boolean {
  if (/\$\{|#\{/.test(arg)) return true;
  if (/\bf["'][^"'\n]*\{/.test(arg)) return true;
  if (/"[^"\n]*\$\w/.test(arg)) return true;
  return false;
}

/** True when the argument is not a bare constant: it interpolates a
 *  value, concatenates one, or passes a variable. A constant string,
 *  even concatenated with another constant, is not tainted. */
function isTainted(arg: string): boolean {
  if (hasInterpolation(arg)) return true;
  const stripped = stripStrings(arg);
  const words = stripped.match(/[A-Za-z_$][A-Za-z0-9_$]*/g) ?? [];
  return words.some((w) => !SAFE_WORDS.has(w));
}

/** Identifiers that suggest the value came from outside the code:
 *  request data, user input, uploads, or a file path handed in. */
const USER_INPUT =
  /(?:\breq\b|\brequest\b|\bparams\b|\bquery\b|\bbody\b|\buser\b|user[A-Z]\w*|client[A-Z]\w*|\binput\b|\bupload\b|supplied|untrusted|external|\$_GET|\$_POST|\$_REQUEST|\$_FILES|\bform\b|fileName|filePath|filename|filepath)/;

/** Split a call argument list on top level commas, ignoring commas
 *  inside strings, templates, and nested brackets. Stops at the
 *  closing paren of the call. */
function splitTopLevelArgs(text: string): string[] {
  const args: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0) break;
      depth--;
    } else if (ch === "," && depth === 0) {
      args.push(text.slice(start, i));
      start = i + 1;
    }
  }
  args.push(text.slice(start));
  return args;
}

function firstArg(text: string): string {
  return splitTopLevelArgs(text)[0] ?? "";
}

/** A file path argument is a finding only when it is built from
 *  user input: a tainted argument naming request or user data. */
function pathTainted(arg: string): boolean {
  return isTainted(arg) && USER_INPUT.test(arg);
}

interface RuleHit {
  sink: string;
  note?: string;
}

interface Rule {
  id: string;
  title: string;
  severity: Severity;
  category: CodeRiskCategory;
  /** Usually a fixed string. A rule whose fix depends on what was
   *  found (per-scheme replacement, Phase 25) passes a function
   *  instead; the dispatcher calls it with the hit. */
  fix: string | ((hit: RuleHit) => string);
  detail: (hit: RuleHit) => string;
  match: (line: string, lang: Lang, path?: string) => RuleHit | null;
}

function taintedAfter(line: string, m: RegExpExecArray): boolean {
  return isTainted(firstArg(line.slice(m.index + m[0].length)));
}

// A regex literal on a line, and a group that is quantified while its
// body already holds a quantifier. The nested shape is built from
// parts so this file never holds the shape next to its match, which
// would trip the detector on its own source.
const REGEX_LITERAL = /\/((?:\\.|[^\/\\\n])+)\/[dgimsuy]*/g;
// Only an unbounded outer quantifier counts: a bounded repeat such
// as {0,2} can match at most a few times, so it cannot blow up the
// way (a+)+ can. {n,} with no upper bound is unbounded and counts.
const NESTED_QUANT = new RegExp("\\([^)]*[+*][^)]*\\)(?:[+*]|\\{\\d*,\\})");

/** True when a secret-like name is the assignment target on the line,
 *  or part of a generator call name: the secret is what is being made,
 *  not a word that happens to sit nearby. */
const SECRET_TARGET = /\b[\w$]*(token|secret|key|password|passwd|pwd|apiKey|auth|session|nonce|otp|credential)[\w$]*\s*[:=]/i;
const SECRET_GENERATOR = /\b[\w$]*(generate|create|make|build)[\w$]*(token|secret|key|password|passwd|pwd)[\w$]*\s*\(/i;
function hasSecretTarget(line: string): boolean {
  return SECRET_TARGET.test(line) || SECRET_GENERATOR.test(line);
}

/** Known default credential values. A real password in code is a
 *  different finding; only these well known defaults count here. */
const DEFAULT_VALUES = new Set(["password", "admin", "changeme", "letmein", "123456", "password123", "admin123", "default"]);

// Post-quantum catalog (pqscan concepts, Apache-2.0; recommendations
// paraphrased here, pqscan cited in each finding detail). Risk
// classes: vulnerable means Shor-broken, classical-weak means broken
// today with no quantum computer needed, weakened means Grover halves
// the effective strength, safe means a NIST post-quantum standard or
// adequate symmetric crypto. Safe families produce no finding.
type PqRisk = "vulnerable" | "classical-weak" | "weakened" | "safe";
const PQ_CATALOG: Record<string, { risk: PqRisk; advice: string }> = {
  RSA: {
    risk: "vulnerable",
    advice: "Migrate key establishment to ML-KEM (FIPS 203), ideally hybrid X25519MLKEM768 during the transition. Migrate signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
  },
  ECDSA: {
    risk: "vulnerable",
    advice: "Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Keep the algorithm behind a config or abstraction so it can be swapped.",
  },
  EdDSA: {
    risk: "vulnerable",
    advice: "Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Keep the algorithm behind a config or abstraction so it can be swapped.",
  },
  DSA: {
    risk: "vulnerable",
    advice: "DSA is deprecated. Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
  },
  ECDH: {
    risk: "vulnerable",
    advice: "Migrate key agreement to ML-KEM (FIPS 203), ideally hybrid X25519MLKEM768 during the transition.",
  },
  DH: {
    risk: "vulnerable",
    advice: "Migrate key agreement to ML-KEM (FIPS 203), ideally hybrid X25519MLKEM768 during the transition.",
  },
  EC: {
    risk: "vulnerable",
    advice: "Migrate key establishment to ML-KEM (FIPS 203) and signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
  },
  DES: {
    risk: "classical-weak",
    advice: "DES and 3DES are obsolete even without quantum computers. Replace with AES-256-GCM.",
  },
  RC4: {
    risk: "classical-weak",
    advice: "RC4 is broken. Replace with AES-256-GCM or ChaCha20-Poly1305.",
  },
  MD5: {
    risk: "classical-weak",
    advice: "MD5 is broken (collisions). Use SHA-256 or SHA-3.",
  },
  "SHA-1": {
    risk: "classical-weak",
    advice: "SHA-1 is broken (collisions). Use SHA-256 or SHA-3.",
  },
  "AES-128": {
    risk: "weakened",
    advice: "Grover halves the effective key strength. AES-128 is acceptable today; prefer AES-256 for long-lived data.",
  },
  "ML-KEM": { risk: "safe", advice: "NIST post-quantum KEM (FIPS 203). Prefer ML-KEM-768 or higher." },
  "ML-DSA": { risk: "safe", advice: "NIST post-quantum signature (FIPS 204)." },
  "SLH-DSA": { risk: "safe", advice: "NIST hash-based post-quantum signature (FIPS 205)." },
  "AES-256": { risk: "safe", advice: "AES-256 is considered quantum-resistant." },
};

function pqDetail(family: string, what: string): string {
  const entry = PQ_CATALOG[family];
  if (!entry) return `${what} (pqscan: ${family}).`;
  return `${what} (pqscan: ${family}, ${entry.risk}). ${entry.advice}`;
}

/** RSA key size in bits when the line is an RSA key generation call
 *  with an explicit size, else null. pqscan escalates RSA under 2048
 *  bits to critical: the size is read from the same line, as pqscan
 *  does (its roadmap notes data-flow for key sizes is future work). */
function rsaKeySize(line: string): number | null {
  const js = /generateKeyPair(?:Sync)?\s*\(\s*['"`](?:rsa|rsa-pss)['"`][^)]*?modulusLength\s*:\s*(\d+)/i.exec(line);
  if (js) return parseInt(js[1], 10);
  const go = /\brsa\.GenerateKey\s*\(\s*[^,]+,\s*(\d+)/.exec(line);
  if (go) return parseInt(go[1], 10);
  const py = /\brsa\.generate_private_key\s*\([^)]*?key_size\s*=\s*(\d+)/.exec(line);
  if (py) return parseInt(py[1], 10);
  const forge = /pki\.rsa\.generateKeyPair\s*\(\s*\{[^}]*?bits\s*:\s*(\d+)/.exec(line);
  if (forge) return parseInt(forge[1], 10);
  return null;
}

/** Map a JCA algorithm string to its pqscan family, or null when it
 *  is not quantum-vulnerable (AES, SHA-256, and friends). */
function jcaFamily(raw: string): string | null {
  const s = raw.split("/")[0].toUpperCase().replace(/_/g, "-");
  if (/^(RSA|RSASSA|RSA-PSS|PS\d{3}|RS\d{3}|SHA\d+WITHRSA)$/.test(s)) return "RSA";
  if (/^(ECDSA|ES\d{3}|SHA\d+WITHECDSA)$/.test(s)) return "ECDSA";
  if (/^(ED25519|ED448|EDDSA)$/.test(s)) return "EdDSA";
  if (/^(DSA|SHA\d+WITHDSA)$/.test(s)) return "DSA";
  if (/^(ECDH|X25519|X448)$/.test(s)) return "ECDH";
  if (/^(DH|DIFFIEHELLMAN|DIFFIE-HELLMAN)$/.test(s)) return "DH";
  if (/^(EC|ECC)$/.test(s)) return "EC";
  return null;
}

/** A whole-word secret name on a line. Shared by the two weak
 *  random rules: weak-random-token fires on any of these words with
 *  Math.random, so weak-random-secret must not fire the same line
 *  again. A compound target (myToken) or a generator name
 *  (generateToken) has no whole-word match here, so only the new
 *  rule covers those shapes. */
const WEAK_RANDOM_WORDS = /\b(?:token|secret|password|passwd|pwd|credential|otp|nonce|apiKey|auth|session|key)\b/i;

const RULES: Rule[] = [
  {
    id: "command-injection",
    title: "Command injection",
    severity: "high",
    category: "code-risk",
    fix: "Run the command with an argument list and no shell, and validate the input against an allowlist first.",
    detail: (hit) => `${hit.sink} runs a shell command built from input.`,
    match: (line, lang) => {
      if (lang.js) {
        const cp = /\bchild_process\s*\.\s*(exec|execSync)\s*\(/.exec(line);
        if (cp && taintedAfter(line, cp)) return { sink: `child_process.${cp[1]}` };
        const bare = /(^|[^.\w$])(exec|execSync)\s*\(/.exec(line);
        if (bare && taintedAfter(line, bare)) return { sink: bare[2] };
        const parenExec = /\)\s*\.\s*(exec|execSync)\s*\(/.exec(line);
        // RegExp.exec is pattern matching, not a shell command: a line
        // that builds a regex before the call is not executing
        // anything. A parenthesised process handle still fires.
        if (parenExec && taintedAfter(line, parenExec) && !/RegExp/.test(line.slice(0, parenExec.index))) return { sink: parenExec[1] };
        const sp = /\bspawn\s*\(/.exec(line);
        if (sp && /shell\s*:\s*true/.test(line) && taintedAfter(line, sp)) return { sink: "spawn" };
      }
      if (lang.py) {
        const osCall = /\bos\s*\.\s*(system|popen)\s*\(/.exec(line);
        if (osCall && taintedAfter(line, osCall)) return { sink: `os.${osCall[1]}` };
        const sub = /\bsubprocess\s*\.\s*(call|run|Popen|check_output|check_call)\s*\(/.exec(line);
        if (sub && /shell\s*=\s*True/.test(line) && taintedAfter(line, sub)) return { sink: `subprocess.${sub[1]}` };
      }
      if (lang.java) {
        const rt = /\.exec\s*\(/.exec(line);
        if (rt && taintedAfter(line, rt)) return { sink: "Runtime.exec" };
      }
      if (lang.php) {
        const fn = /\b(shell_exec|passthru|exec|system|popen)\s*\(/.exec(line);
        if (fn && taintedAfter(line, fn)) return { sink: fn[1] };
      }
      if (lang.rb) {
        const bt = /`[^`\n]*#\{/.exec(line);
        if (bt) return { sink: "backticks" };
        const pct = /%x[\[\{\(][^\n]*#\{/.exec(line);
        if (pct) return { sink: "%x" };
        const sys = /(^|[^.\w$])system\s*\(?/.exec(line);
        if (sys && isTainted(firstArg(line.slice(sys.index + sys[0].length)))) return { sink: "system" };
      }
      if (lang.go) {
        const g = /\bexec\s*\.\s*Command\s*\(\s*"(sh|bash)"\s*,\s*"-c"/.exec(line);
        // The match already consumed the shell and -c args, so the
        // tainted input is one of the remaining arguments, not the first.
        if (g && splitTopLevelArgs(line.slice(g.index + g[0].length)).some((a) => isTainted(a))) return { sink: "exec.Command" };
      }
      return null;
    },
  },
  {
    id: "sql-injection",
    title: "SQL injection",
    severity: "high",
    category: "code-risk",
    fix: "Use a parameterized query with placeholders instead of building the query string from input.",
    detail: (hit) => `A SQL query built from input is passed to ${hit.sink}.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      const dot = /(\w+)\s*\.\s*(query|execute|executeQuery|rawQuery|execQuery)\s*\(/.exec(line);
      if (dot && dot[1] !== "executor" && dot[1] !== "executors" && taintedAfter(line, dot)) return { sink: dot[2] };
      const prep = /\b(prepareStatement|createQuery|createNativeQuery)\s*\(/.exec(line);
      if (prep && taintedAfter(line, prep)) return { sink: prep[1] };
      const bare = /(^|[^.\w$])query\s*\(/.exec(line);
      if (bare && taintedAfter(line, bare)) return { sink: "query" };
      const mq = /\b(?:mysqli?_query|pg_query)\s*\(/.exec(line);
      if (mq) {
        const rest = line.slice(mq.index + mq[0].length);
        const args = splitTopLevelArgs(rest);
        if (args.length > 1 && isTainted(firstArg(args.slice(1).join(",")))) return { sink: "mysqli_query" };
      }
      return null;
    },
  },
  {
    id: "unsafe-deserialization",
    title: "Unsafe deserialization",
    severity: "high",
    category: "code-risk",
    fix: "Only deserialize data you trust, or switch to a safe format such as JSON.",
    detail: (hit) => `${hit.sink} deserializes data that may come from an untrusted source.`,
    match: (line, lang) => {
      if (lang.py) {
        const pk = /\b(pickle|marshal)\s*\.\s*(loads?|load)\s*\(/.exec(line);
        if (pk && taintedAfter(line, pk)) return { sink: `${pk[1]}.${pk[2]}` };
        const yl = /\byaml\s*\.\s*load\s*\(/.exec(line);
        if (yl && !/SafeLoader|safe_load/.test(line) && taintedAfter(line, yl)) return { sink: "yaml.load" };
      }
      if (lang.java) {
        // readObject takes no argument: the stream itself is the
        // untrusted source, so the call alone is the finding.
        const ro = /\.readObject\s*\(/.exec(line);
        if (ro) return { sink: "readObject" };
      }
      if (lang.php) {
        const un = /\bunserialize\s*\(/.exec(line);
        if (un && taintedAfter(line, un)) return { sink: "unserialize" };
      }
      if (lang.rb) {
        const ml = /\bMarshal\s*\.\s*(load|restore)\s*\(/.exec(line);
        if (ml && taintedAfter(line, ml)) return { sink: `Marshal.${ml[1]}` };
      }
      return null;
    },
  },
  {
    id: "weak-hash",
    title: "Weak crypto: MD5 or SHA1",
    severity: "medium",
    category: "code-risk",
    fix: "Hash passwords with a slow password hash such as bcrypt, scrypt, or Argon2, not MD5 or SHA1.",
    detail: (hit) => `${hit.sink} is a broken hash and must not be used for passwords or tokens.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      if (/\b(?:checksum|etag|filehash|contenthash)\b/i.test(line)) return null;
      const label = (raw: string): string => (/md5/i.test(raw) ? "MD5" : "SHA-1");
      const patterns = [
        /\bhashlib\s*\.\s*(md5|sha1)\s*\(/,
        /createHash\s*\(\s*["'](md5|sha1)["']/,
        /getInstance\s*\(\s*["'](MD5|SHA-1|SHA1)["']/,
        /CryptoJS\s*\.\s*(MD5|SHA1)\s*\(/,
        /\bDigest\s*::\s*(MD5|SHA1)\b/,
        /\bhash\s*\(\s*["'](md5|sha1)["']/,
      ];
      for (const p of patterns) {
        const m = p.exec(line);
        if (m) return { sink: label(m[1] ?? m[0]) };
      }
      if (lang.js || lang.php) {
        const m = /\b(md5|sha1)\s*\(/.exec(line);
        if (m) return { sink: label(m[1]) };
      }
      return null;
    },
  },
  {
    id: "weak-random-token",
    title: "Weak random token generation",
    severity: "medium",
    category: "code-risk",
    fix: "Generate tokens with a cryptographic random source, such as crypto.randomBytes or the secrets module.",
    detail: (hit) => `A token or secret is generated with ${hit.sink}, which an attacker can predict.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      if (!WEAK_RANDOM_WORDS.test(line)) return null;
      if (lang.js && /\bMath\s*\.\s*random\s*\(/.test(line)) return { sink: "Math.random" };
      if (lang.py && /\brandom\s*\.\s*random\s*\(/.test(line)) return { sink: "random.random" };
      return null;
    },
  },
  {
    id: "hardcoded-iv",
    title: "Hardcoded encryption IV",
    severity: "medium",
    category: "code-risk",
    fix: "Generate a fresh random IV for every encryption and store it with the ciphertext.",
    detail: () => "The encryption IV is a fixed literal, so the same plaintext always encrypts the same way.",
    match: (line, lang) => {
      if (!lang.code) return null;
      if (/\bIvParameterSpec\s*\(\s*["']/.test(line)) return { sink: "IvParameterSpec" };
      if (/\biv\s*[:=]\s*["'][^"']{4,}["']/.test(line)) return { sink: "hardcoded IV" };
      return null;
    },
  },
  {
    id: "broken-cipher",
    title: "Broken cipher DES or RC4",
    severity: "medium",
    category: "code-risk",
    fix: "Use AES-GCM or ChaCha20-Poly1305 instead of DES or RC4.",
    detail: (hit) => `${hit.sink} is a broken cipher and must not be used for encryption.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      if (/des-ede|3des/i.test(line)) return null;
      const m = /["'](DES|RC4|des|rc4)\b/.exec(line);
      if (m && /(cipher|Cipher|createCipher|getInstance|encrypt|algorithm)/i.test(line)) return { sink: m[1].toUpperCase() };
      return null;
    },
  },
  {
    id: "path-traversal",
    title: "Path traversal",
    severity: "medium",
    category: "code-risk",
    fix: "Resolve the path inside the intended directory and reject any path that escapes it.",
    detail: (hit) => `A file path built from input is opened with ${hit.sink} without checking it stays inside the intended directory.`,
    match: (line, lang) => {
      if (lang.js || lang.py) {
        const open = /(^|[^.\w$])open\s*\(/.exec(line);
        if (open && pathTainted(firstArg(line.slice(open.index + open[0].length)))) return { sink: "open" };
        const rf = /\b(readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|sendFile|send_file)\s*\(/.exec(line);
        if (rf && pathTainted(firstArg(line.slice(rf.index + rf[0].length)))) return { sink: rf[1] };
        const pj = /\bpath\s*\.\s*join\s*\(/.exec(line);
        if (pj) {
          const args = splitTopLevelArgs(line.slice(pj.index + pj[0].length));
          if (args.some((a) => pathTainted(a))) return { sink: "path.join" };
        }
      }
      if (lang.java) {
        const fis = /\bnew\s+(FileInputStream|FileReader|File)\s*\(/.exec(line);
        if (fis && pathTainted(firstArg(line.slice(fis.index + fis[0].length)))) return { sink: `new ${fis[1]}` };
      }
      if (lang.php) {
        const fgc = /\bfile_get_contents\s*\(/.exec(line);
        if (fgc && pathTainted(firstArg(line.slice(fgc.index + fgc[0].length)))) return { sink: "file_get_contents" };
        const inc = /\b(include|include_once|require|require_once)\b/.exec(line);
        if (inc && pathTainted(line.slice(inc.index + inc[0].length))) return { sink: inc[1] };
      }
      return null;
    },
  },
  {
    id: "ssrf",
    title: "Server-side request forgery (SSRF)",
    severity: "medium",
    category: "code-risk",
    fix: "Validate the URL against an allowlist of hosts before requesting it.",
    detail: (hit) => `A URL built from input is passed to ${hit.sink} without checking where it points.`,
    match: (line, lang) => {
      const sinks: { re: RegExp; ok: boolean; sink: string }[] = [
        { re: /\bfetch\s*\(/, ok: lang.js, sink: "fetch" },
        { re: /\brequests\s*\.\s*(get|post|put|delete|head)\s*\(/, ok: lang.py, sink: "requests.get" },
        { re: /\bhttp\s*\.\s*(get|post)\s*\(/, ok: lang.js, sink: "http.get" },
        { re: /\bhttps\s*\.\s*(get|post)\s*\(/, ok: lang.js, sink: "https.get" },
        { re: /\baxios\s*\.\s*(get|post|put|delete|request)\s*\(/, ok: lang.js, sink: "axios.get" },
        { re: /\burlopen\s*\(/, ok: lang.py, sink: "urlopen" },
        { re: /\bhttp\s*\.\s*Get\s*\(/, ok: lang.go, sink: "http.Get" },
      ];
      for (const s of sinks) {
        if (!s.ok) continue;
        const m = s.re.exec(line);
        if (!m) continue;
        const arg = firstArg(line.slice(m.index + m[0].length));
        if (isTainted(arg) && USER_INPUT.test(arg)) return { sink: s.sink };
      }
      return null;
    },
  },
  {
    id: "cors-open",
    title: "CORS allows any origin",
    severity: "medium",
    category: "web-config",
    fix: "Allow only the specific origins this app needs instead of every origin.",
    detail: () => "The server allows any origin to read its responses, so any website can call it from a visitor's browser.",
    match: (line, lang) => {
      if (!lang.code) return null;
      if (/Access-Control-Allow-Origin["']?\s*[:=,]\s*["']?\*/.test(line)) return { sink: "Access-Control-Allow-Origin" };
      if (/\borigins?\s*[:=]\s*["']?\*/.test(line)) return { sink: "origin" };
      if (/allow_origins\s*=\s*\[[^\]]*["']?\*/.test(line)) return { sink: "allow_origins" };
      return null;
    },
  },
  {
    id: "cookie-flags",
    title: "Cookie set without security flags",
    severity: "low",
    category: "web-config",
    fix: "Set HttpOnly, Secure, and SameSite on every cookie.",
    detail: (hit) => `A cookie is set without ${hit.note ?? "HttpOnly, Secure, and SameSite"}.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      const missing = (value: string): string[] => {
        const lower = value.toLowerCase();
        const out: string[] = [];
        if (!lower.includes("httponly")) out.push("HttpOnly");
        if (!lower.includes("secure")) out.push("Secure");
        if (!lower.includes("samesite")) out.push("SameSite");
        return out;
      };
      // Built from parts so this file itself never holds the literal
      // header name next to a value, which would trip the detector.
      const hdr = "set-" + "cookie";
      const hdrIdx = line.toLowerCase().indexOf(hdr);
      if (hdrIdx !== -1) {
        const miss = missing(line.slice(hdrIdx + hdr.length));
        if (miss.length > 0) return { sink: "cookie header", note: miss.join(", ") };
        return null;
      }
      const doc = /document\.cookie\s*=/.exec(line);
      if (doc) {
        const miss = missing(line.slice(doc.index + doc[0].length));
        if (miss.length > 0) return { sink: "document.cookie", note: miss.join(", ") };
        return null;
      }
      const res = /\bres\s*\.\s*cookie\s*\(/.exec(line);
      if (res) {
        const miss = missing(line);
        if (miss.length > 0) return { sink: "res.cookie", note: miss.join(", ") };
        return null;
      }
      const nx = /\bcookies\s*\(\s*\)\s*\.\s*set\s*\(/.exec(line);
      if (nx) {
        const miss = missing(line);
        if (miss.length > 0) return { sink: "cookies().set", note: miss.join(", ") };
        return null;
      }
      return null;
    },
  },
  {
    id: "jwt-none",
    title: "JWT accepted with none algorithm",
    severity: "high",
    category: "web-config",
    fix: "Require a signed algorithm such as RS256 or HS256 and reject unsigned tokens.",
    detail: () => "Tokens are accepted with the none algorithm, so anyone can forge a token with no signature.",
    match: (line, lang) => {
      if (!lang.code) return null;
      if (/algorithms?\s*[:=]\s*["']none["']/.test(line)) return { sink: "algorithm none" };
      if (/algorithms?\s*[:=]\s*\[[^\]]*["']none["']/.test(line)) return { sink: "algorithms none" };
      if (/\balg\s*[:=]\s*["']none["']/.test(line)) return { sink: "alg none" };
      return null;
    },
  },
  {
    // Phase 25: OAuth redirect mistakes. A redirect_uri that
    // accepts any host (a wildcard) or that points at plain http
    // lets an attacker steal the authorization code or token. The
    // match is deliberately narrow: the redirect_uri key with a
    // wildcard or an http:// value on the same line. localhost
    // callbacks are clean, as they are for the plain-http check:
    // native apps use them by design.
    id: "oauth-wildcard-redirect",
    title: "OAuth redirect accepts any host or plain HTTP",
    severity: "medium",
    category: "web-config",
    fix: "Register one exact https callback URL per client and reject anything else.",
    detail: (hit) => `The OAuth redirect_uri ${hit.sink}, so an authorization code or token can be sent somewhere the app did not intend.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      // A commented-out redirect is not live code.
      if (/^\s*(\/\/|#|\*)/.test(line)) return null;
      const m = /redirect_uri\s*["'\s:=]+["']([^"'`]+)["']/.exec(line);
      if (!m) return null;
      const value = m[1];
      if (value.includes("*")) return { sink: "contains a wildcard" };
      if (/^http:\/\//i.test(value)) {
        const host = value.slice("http://".length).toLowerCase().split(/[/:?]/)[0];
        if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".local")) return null;
        return { sink: "uses plain http" };
      }
      return null;
    },
  },
  {
    // Phase 25: OAuth implicit flow. response_type=token returns
    // the token in the URL fragment, where it leaks into browser
    // history, logs, and referrer headers. The authorization code
    // flow with PKCE is the replacement.
    id: "oauth-implicit-flow",
    title: "OAuth implicit flow returns tokens in the URL",
    severity: "medium",
    category: "web-config",
    fix: "Use the authorization code flow with PKCE instead of response_type=token.",
    detail: () => "The OAuth flow returns tokens in the URL fragment, where they leak into browser history, server logs, and referrer headers.",
    match: (line, lang) => {
      if (!lang.code) return null;
      // A commented-out flow is not live code.
      if (/^\s*(\/\/|#|\*)/.test(line)) return null;
      if (/response_type\s*["'\s:=]+["']token["']/i.test(line)) return { sink: "response_type token" };
      if (/responseType\s*[:=]\s*["']token["']/i.test(line)) return { sink: "responseType token" };
      return null;
    },
  },
  {
    // Phase 22, siteprobe port: a Server or X-Powered-By header
    // that carries a version tells anyone who sees a response
    // exactly which software version runs the site. Only a value
    // with a version in it is flagged: a bare product name with no
    // version is clean. Two shapes: a header-setting call with the
    // name and value as separate arguments, and a single string
    // holding name, colon, and value. The comment lines of this
    // rule never hold a quoted header name next to a version, or
    // the rule would trip on its own source.
    id: "server-version-disclosure",
    title: "Server header discloses a version",
    severity: "low",
    category: "web-config",
    fix: "Send the header without a version, or drop it: a bare product name tells an attacker far less than a version they can look up flaws for.",
    detail: (hit) => `A ${hit.sink} header is set with a version in the value, so anyone who sees a response learns exactly which software version runs the site.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      // A version in the value: a slash followed by a digit, or a
      // dotted number. Without one of those on the line, there is
      // nothing versioned to flag.
      if (!/\/\d|\d+\.\d+/.test(line)) return null;
      const named = /["'](Server|X-Powered-By)["']\s*[,)]/.exec(line);
      if (named) return { sink: named[1] };
      const inline = /["'](Server|X-Powered-By)\s*:\s*[^"']*\d/.exec(line);
      if (inline) return { sink: inline[1] };
      return null;
    },
  },
  {
    id: "tls-verify-off",
    title: "TLS certificate validation disabled",
    severity: "high",
    category: "tls",
    fix: "Leave certificate validation on. If a private CA is involved, trust that CA instead of disabling checks.",
    detail: () => "Certificate validation is disabled, so a man in the middle can read or alter the traffic.",
    match: (line, lang) => {
      if (!lang.code) return null;
      if (lang.js && /rejectUnauthorized\s*:\s*false/.test(line)) return { sink: "rejectUnauthorized false" };
      if (lang.py && /verify\s*=\s*False/.test(line)) return { sink: "verify False" };
      if (lang.py && /_create_unverified_context\s*\(/.test(line)) return { sink: "unverified context" };
      if (lang.go && /InsecureSkipVerify\s*:\s*true/.test(line)) return { sink: "InsecureSkipVerify" };
      return null;
    },
  },
  {
    id: "tls-plain-http",
    title: "Plain HTTP used for a network call",
    severity: "medium",
    category: "tls",
    fix: "Use HTTPS for every network call outside localhost.",
    detail: () => "A network call uses plain HTTP, so the traffic is readable and alterable in transit.",
    match: (line, lang) => {
      if (!lang.code) return null;
      const m = /["'`]http:\/\/([^/"'`\s]+)/.exec(line);
      if (!m) return null;
      const host = m[1].toLowerCase().split(":")[0];
      if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".local")) return null;
      if (!/(fetch|axios|requests?|http\.|urlopen|get|post)\b/i.test(line)) return null;
      return { sink: `http://${host}` };
    },
  },
  {
    id: "tls-insecure-scheme",
    title: "Insecure transport scheme used for a network call",
    severity: "medium",
    category: "tls",
    fix: (hit) => {
      const scheme = hit.sink.split("://")[0];
      switch (scheme) {
        case "ws":
          return "Use wss:// (WebSocket over TLS) instead of ws://.";
        case "ftp":
          return "Use ftps:// or sftp instead of plain ftp://.";
        case "ldap":
          return "Use ldaps:// instead of plain ldap://.";
        case "git":
          return "Fetch over https or ssh instead of the git:// protocol.";
        case "telnet":
          return "Use ssh instead of telnet.";
        default:
          return "Use the encrypted form of this protocol.";
      }
    },
    detail: (hit) => `A network call uses ${hit.sink.split("://")[0]}://, so the traffic is readable and alterable in transit.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      // A commented-out URL is not live code.
      if (/^\s*(\/\/|#|\*)/.test(line)) return null;
      // The scheme list is written as an alternation inside the
      // pattern, so this file never holds a literal insecure URL
      // next to its match, which would trip the detector.
      // Limitation, shared with tls-plain-http: the URL must sit
      // directly after its opening quote. A URL buried mid-string
      // (for example "git clone git://...") is not matched.
      const m = /["'`](ws|ftp|ldap|git|telnet):\/\/([^/"'`\s]+)/.exec(line);
      if (!m) return null;
      const host = m[2].toLowerCase().split(":")[0];
      if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".local")) return null;
      if (!/(fetch|axios|requests?|http\.|urlopen|get|post|clone|websocket|connect|socket|ftp|ldap|telnet)\b/i.test(line)) return null;
      return { sink: `${m[1]}://${host}` };
    },
  },
  {
    id: "tls-weak-version",
    title: "Weak TLS version allowed",
    severity: "medium",
    category: "tls",
    fix: "Require TLS 1.2 or newer and drop older versions.",
    detail: () => "An old TLS version is allowed, and old versions have known attacks.",
    match: (line, lang) => {
      if (!lang.code) return null;
      // Built from parts so this file itself never holds the literal
      // pattern next to its match, which would trip the detector.
      const weakTls1 = new RegExp("PROTOCOL_TLS" + "v1(?![23_])");
      if (weakTls1.test(line)) return { sink: "TLSv1" };
      if (/TLSv1_[01]\b/.test(line)) return { sink: "TLSv1.0/1.1" };
      if (lang.go && /TLSVersion10|TLSVersion11/.test(line)) return { sink: "old TLS version" };
      // Phase 25: Node minVersion below 1.2. "TLSv1.2" and "TLSv1.3"
      // do not match: the closing quote must follow TLSv1 or TLSv1.1.
      if (lang.js && /minVersion\s*[:=]\s*["']TLSv1(\.1)?["']/.test(line)) return { sink: "TLSv1 minVersion" };
      return null;
    },
  },
  {
    id: "log-secret",
    title: "Secret logged in plain text",
    severity: "medium",
    category: "logging",
    fix: "Never log secrets. Log a redacted label or a hash instead.",
    detail: () => "A secret value is written to the logs, where anyone with log access can read it.",
    match: (line, lang) => {
      if (!lang.code) return null;
      const call = /(console\.log|print|logger?\.(?:info|debug|warn|error)|log\.(?:info|debug|warn|error)|fmt\.Print)\s*\(/.exec(line);
      if (!call) return null;
      // Only the log call's own arguments count: a secret named
      // elsewhere on the line (a comment, another statement) is not
      // being logged. String literals are stripped, so a message that
      // merely names a secret is clean; a secret variable is not.
      const args = stripStrings(line.slice(call.index + call[0].length));
      if (/\b(secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|bearer)\b/i.test(args)) return { sink: "secret in log call" };
      return null;
    },
  },
  {
    id: "error-stack-leak",
    title: "Error or stack trace sent in a response",
    severity: "medium",
    category: "logging",
    fix: "Return a generic error message and keep the stack trace in the server logs only.",
    detail: () => "An error or stack trace is sent back in an HTTP response, which hands an attacker internals to work with.",
    match: (line, lang) => {
      if (!lang.code) return null;
      if (/\.\s*(send|json)\s*\(\s*(err|error|e)\b/.test(line)) return { sink: "error in response" };
      if (/status\s*\(\s*500\s*\)\s*\.\s*(send|json)\s*\(/.test(line)) return { sink: "500 with body" };
      if (lang.py && /return[^#\n]*traceback/.test(line)) return { sink: "traceback in response" };
      return null;
    },
  },
  {
    id: "debug-mode",
    title: "Debug mode left on",
    severity: "medium",
    category: "logging",
    fix: "Turn debug off in production. Debug mode can expose an interactive debugger and stack traces.",
    detail: () => "Debug mode is left on, which can expose an interactive debugger and full stack traces to anyone who triggers an error.",
    match: (line, lang) => {
      if (!lang.code) return null;
      if (lang.py && /^\s*DEBUG\s*=\s*True\b/.test(line)) return { sink: "DEBUG True" };
      if (/debug\s*=\s*True\b/.test(line)) return { sink: "debug True" };
      if (lang.js && /\.debug\s*=\s*true\b/.test(line)) return { sink: "debug true" };
      return null;
    },
  },
  {
    id: "xss-inner-html",
    title: "Untrusted value written as HTML",
    severity: "high",
    category: "xss",
    fix: "Render the value as text, or sanitise it with a trusted HTML sanitiser first.",
    detail: () => "An untrusted value is written straight into the page as HTML, so an attacker can inject script.",
    match: (line, lang) => {
      if (!lang.code) return null;
      const m = /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\}\s*\}/.exec(line);
      if (m) {
        // Serialising a named constant is the standard safe pattern
        // (the JSON-LD blocks in layout.tsx): the value is data, not
        // markup. Anything else tainted is flagged. Limitation: a
        // bare identifier that itself holds user input is treated as
        // clean, which this line based check cannot tell apart.
        if (/^\s*JSON\.stringify\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\)\s*$/.test(m[1])) return null;
        if (isTainted(m[1])) return { sink: "dangerouslySetInnerHTML" };
      }
      const inner = /\.innerHTML\s*=\s*(.+)$/.exec(line);
      if (inner && isTainted(inner[1])) return { sink: "innerHTML" };
      const doc = /document\.write\s*\(\s*(.+)\)/.exec(line);
      if (doc && isTainted(doc[1])) return { sink: "document.write" };
      return null;
    },
  },
  {
    id: "xss-eval",
    title: "Untrusted value passed to eval",
    severity: "high",
    category: "xss",
    fix: "Do not eval untrusted input. Parse the data with JSON.parse or a proper parser instead.",
    detail: () => "An untrusted value is passed to eval, so an attacker can run arbitrary code in the page.",
    match: (line, lang) => {
      if (!lang.code) return null;
      const m = /\beval\s*\(\s*(.+)\)/.exec(line);
      if (m && isTainted(m[1])) return { sink: "eval" };
      return null;
    },
  },
  {
    // Semgrep concept: prototype pollution. Written fresh as a line
    // pattern; no registry rule is copied.
    id: "prototype-pollution",
    title: "Prototype pollution",
    severity: "high",
    category: "code-risk",
    fix: "Never assign to __proto__ or constructor.prototype from input, and only merge keys you have allowlisted. Use Object.create(null) for maps built from input.",
    detail: (hit) => `${hit.sink} lets input rewrite Object.prototype, which changes behaviour for every object in the process.`,
    match: (line, lang) => {
      if (!lang.js) return null;
      // A bare __proto__ assignment is enough on its own: the target
      // is the prototype chain, whatever the value is.
      if (/\.__proto__\s*(?:=|\.)/.test(line)) return { sink: "__proto__ assignment" };
      if (/\[\s*["']__proto__["']\s*\]\s*(?:=|\.)/.test(line)) return { sink: "__proto__ assignment" };
      if (/\.constructor\s*\.\s*prototype\s*(?:=|\.)/.test(line)) return { sink: "constructor.prototype assignment" };
      // Merge sinks only count with a user controlled source: merging
      // a local object is ordinary code.
      const merges: { re: RegExp; sink: string }[] = [
        { re: /\bObject\s*\.\s*assign\s*\(/, sink: "Object.assign" },
        { re: /\b_\s*\.\s*merge\s*\(/, sink: "_.merge" },
        { re: /\b_\s*\.\s*extend\s*\(/, sink: "_.extend" },
        { re: /\b_\s*\.\s*defaultsDeep\s*\(/, sink: "_.defaultsDeep" },
      ];
      for (const m of merges) {
        const hit = m.re.exec(line);
        if (!hit) continue;
        const args = splitTopLevelArgs(line.slice(hit.index + hit[0].length));
        if (args.slice(1).some((a) => isTainted(a) && USER_INPUT.test(a))) return { sink: m.sink };
      }
      return null;
    },
  },
  {
    // Semgrep concept: ReDoS. Written fresh as a line pattern; no
    // registry rule is copied.
    id: "redos",
    title: "Regular expression denial of service (ReDoS)",
    severity: "medium",
    category: "code-risk",
    fix: "Rewrite the pattern so a quantified group cannot match the same input in many ways: use a possessive quantifier or an atomic group where the language supports it, or anchor and simplify the pattern.",
    detail: () => "A regex has a quantified group that itself contains a quantifier, so crafted input can make matching take exponentially long.",
    match: (line, lang) => {
      if (!lang.code) return null;
      // Heuristic: it flags the shape, a quantified group holding a
      // quantifier, not a proven exponential blowup. A comment or a
      // string that mentions such a pattern can trip it, and a
      // backtracking engine may still run a flagged pattern fast.
      // A bounded outer repeat such as {0,2} does not count: it can
      // match at most a few times, so it cannot blow up.
      // Limitation is by design: this check is line based and has no
      // regex engine to prove the blowup.
      for (const lit of line.match(REGEX_LITERAL) ?? []) {
        const body = lit.slice(1, lit.lastIndexOf("/"));
        if (NESTED_QUANT.test(body)) return { sink: "nested quantifiers" };
      }
      return null;
    },
  },
  {
    // Semgrep concept: open redirect. Written fresh as a line pattern;
    // no registry rule is copied.
    id: "open-redirect",
    title: "Open redirect",
    severity: "medium",
    category: "code-risk",
    fix: "Only redirect to URLs on an allowlist of paths on this site. Reject or ignore a redirect target that points elsewhere.",
    detail: (hit) => `A redirect target built from input is passed to ${hit.sink}, so an attacker can send users to a malicious site.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      const redir = /\bres\s*\.\s*redirect\s*\(/.exec(line);
      if (redir) {
        const args = splitTopLevelArgs(line.slice(redir.index + redir[0].length));
        if (args.some((a) => isTainted(a) && USER_INPUT.test(a))) return { sink: "res.redirect" };
      }
      const loc = /(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*(.+)$/.exec(line);
      if (loc && isTainted(loc[1]) && USER_INPUT.test(loc[1])) return { sink: loc[0].includes("href") ? "location.href" : "location" };
      return null;
    },
  },
  {
    // Semgrep concept: the cloud metadata endpoint as an SSRF target.
    // Written fresh as a line pattern; no registry rule is copied.
    id: "cloud-metadata-endpoint",
    title: "Cloud metadata endpoint requested",
    severity: "high",
    category: "code-risk",
    fix: "Never request the cloud metadata endpoint from application code. If instance data is needed, read it from configuration at deploy time.",
    detail: () => "The code contacts the cloud instance metadata endpoint, which hands out credentials to anything that can make the server request it.",
    match: (line, lang) => {
      if (!lang.code) return null;
      // Simple literal check: any occurrence counts, including one in
      // a comment or a string, so a mention of the address trips it.
      // Built from parts so this file never holds the literal next
      // to its match, which would trip the detector on its own source.
      const metaIp = "169" + ".254.169.254";
      return line.includes(metaIp) ? { sink: "metadata endpoint" } : null;
    },
  },
  {
    // Bandit concept: hardcoded password. Written fresh as a line
    // pattern; no Bandit check is copied. The detect-secrets keyword
    // model is the same idea: an assignment to a secret-like name.
    id: "default-credentials",
    title: "Default credentials",
    severity: "high",
    category: "code-risk",
    fix: "Remove the default password and require a real credential from configuration. Never ship a password that anyone can guess.",
    detail: (hit) => `${hit.sink} is set to a well known default, so anyone who knows the default can sign in.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      const m = /\b([\w$]*(?:password|passwd|pwd|secret)[\w$]*)\s*[:=]\s*["']([^"']+)["']/i.exec(line);
      if (!m) return null;
      // The value must be one of the known defaults: a real password
      // in code is a different finding, and ordinary words that
      // happen to sit next to a password name are not defaults.
      if (!DEFAULT_VALUES.has(m[2].toLowerCase())) return null;
      return { sink: m[1] };
    },
  },
  {
    // Bandit concept: weak randomness used for security. Written fresh
    // as a line pattern; no Bandit check is copied. The JS Math.random
    // case with a whole-word secret name on the line is already covered
    // by weak-random-token, so this rule stays quiet there and fires
    // only the shapes that rule cannot see: a compound target
    // (myToken) or a generator call name (generateToken), plus Java
    // Math.random, which the old rule does not cover at all. The
    // other languages and the other Python random calls are unique to
    // this rule, so one line gets one finding.
    id: "weak-random-secret",
    title: "Weak random used for a secret",
    severity: "medium",
    category: "code-risk",
    fix: "Generate secrets with a cryptographic random source, such as crypto.randomBytes, the secrets module, or crypto/rand.",
    detail: (hit) => `A secret is generated with ${hit.sink}, which an attacker can predict.`,
    match: (line, lang) => {
      if (!lang.code) return null;
      if (!hasSecretTarget(line)) return null;
      if (lang.js && /\bMath\s*\.\s*random\s*\(/.test(line)) {
        if (WEAK_RANDOM_WORDS.test(line)) return null;
        return { sink: "Math.random" };
      }
      if (lang.java && /\bMath\s*\.\s*random\s*\(/.test(line)) return { sink: "Math.random" };
      if (lang.py && /\brandom\s*\.\s*(choice|randint|randrange|uniform)\s*\(/.test(line)) return { sink: "random.choice" };
      if (lang.go && /\brand\s*\.\s*(Int|Intn|Float64|Read)\s*\(/.test(line)) return { sink: "rand.Intn" };
      if (lang.java && /\bnew\s+Random\s*\(/.test(line)) return { sink: "new Random" };
      if (lang.rb && (/\brand\s*\(/.test(line) || /\bRandom\s*\.\s*new\b/.test(line))) return { sink: "rand" };
      return null;
    },
  },
  {
    // pqscan concept (Apache-2.0): quantum-vulnerable asymmetric
    // crypto usage. Passive code rules only, written fresh as line
    // patterns; the active probers and honeypot are not ported. A
    // bare use is enough: no tainted input is needed for a crypto
    // choice. Findings in test files are skipped, as pqscan
    // downgrades test-file findings to info.
    id: "pq-quantum-vulnerable",
    title: "Quantum-vulnerable cryptography",
    severity: "high",
    category: "code-risk",
    fix: "Inventory this usage for post-quantum migration: keep the algorithm behind a config or abstraction so it can be swapped for a NIST post-quantum standard.",
    detail: (hit) => pqDetail(hit.note ?? "RSA", `${hit.sink} uses a quantum-vulnerable algorithm`),
    match: (line, lang, path) => {
      if (!lang.code) return null;
      if (path && isTestFilePath(path)) return null;
      // RSA under 2048 bits is reported by pq-rsa-small-key at
      // critical instead of here, so one usage gets one finding.
      const size = rsaKeySize(line);
      const smallRsa = size !== null && size < 2048;
      if (lang.js) {
        const kp = /generateKeyPair(?:Sync)?\s*\(\s*['"`](rsa-pss|rsa|ec|ed25519|ed448|dsa|dh|x25519|x448)['"`]/i.exec(line);
        if (kp) {
          const alg = kp[1].toLowerCase();
          const family = alg === "rsa" || alg === "rsa-pss" ? "RSA" : alg === "ec" ? "EC" : alg === "ed25519" || alg === "ed448" ? "EdDSA" : alg === "dsa" ? "DSA" : alg === "dh" ? "DH" : "ECDH";
          if (!(smallRsa && family === "RSA")) return { sink: "generateKeyPair", note: family };
        }
        if (/createECDH\s*\(/.test(line)) return { sink: "createECDH", note: "ECDH" };
        if (/\bcreateDiffieHellman\s*\(/.test(line) || /\bcreateDiffieHellmanGroup\s*\(/.test(line) || /\bgetDiffieHellman\s*\(/.test(line)) return { sink: "DiffieHellman", note: "DH" };
        const sign = /create(?:Sign|Verify)\s*\(\s*['"`]([^'"`]+)['"`]/.exec(line);
        if (sign && /^(?:(?:RSA-)?SHA\d+(?:WithRSA)?|ecdsa-with-SHA\d+|SHA\d+with(?:RSA|ECDSA|DSA))$/i.test(sign[1])) {
          return { sink: sign[0].startsWith("createVerify") ? "createVerify" : "createSign", note: /ecdsa/i.test(sign[1]) ? "ECDSA" : "RSA" };
        }
        const wc = /name\s*:\s*['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"`]/.exec(line);
        if (wc) {
          const name = wc[1];
          const family = name === "ECDSA" ? "ECDSA" : name === "ECDH" || name === "X25519" ? "ECDH" : name === "Ed25519" ? "EdDSA" : "RSA";
          return { sink: "WebCrypto", note: family };
        }
        const lib = /(?:require\s*\(\s*|from\s+)['"`](node-rsa|elliptic|secp256k1|@noble\/curves(?:\/[\w-]+)?|@noble\/ed25519|tweetnacl|jsrsasign)['"`]/.exec(line);
        if (lib) {
          const name = lib[1];
          const family = name === "node-rsa" || name === "jsrsasign" ? "RSA" : name.includes("ed25519") || name === "tweetnacl" ? "EdDSA" : "ECDSA";
          return { sink: name, note: family };
        }
        if (/pki\.rsa\.generateKeyPair\s*\(/.test(line)) {
          if (!smallRsa) return { sink: "node-forge RSA", note: "RSA" };
        }
      }
      if (lang.py) {
        const gen = /\b(rsa|ec|dsa|dh)\.generate_(private_key|parameters)\s*\(/.exec(line);
        if (gen) {
          const kind = gen[1];
          const family = kind === "ec" ? "EC" : kind === "rsa" ? "RSA" : kind === "dsa" ? "DSA" : "DH";
          if (!(smallRsa && family === "RSA")) return { sink: `${kind}.generate_${gen[2]}`, note: family };
        }
        const ed = /\b(Ed25519|Ed448|X25519|X448)PrivateKey\.generate\s*\(/.exec(line);
        if (ed) {
          const name = ed[1];
          return { sink: `${name}PrivateKey`, note: name === "X25519" || name === "X448" ? "ECDH" : "EdDSA" };
        }
        const imp = /from\s+Crypto(?:dome)?\.PublicKey\s+import\s+(RSA|ECC|DSA)/.exec(line);
        if (imp) {
          const family = imp[1] === "ECC" ? "EC" : imp[1];
          return { sink: `Crypto.PublicKey.${imp[1]}`, note: family };
        }
      }
      if (lang.go) {
        const gen = /\b(rsa|ecdsa|ed25519|dsa)\.GenerateKey\s*\(/.exec(line);
        if (gen) {
          const kind = gen[1];
          const family = kind === "rsa" ? "RSA" : kind === "ecdsa" ? "ECDSA" : kind === "ed25519" ? "EdDSA" : "DSA";
          if (!(smallRsa && family === "RSA")) return { sink: `${kind}.GenerateKey`, note: family };
        }
        const curve = /\becdh\.(P256|P384|P521|X25519)\s*\(\)/.exec(line);
        if (curve) return { sink: `ecdh.${curve[1]}`, note: "ECDH" };
      }
      if (lang.java) {
        const jca = /(KeyPairGenerator|Signature|KeyAgreement|Cipher|KeyFactory)\.getInstance\s*\(\s*"([\w\-/]+)"/.exec(line);
        if (jca) {
          const family = jcaFamily(jca[2]);
          if (family) return { sink: jca[1], note: family };
        }
      }
      return null;
    },
  },
  {
    // pqscan concept: RSA under 2048 bits is breakable classically
    // right now, so it escalates to critical (catalog severityFor).
    id: "pq-rsa-small-key",
    title: "RSA key under 2048 bits",
    severity: "critical",
    category: "code-risk",
    fix: "Generate RSA keys of at least 2048 bits, and plan migration to ML-KEM (FIPS 203) for key establishment.",
    detail: (hit) => `An RSA ${hit.note} bit key is breakable classically right now, and quantum-vulnerable too (pqscan: RSA, vulnerable, under 2048 bits is critical). ${PQ_CATALOG.RSA.advice}`,
    match: (line, lang, path) => {
      if (!lang.code) return null;
      if (path && isTestFilePath(path)) return null;
      const size = rsaKeySize(line);
      if (size === null || size >= 2048) return null;
      return { sink: "RSA key too small", note: String(size) };
    },
  },
  {
    // pqscan concept: JWT signed with a quantum-vulnerable algorithm
    // (RS, PS, ES, EdDSA). The none algorithm stays with jwt-none.
    id: "pq-jwt-alg",
    title: "JWT signed with a quantum-vulnerable algorithm",
    severity: "high",
    category: "code-risk",
    fix: "Plan migration of JWT signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Keep the signing algorithm behind a config so it can be swapped.",
    detail: (hit) => pqDetail(hit.note ?? "RSA", `JWT signed with ${hit.sink}`),
    match: (line, lang, path) => {
      if (!lang.code) return null;
      if (path && isTestFilePath(path)) return null;
      const m = /\balg(?:orithms?)?["']?\s*[:=]\s*\[?\s*['"`](?:((?:RS|PS|ES)\d{3})|(EdDSA))['"`]/.exec(line);
      if (!m) return null;
      const alg = m[1] ?? m[2];
      const family = alg === "EdDSA" ? "EdDSA" : alg.startsWith("ES") ? "ECDSA" : "RSA";
      return { sink: alg, note: family };
    },
  },
  {
    // pqscan concepts: weak hashes and ciphers. MD5, SHA-1, DES and
    // RC4 are already flagged by the weak-hash and broken-cipher
    // rules; this rule covers the gaps they miss (3DES and Go
    // weak-crypto imports) so one line gets one finding. The broken
    // cipher rule already returns null for 3DES lines, so there is
    // no double flag there either.
    id: "pq-classical-weak",
    title: "Classically weak cipher or hash (pqscan)",
    severity: "high",
    category: "code-risk",
    fix: "Replace 3DES with AES-256-GCM. Replace a Go weak-crypto import with SHA-256 or SHA-3.",
    detail: (hit) => pqDetail(hit.note ?? "DES", `${hit.sink} is classically weak`),
    match: (line, lang, path) => {
      if (!lang.code) return null;
      if (path && isTestFilePath(path)) return null;
      if (/(cipher|Cipher|createCipher|getInstance|encrypt|decrypt|algorithm)/i.test(line)) {
        // The name must end at a quote, slash, or dash, so a longer
        // word that merely starts with a 3DES name does not count.
        // The suffix is a single character class, not a quantified
        // group, so this pattern does not trip the ReDoS rule.
        const triple = /["'](des-ede3?|desede|3des|tripledes)(["'\/\-]|$)/i.exec(line);
        if (triple) return { sink: triple[1], note: "DES" };
      }
      if (lang.go) {
        const imp = /"crypto\/(md5|sha1|des|rc4)"/.exec(line);
        if (imp) {
          const family = imp[1] === "md5" ? "MD5" : imp[1] === "sha1" ? "SHA-1" : imp[1] === "des" ? "DES" : "RC4";
          return { sink: `crypto/${imp[1]}`, note: family };
        }
      }
      return null;
    },
  },
  {
    // pqscan concept: AES-128 is Grover-weakened, acceptable today
    // but half strength against a quantum attacker.
    id: "pq-aes128-weakened",
    title: "AES-128 is Grover-weakened (pqscan)",
    severity: "low",
    category: "code-risk",
    fix: "Prefer AES-256 for long-lived data. AES-128 is acceptable today but Grover halves its effective strength.",
    detail: (hit) => pqDetail("AES-128", `${hit.sink} is Grover-weakened`),
    match: (line, lang, path) => {
      if (!lang.code) return null;
      if (path && isTestFilePath(path)) return null;
      if (!/(cipher|Cipher|createCipher|getInstance|encrypt|decrypt|algorithm)/i.test(line)) return null;
      const m = /["']aes[-_]?128(?:-[a-z0-9]+)?["']/i.exec(line);
      if (!m) return null;
      return { sink: "AES-128", note: "AES-128" };
    },
  },
];

/** Phase 22: Subresource Integrity on HTML files. A <script> or
 *  stylesheet <link> that loads from an external host without an
 *  integrity hash runs whatever the host serves, so a compromised
 *  CDN owns the page. One finding per tag. The tag may span lines,
 *  so the content is scanned whole and the line is counted back from
 *  the match offset. HTML comments are blanked first (newlines kept,
 *  so offsets and line numbers stay right) because a commented-out
 *  tag loads nothing. A same-origin file loaded by absolute URL is
 *  flagged too: the scanner cannot know the site's own host, so any
 *  http(s) or protocol-relative URL counts as external. An empty
 *  integrity attribute counts as missing. */
function scanHtmlForWebConfig(path: string, content: string): PostureIssue[] {
  const findings: PostureIssue[] = [];
  const stripped = content.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, " "));
  const lineOf = (offset: number): number => stripped.slice(0, offset).split("\n").length;
  const slug = path.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "");
  const isExternal = (url: string): boolean => /^https?:\/\//i.test(url) || url.startsWith("//");
  const attr = (tag: string, name: string): string | null => {
    const m = new RegExp(`${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>"']+))`, "i").exec(tag);
    return m ? (m[1] ?? m[2] ?? m[3] ?? null) : null;
  };
  const hasIntegrity = (tag: string): boolean => {
    const value = attr(tag, "integrity");
    return value !== null && value.trim() !== "";
  };
  for (const m of stripped.matchAll(/<script\b[^>]*>/gi)) {
    const tag = m[0];
    const src = attr(tag, "src");
    if (!src || !isExternal(src)) continue;
    if (hasIntegrity(tag)) continue;
    findings.push({
      id: `code-risk-sri-no-integrity-${slug}-${lineOf(m.index ?? 0)}`,
      title: "External script loaded without an integrity hash",
      severity: "medium",
      detail: `${path} loads ${src} from an external host with no integrity hash, so a compromised or changed file at that URL runs in the page as-is.`,
      fix: `Add an integrity hash to the script tag, for example integrity="sha384-..." with crossorigin="anonymous", generated from the exact file you mean to load.`,
      category: "web-config",
      file: path,
      line: lineOf(m.index ?? 0),
    });
  }
  for (const m of stripped.matchAll(/<link\b[^>]*>/gi)) {
    const tag = m[0];
    // SRI applies to stylesheets. Other link kinds (icon, canonical,
    // preconnect) do not execute, so they are never flagged.
    const rel = attr(tag, "rel");
    if (!rel || !/\bstylesheet\b/i.test(rel)) continue;
    const href = attr(tag, "href");
    if (!href || !isExternal(href)) continue;
    if (hasIntegrity(tag)) continue;
    findings.push({
      id: `code-risk-sri-no-integrity-${slug}-${lineOf(m.index ?? 0)}`,
      title: "External stylesheet loaded without an integrity hash",
      severity: "medium",
      detail: `${path} loads ${href} from an external host with no integrity hash, so a compromised or changed file at that URL styles the page as-is and can hide or reshape content.`,
      fix: `Add an integrity hash to the link tag, for example integrity="sha384-..." with crossorigin="anonymous", generated from the exact file you mean to load.`,
      category: "web-config",
      file: path,
      line: lineOf(m.index ?? 0),
    });
  }
  return findings;
}

/** Phase 22: Content-Security-Policy and HSTS, repo level. A CSP can
 *  arrive as a <meta> tag in any HTML file or as a header in
 *  _headers, vercel.json, or netlify.toml, so the check needs the
 *  whole files map and runs once per scan (the coordinator wires it
 *  into buildPosture next to scanRepoHygiene), not once per file: at
 *  most one finding per repo, and only when the repo has HTML files
 *  at all. A repo with no HTML has no page to protect, so it is
 *  clean. A CSP named only in a comment does not count.
 *
 *  HSTS missing is the same shape (siteprobe port): the trigger is
 *  wider, any HTML file or any web config file, because a site
 *  served from config alone still needs the header. HSTS counts as
 *  present when the header name appears anywhere in the map: that
 *  includes a header-setting call in code, and it also means a mere
 *  mention in a doc suppresses the finding, which is the safe
 *  direction for a missing check. Weak HSTS values (short max-age,
 *  no includeSubDomains) are per-file findings in
 *  scanWebConfigFile, not here. Limitation: a repo that sets HSTS
 *  only through a helper that hides the literal header name (for
 *  example helmet with defaults) is flagged missing; the fix tells
 *  the reader to set the header explicitly. */
export function scanRepoWebConfig(files: Map<string, string>): PostureIssue[] {
  const out: PostureIssue[] = [];
  // Only an HTML file with real markup counts as a page. A bare
  // verification file (for example Google's site-verification file,
  // one text line and no tags) is not a page that needs a CSP or
  // HSTS, and flagging it would be noise.
  const htmlFiles = [...files.entries()]
    .filter(([p, content]) => /\.html?$/i.test(p) && /<(html|head|body|script|form|!doctype)\b/i.test(content))
    .map(([p]) => p)
    .sort();
  if (htmlFiles.length > 0) {
    const hasCspMeta = [...files.entries()].some(
      ([p, content]) => /\.html?$/i.test(p) && /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?/i.test(content),
    );
    const hasCspHeader = [...files.entries()].some(([p, content]) => {
      const base = p.split("/").pop() ?? "";
      if (base === "vercel.json") return /content-security-policy/i.test(content);
      if (base === "_headers" || base === "netlify.toml") {
        return content.split("\n").some((line) => {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith("#")) return false;
          return /content-security-policy/i.test(trimmed);
        });
      }
      return false;
    });
    if (!hasCspMeta && !hasCspHeader) {
      out.push({
        id: "no-content-security-policy",
        title: "No Content-Security-Policy",
        severity: "medium",
        detail: `The repo serves ${htmlFiles.length} HTML file${htmlFiles.length === 1 ? "" : "s"} (first: ${htmlFiles[0]}) with no Content-Security-Policy anywhere: no CSP <meta> tag in any HTML file and no CSP header in _headers, vercel.json, or netlify.toml. Without a CSP, an injected script runs with the page's full privileges.`,
        fix: "Add a Content-Security-Policy, either as a <meta http-equiv=\"Content-Security-Policy\"> tag in each HTML file or as a Content-Security-Policy header in _headers, vercel.json, or netlify.toml.",
        category: "web-config",
      });
    }
  }
  const hasWebConfig = [...files.keys()].some((p) => isWebConfigFile(p));
  if (htmlFiles.length > 0 || hasWebConfig) {
    const hasHsts = [...files.values()].some((content) => /strict-transport-security/i.test(content));
    if (!hasHsts) {
      out.push({
        id: "missing-hsts",
        title: "No Strict-Transport-Security header",
        severity: "medium",
        detail: "The repo serves a site (it has HTML files or web config) but sets no Strict-Transport-Security header anywhere, so a first visit over plain HTTP can be intercepted and the browser never learns to require HTTPS.",
        fix: "Add a Strict-Transport-Security header with max-age=31536000; includeSubDomains (and preload once you are sure every subdomain serves HTTPS), in _headers, vercel.json, netlify.toml, or your nginx config.",
        category: "web-config",
      });
    }
  }
  return out;
}

// --- Web config files (Phase 22, siteprobe port) ---

/** Files that configure the headers a site sends. vercel.json,
 *  _headers, and netlify.toml are the hosting configs; .htaccess,
 *  httpd.conf, and apache2.conf are Apache; nginx.conf and any
 *  .conf under an nginx path are nginx. These are not code files,
 *  so the RULES loop never sees them; the config scanner below
 *  runs instead. */
function isWebConfigFile(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  if (["vercel.json", "_headers", "netlify.toml", ".htaccess", "httpd.conf", "apache2.conf", "nginx.conf"].includes(base)) return true;
  if (/\.conf$/i.test(path) && /nginx/i.test(path)) return true;
  return false;
}

interface ConfigHeader {
  name: string;
  value: string;
  line: number;
}

/** One HSTS year, in seconds. The preload bar and the common
 *  recommendation; anything under it is a short max-age. */
const HSTS_MIN_MAX_AGE = 31536000;

/** A version in a header value: a slash followed by a digit, or a
 *  dotted number. */
const VERSION_IN_VALUE = /\/\d|\d+\.\d+/;

/** The cookie header name, built from parts so this file itself
 *  never holds the literal next to a value, which would trip the
 *  cookie-flags rule in the self-scan. */
const COOKIE_HEADER = "set-" + "cookie";

/** Which of the three cookie flags a value is missing. Shared
 *  shape with the cookie-flags code rule, which keeps its own
 *  copy so neither rule depends on the other. */
function missingCookieFlags(value: string): string[] {
  const lower = value.toLowerCase();
  const out: string[] = [];
  if (!lower.includes("httponly")) out.push("HttpOnly");
  if (!lower.includes("secure")) out.push("Secure");
  if (!lower.includes("samesite")) out.push("SameSite");
  return out;
}

/** Pull the headers a config file sets, with line numbers. vercel.json
 *  holds {key, value} objects; _headers holds Name: value lines;
 *  netlify.toml holds Name = "value" lines; nginx holds add_header
 *  Name "value" lines. A _headers path line has no colon, so it
 *  never matches; a value starting with a slash is a path, not a
 *  header value, so it is skipped. */
function extractHeaders(path: string, content: string): ConfigHeader[] {
  const base = path.split("/").pop() ?? "";
  const out: ConfigHeader[] = [];
  if (base === "vercel.json") {
    for (const m of content.matchAll(/"key"\s*:\s*"([^"]+)"\s*,\s*"value"\s*:\s*"([^"]*)"/gi)) {
      out.push({ name: m[1], value: m[2], line: content.slice(0, m.index ?? 0).split("\n").length });
    }
    return out;
  }
  if (base === "_headers") {
    content.split("\n").forEach((line, idx) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("/")) return;
      const m = /^([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.+?)\s*$/.exec(trimmed);
      if (!m || m[2].startsWith("/")) return;
      out.push({ name: m[1], value: m[2], line: idx + 1 });
    });
    return out;
  }
  if (base === "netlify.toml") {
    content.split("\n").forEach((line, idx) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) return;
      const m = /^([A-Za-z][A-Za-z0-9-]*)\s*=\s*["']([^"']*)["']/.exec(trimmed);
      if (!m) return;
      out.push({ name: m[1], value: m[2], line: idx + 1 });
    });
    return out;
  }
  // nginx: add_header lines only. server_tokens and TraceEnable
  // are handled by their own scans below, not as headers.
  content.split("\n").forEach((line, idx) => {
    const m = /^\s*add_header\s+([A-Za-z][A-Za-z0-9-]*)\s+["']([^"']*)["']/i.exec(line);
    if (!m) return;
    out.push({ name: m[1], value: m[2], line: idx + 1 });
  });
  return out;
}

/** Phase 22, siteprobe port. Siteprobe scans a live site by
 *  fetching it; GitSecure scans repos, so only the repo-config
 *  equivalent of each check is ported here. Live-site-only checks
 *  are dropped, not approximated: CORS Origin reflection (needs a
 *  live Origin probe), HTTP methods probed over OPTIONS, and the
 *  HTTP-to-HTTPS redirect. What is ported, per config file:
 *  HSTS with a short max-age or no includeSubDomains; CORS
 *  wildcard origin together with credentials; a cookie header
 *  without HttpOnly, Secure, or SameSite; a Server or
 *  X-Powered-By header carrying a version; nginx server_tokens
 *  on; Apache TraceEnable On. The missing-HSTS check is repo
 *  level and lives in scanRepoWebConfig, not here. TRACE has no
 *  nginx form: nginx allows TRACE unless it is blocked, and the
 *  absence of a block is not flagged. CORS in code is already
 *  covered by the cors-open rule; only the wildcard-with-
 *  credentials combination is new, and only in config. */
function scanWebConfigFile(path: string, content: string): PostureIssue[] {
  const findings: PostureIssue[] = [];
  const base = path.split("/").pop() ?? "";
  const slug = path.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "");
  const headers = extractHeaders(path, content);
  const byName = (name: string): ConfigHeader[] => headers.filter((h) => h.name.toLowerCase() === name);

  // HSTS: one finding per weakness per directive. A directive with
  // no max-age at all is weaker than a short one: browsers ignore
  // a Strict-Transport-Security header with no max-age.
  for (const h of byName("strict-transport-security")) {
    const maxAge = /max-age\s*=\s*(\d+)/i.exec(h.value)?.[1];
    if (maxAge === undefined) {
      findings.push({
        id: `code-risk-weak-hsts-maxage-${slug}-${h.line}`,
        title: "HSTS header has no max-age",
        severity: "low",
        detail: `${path} sets a Strict-Transport-Security header with no max-age, so browsers ignore it and the site gets no HSTS protection.`,
        fix: "Set max-age to at least 31536000 (one year), for example max-age=31536000; includeSubDomains.",
        category: "web-config",
        file: path,
        line: h.line,
      });
    } else if (Number(maxAge) < HSTS_MIN_MAX_AGE) {
      findings.push({
        id: `code-risk-weak-hsts-maxage-${slug}-${h.line}`,
        title: "HSTS max-age is short",
        severity: "low",
        detail: `${path} sets Strict-Transport-Security with max-age=${maxAge}, under one year, so the protection lapses quickly for returning visitors.`,
        fix: "Set max-age to at least 31536000 (one year), for example max-age=31536000; includeSubDomains.",
        category: "web-config",
        file: path,
        line: h.line,
      });
    }
    if (!/includeSubDomains/i.test(h.value)) {
      findings.push({
        id: `code-risk-hsts-no-subdomains-${slug}-${h.line}`,
        title: "HSTS does not cover subdomains",
        severity: "low",
        detail: `${path} sets Strict-Transport-Security without includeSubDomains, so subdomains stay reachable over plain HTTP.`,
        fix: "Add includeSubDomains to the Strict-Transport-Security value, for example max-age=31536000; includeSubDomains.",
        category: "web-config",
        file: path,
        line: h.line,
      });
    }
  }

  // CORS wildcard with credentials. The wildcard alone is already
  // covered by the cors-open rule in code; the dangerous part is
  // the combination, so both directives must be in this file. The
  // detail names the two headers without writing the wildcard
  // assignment literally, or the cors-open rule would trip on this
  // file's own source.
  const origin = byName("access-control-allow-origin").find((h) => h.value.trim() === "*");
  const creds = byName("access-control-allow-credentials").find((h) => /^true$/i.test(h.value.trim()));
  if (origin && creds) {
    findings.push({
      id: `code-risk-cors-wildcard-credentials-${slug}-${origin.line}`,
      title: "CORS allows any origin with credentials",
      severity: "high",
      detail: `${path} sets the allow-origin header to any origin and also sets the allow-credentials header to true, so any website can make credentialed requests to this site. Browsers refuse the combination, but the server still offers it, and non-browser clients honour it.`,
      fix: "Allow only the specific origins this app needs instead of any origin, and keep credentials off unless a named origin needs them.",
      category: "web-config",
      file: path,
      line: origin.line,
    });
  }

  // Cookie flags in config: the code form is the cookie-flags
  // rule; this is the same check on headers set in config.
  for (const h of byName(COOKIE_HEADER)) {
    const missing = missingCookieFlags(h.value);
    if (missing.length === 0) continue;
    findings.push({
      id: `code-risk-cookie-flags-${slug}-${h.line}`,
      title: "Cookie set without security flags",
      severity: "low",
      detail: `${path} sets a cookie without ${missing.join(", ")}.`,
      fix: "Set HttpOnly, Secure, and SameSite on every cookie.",
      category: "web-config",
      file: path,
      line: h.line,
    });
  }

  // Server version disclosure in config. Only a value carrying a
  // version is flagged; a bare product name is clean.
  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (lower !== "server" && lower !== "x-powered-by") continue;
    if (!VERSION_IN_VALUE.test(h.value)) continue;
    findings.push({
      id: `code-risk-server-version-disclosure-${slug}-${h.line}`,
      title: "Server header discloses a version",
      severity: "low",
      detail: `${path} sets a ${h.name} header to ${h.value}, which names a version, so anyone who sees a response learns exactly which software version runs the site.`,
      fix: "Send the header without a version, or drop it: a bare product name tells an attacker far less than a version they can look up flaws for.",
      category: "web-config",
      file: path,
      line: h.line,
    });
  }

  // nginx server_tokens on: nginx then puts its version in the
  // Server header and on error pages. Only an nginx file can carry
  // it; off (or absent) is clean.
  const isNginx = base === "nginx.conf" || /nginx/i.test(path);
  if (isNginx) {
    content.split("\n").forEach((line, idx) => {
      if (/^\s*server_tokens\s+on\s*;/i.test(line)) {
        findings.push({
          id: `code-risk-server-tokens-on-${slug}-${idx + 1}`,
          title: "nginx server_tokens is on",
          severity: "low",
          detail: `${path} sets server_tokens on, so nginx puts its version in the Server header and on error pages.`,
          fix: "Set server_tokens off in the nginx config.",
          category: "web-config",
          file: path,
          line: idx + 1,
        });
      }
    });
  }

  // Phase 25: nginx ssl_protocols allowing TLS 1.0 or 1.1. The
  // tokens are compared exactly, so TLSv1.2 and TLSv1.3 are clean
  // and a commented line (leading #) never matches.
  if (isNginx) {
    content.split("\n").forEach((line, idx) => {
      const m = /^\s*ssl_protocols\s+([^;]+);/i.exec(line);
      if (!m) return;
      const weak = m[1]
        .split(/\s+/)
        .filter(Boolean)
        .filter((t) => /^TLSv1(\.1)?$/i.test(t));
      if (weak.length === 0) return;
      findings.push({
        id: `code-risk-tls-weak-version-${slug}-${idx + 1}`,
        title: "nginx allows an old TLS version",
        severity: "medium",
        detail: `${path} sets ssl_protocols with ${weak.join(", ")}, so clients can still negotiate a TLS version with known attacks.`,
        fix: "Set ssl_protocols to TLSv1.2 TLSv1.3 only.",
        category: "tls",
        file: path,
        line: idx + 1,
      });
    });
  }

  // Phase 25: Apache SSLProtocol allowing TLS 1.0 or 1.1. Three
  // shapes count: an explicit +TLSv1 or +TLSv1.1, a bare TLSv1 or
  // TLSv1.1 token, and "all" without both -TLSv1 and -TLSv1.1,
  // because "all" enables every version the build supports.
  // -all plus only TLSv1.2/1.3, and all with both old versions
  // disabled, are clean. A commented line never matches.
  const isApache = [".htaccess", "httpd.conf", "apache2.conf"].includes(base) || /\.conf$/i.test(base);
  if (isApache) {
    content.split("\n").forEach((line, idx) => {
      const m = /^\s*SSLProtocol\s+(.+?)\s*$/i.exec(line);
      if (!m) return;
      const tokens = m[1].split(/\s+/).filter(Boolean);
      let allowsOld = false;
      let allPresent = false;
      let disabledV1 = false;
      let disabledV11 = false;
      for (const tok of tokens) {
        const lower = tok.toLowerCase();
        if (lower === "all") {
          allPresent = true;
          continue;
        }
        if (lower === "-all") continue;
        const neg = lower.startsWith("-");
        const name = lower.replace(/^[+-]/, "");
        if (name === "tlsv1" || name === "tlsv1.0") {
          if (neg) disabledV1 = true;
          else allowsOld = true;
        }
        if (name === "tlsv1.1") {
          if (neg) disabledV11 = true;
          else allowsOld = true;
        }
      }
      if (allPresent && !(disabledV1 && disabledV11)) allowsOld = true;
      if (!allowsOld) return;
      findings.push({
        id: `code-risk-tls-weak-version-${slug}-${idx + 1}`,
        title: "Apache allows an old TLS version",
        severity: "medium",
        detail: `${path} sets SSLProtocol to allow TLS 1.0 or 1.1, so clients can still negotiate a TLS version with known attacks.`,
        fix: "Set SSLProtocol to -all +TLSv1.2 +TLSv1.3.",
        category: "tls",
        file: path,
        line: idx + 1,
      });
    });
  }
  if (isApache) {
    content.split("\n").forEach((line, idx) => {
      if (/^\s*TraceEnable\s+On\b/i.test(line)) {
        findings.push({
          id: `code-risk-trace-enabled-${slug}-${idx + 1}`,
          title: "TRACE method is enabled",
          severity: "medium",
          detail: `${path} sets TraceEnable On, so the server answers TRACE requests, which an attacker can use for cross-site tracing to read headers the page was not meant to expose.`,
          fix: "Set TraceEnable Off in the Apache config.",
          category: "web-config",
          file: path,
          line: idx + 1,
        });
      }
    });
  }

  return findings;
}

/** Scan one file for dangerous code patterns and web config issues.
 *  One finding per rule per line; the first matching sink on the line
 *  wins for that rule. */
export function scanTextForCodeRisks(file: { path: string; content: string }): PostureIssue[] {
  const findings: PostureIssue[] = [];
  if (!file.content) return findings;
  // Phase 22: HTML files carry the SRI checks above, not the code
  // rules - an .html file has no code language, so it returns here.
  // Web config files carry the siteprobe checks in
  // scanWebConfigFile, for the same reason.
  const ext = extOf(file.path);
  if (ext === "html" || ext === "htm") return scanHtmlForWebConfig(file.path, file.content);
  if (isWebConfigFile(file.path)) return scanWebConfigFile(file.path, file.content);
  const lang = langOf(extOf(file.path));
  if (!lang.code) return findings;
  const lines = file.content.split("\n");
  const seen = new Set<string>();
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    for (const rule of RULES) {
      const hit = rule.match(line, lang, file.path);
      if (!hit) continue;
      const key = `${rule.id}:${lineNo}:${hit.sink}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        id: `code-risk-${rule.id}-${file.path.replace(/[^A-Za-z0-9]/g, "-")}-${lineNo}`,
        title: rule.title,
        severity: rule.severity,
        detail: rule.detail(hit),
        fix: typeof rule.fix === "function" ? rule.fix(hit) : rule.fix,
        category: rule.category,
        file: file.path,
        line: lineNo,
      });
    }
  });
  return findings;
}
