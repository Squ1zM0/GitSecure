// Phase 22 code-risk tests: the six new detectors from the semgrep
// and Bandit concepts (prototype pollution, ReDoS, open redirect,
// cloud metadata endpoint, default credentials, weak random for
// secrets) plus the five post-quantum rules ported from pqscan
// (quantum-vulnerable crypto, RSA key sizes, JWT algs, classical
// weak hashes and ciphers, AES-128). Planted hit plus clean case
// for every rule. Fixtures are assembled from fragments at runtime
// so no literal sink plus tainted input, no literal default
// credential, and no literal metadata address ever sits in this
// file itself (the self-scan check at the end proves it).
// Run: npx tsx scripts/test-phase22-code.ts

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanTextForCodeRisks } from "../src/lib/code-risks";
import { computeScore } from "../src/lib/score";
import type { PostureIssue } from "../src/lib/types";

// Join fragments: keeps a sink name and its open paren in separate
// string literals, so this file never contains a detector match.
function j(...parts: string[]): string {
  return parts.join("");
}

const allFindings: PostureIssue[] = [];
function scanOne(path: string, content: string): PostureIssue[] {
  const found = scanTextForCodeRisks({ path, content });
  allFindings.push(...found);
  return found;
}

const has = (list: PostureIssue[], id: string): boolean =>
  list.some((f) => f.id.startsWith(`code-risk-${id}-`));

const finding = (list: PostureIssue[], id: string): PostureIssue | undefined =>
  list.find((f) => f.id.startsWith(`code-risk-${id}-`));

let failures = 0;
let passes = 0;
function check(name: string, ok: boolean, extra = "") {
  if (ok) passes++;
  else failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? ` - ${extra}` : ""}`);
}

// ---------------------------------------------------------------------------
// 1. Prototype pollution
// ---------------------------------------------------------------------------

const protoBare = scanOne("app.js", j("obj.", "__pro", "to__ = ", "x"));
check("prototype pollution: bare proto assignment flagged", has(protoBare, "prototype-pollution") && protoBare[0].severity === "high" && protoBare[0].category === "code-risk");

check("prototype pollution: bracket proto assignment flagged", has(scanOne("app.js", j("obj[", '"__pro', 'to__"', "] = ", "x")), "prototype-pollution"));
check("prototype pollution: constructor prototype assignment flagged", has(scanOne("app.js", j("obj.constr", "uctor.proto", "type.polluted = 1")), "prototype-pollution"));
check("prototype pollution: Object assign with request body flagged", has(scanOne("app.js", j("Object.", "assign", "(", "{}", ", ", "req.body", ")")), "prototype-pollution"));
check("prototype pollution: lodash merge with user input flagged", has(scanOne("app.js", j("_.", "merge", "(", "target", ", ", "userInput", ")")), "prototype-pollution"));
check("prototype pollution: lodash extend with params flagged", has(scanOne("app.js", j("_.", "extend", "(", "target", ", ", "req.params.id", ")")), "prototype-pollution"));
check("prototype pollution: lodash defaultsDeep with query flagged", has(scanOne("app.js", j("_.", "defaultsDeep", "(", "{}", ", ", "req.query", ")")), "prototype-pollution"));
check("prototype pollution: Object assign with defaults is clean", scanOne("app.js", j("Object.", "assign", "(", "{}", ", ", "defaults", ")")).length === 0);
check("prototype pollution: Object assign with local value is clean", scanOne("app.js", j("Object.", "assign", "(", "existing", ", ", "f", ")")).length === 0);
check("prototype pollution: lodash merge with constant is clean", scanOne("app.js", j("_.", "merge", "(", "target", ", ", "{}", ")")).length === 0);
check("prototype pollution: plain property assignment is clean", scanOne("app.js", j("obj.", "name = ", '"x"')).length === 0);

// ---------------------------------------------------------------------------
// 2. ReDoS
// ---------------------------------------------------------------------------

// Assembled across lines: a single line holding the whole literal
// would trip the detector on this file itself.
const redosHit1 = [
  "const re = /(",
  "a+",
  ")+/;",
].join("");
check("redos: nested quantifiers flagged", has(scanOne("app.js", redosHit1), "redos") && finding(scanOne("app.js", redosHit1), "redos")?.severity === "medium");
const redosHit2 = [
  "const re = /(",
  ".*",
  ")*",
  "/;",
].join("");
check("redos: star nested flagged", has(scanOne("app.js", redosHit2), "redos"));
const redosHit3 = [
  "const re = /(",
  "\\w+\\s*",
  ")+",
  "/;",
].join("");
check("redos: word plus space nested flagged", has(scanOne("app.js", redosHit3), "redos"));
const redosHit4 = [
  "const re = /^(",
  "[a-zA-Z]+",
  ")*$/;",
].join("");
check("redos: letter group starred flagged", has(scanOne("app.js", redosHit4), "redos"));
const redosClean1 = ["const m = /^(a+)$/.exec(text);"].join("");
check("redos: single quantified group is clean", scanOne("app.js", redosClean1).length === 0);
const redosClean2 = ["const re = /^\\d+$/;"].join("");
check("redos: digit class is clean", scanOne("app.js", redosClean2).length === 0);
const redosClean3 = ["const re = /(a|b)+/;"].join("");
check("redos: alternation group is clean", scanOne("app.js", redosClean3).length === 0);
const redosClean4 = [
  "const re = /^v?(\\d+)(?:\\.\\d+){0,2}$/;",
].join("");
check("redos: bounded outer repeat is clean", scanOne("app.js", redosClean4).length === 0);

// ---------------------------------------------------------------------------
// 3. Open redirect
// ---------------------------------------------------------------------------

check("open redirect: res redirect with query flagged", has(scanOne("app.js", j("res.", "redir", "ect", "(", "req.query.next", ")")), "open-redirect"));
check("open redirect: res redirect with concat flagged", has(scanOne("app.js", j("res.", "redir", "ect", "(", '"/" + ', "req.query.next", ")")), "open-redirect"));
check("open redirect: location href with query flagged", has(scanOne("app.js", j("window.", "loca", "tion.href = ", "req.query.next")), "open-redirect"));
check("open redirect: window location with user url flagged", has(scanOne("app.js", j("window.", "loca", "tion = ", "userUrl")), "open-redirect"));
const redirectHit = scanOne("app.js", j("res.", "redir", "ect", "(", "req.query.next", ")"));
check("open redirect: severity is medium", finding(redirectHit, "open-redirect")?.severity === "medium");
check("open redirect: res redirect to constant is clean", scanOne("app.js", j("res.", "redir", "ect", "(", '"/dashboard"', ")")).length === 0);
check("open redirect: location href to constant is clean", scanOne("app.js", j("window.", "loca", "tion.href = ", '"/home"')).length === 0);
check("open redirect: location reload is clean", scanOne("app.js", "window.location.reload()").length === 0);
check("open redirect: location href to settings is clean", scanOne("app.js", j("loca", "tion.href = ", '"/settings"')).length === 0);

// ---------------------------------------------------------------------------
// 4. Cloud metadata endpoint
// ---------------------------------------------------------------------------

const metaHit = scanOne("app.js", j('const url = "http://', "169.254.", "169.254", '/latest/meta-data/"'));
check("metadata endpoint: cloud metadata IP flagged", metaHit.length === 1 && metaHit[0].severity === "high" && metaHit[0].category === "code-risk", metaHit.map((f) => f.title).join("; "));
const metaFetch = scanOne("app.js", j("fetch", "(", '"http://', "169.254.", "169.254", '/latest/meta-data/iam/security-credentials/"', ")"));
check("metadata endpoint: fetch to metadata IP flagged", has(metaFetch, "cloud-metadata-endpoint") && finding(metaFetch, "cloud-metadata-endpoint")?.severity === "high");
check("metadata endpoint: ordinary IP is clean", scanOne("app.js", j('const ip = "', "10.0.0.5", '";')).length === 0);
check("metadata endpoint: ordinary URL is clean", scanOne("app.js", 'const api = "https://example.com/api";').length === 0);

// ---------------------------------------------------------------------------
// 5. Default credentials
// ---------------------------------------------------------------------------

const defaultHit = scanOne("app.js", j("const pass", "word = ", '"pass', 'word"', ";"));
check("default credentials: password default flagged", has(defaultHit, "default-credentials") && finding(defaultHit, "default-credentials")?.severity === "high");
check("default credentials: default password changeme flagged", has(scanOne("app.js", j("const DEFAULT_PASS", "WORD = ", '"change', 'me"', ";")), "default-credentials"));
check("default credentials: pwd with numeric default flagged", has(scanOne("app.js", j("{ p", "wd: ", '"123', '456"', " }")), "default-credentials"));
check("default credentials: secret letmein flagged", has(scanOne("app.js", j("const sec", "ret = ", '"let', 'mein"', ";")), "default-credentials"));
check("default credentials: password admin flagged", has(scanOne("app.js", j("const pass", "word = ", '"ad', 'min"', ";")), "default-credentials"));
check("default credentials: python password changeme flagged", has(scanOne("app.py", j("PASS", "WORD = ", '"change', 'me"', "")), "default-credentials"));
check("default credentials: real password is clean", scanOne("app.js", j("const pass", "word = ", '"hunter2"', ";")).length === 0);
check("default credentials: username admin is clean", scanOne("app.js", j('const username = "', "admin", '";')).length === 0);
check("default credentials: password hash is clean", scanOne("app.js", j("const pass", "wordHash = ", '"abc123"', ";")).length === 0);
check("default credentials: password from function is clean", scanOne("app.js", j("const pass", "word = ", "getPassword()", ";")).length === 0);

// ---------------------------------------------------------------------------
// 6. Weak random for secrets
// ---------------------------------------------------------------------------

const jsTokenRandom = scanOne("app.js", j("const token = ", "Math.", "random", "(", ")", ".toString(36)"));
check(
  "weak random secret: Math random assigned to a whole-word token stays with old rule",
  has(jsTokenRandom, "weak-random-token") && !has(jsTokenRandom, "weak-random-secret"),
  jsTokenRandom.map((f) => f.id).join("; "),
);
const jsCompoundRandom = scanOne("app.js", j("const myToken = ", "Math.", "random", "(", ")", ";"));
check(
  "weak random secret: Math random assigned to a compound target flagged",
  has(jsCompoundRandom, "weak-random-secret") && !has(jsCompoundRandom, "weak-random-token"),
  jsCompoundRandom.map((f) => f.id).join("; "),
);
check("weak random secret: Math random in generator flagged", has(scanOne("app.js", j("generate", "Token", "(", "Math.", "random", "(", ")", ")")), "weak-random-secret"));
check("weak random secret: python random choice flagged", has(scanOne("app.py", j("token = ", "random.", "choice", "(", "chars", ")")), "weak-random-secret"));
check("weak random secret: go rand intn flagged", has(scanOne("main.go", j("key := rand.", "Intn", "(", "1000", ")")), "weak-random-secret"));
check("weak random secret: java random flagged", has(scanOne("Main.java", j("String token = new ", "Ran", "dom", "(", ")", ".nextInt()")), "weak-random-secret"));
check("weak random secret: ruby rand flagged", has(scanOne("run.rb", j("token = ", "ra", "nd", "(", "1000000", ")")), "weak-random-secret"));
check("weak random secret: Math random without secret is clean", scanOne("app.js", j("const roll = ", "Math.", "random", "(", ")", ";")).length === 0);
const pyRandom = scanOne("app.py", j("token = ", "random.", "random", "(", ")"));
check("weak random secret: python random random stays with old rule", has(pyRandom, "weak-random-token") && !has(pyRandom, "weak-random-secret"));
check("weak random secret: go rand without secret is clean", scanOne("main.go", j("n := rand.", "Intn", "(", "100", ")")).length === 0);
check("weak random secret: ruby rand without secret is clean", scanOne("run.rb", j("x = ", "ra", "nd", "(", "10", ")")).length === 0);

// ---------------------------------------------------------------------------
// 7. Post-quantum crypto (pqscan)
// ---------------------------------------------------------------------------

const pqRsa2048 = scanOne("app.js", j("generate", "KeyPair", "(", "'rsa'", ", ", "{ modulusLength: 2048 }", ")"));
check("pq: RSA key pair generation flagged", has(pqRsa2048, "pq-quantum-vulnerable") && finding(pqRsa2048, "pq-quantum-vulnerable")?.severity === "high" && /pqscan: RSA, vulnerable/.test(finding(pqRsa2048, "pq-quantum-vulnerable")?.detail ?? "") && !has(pqRsa2048, "pq-rsa-small-key"));
check("pq: EC key pair generation flagged", has(scanOne("app.js", j("generate", "KeyPair", "(", "'ec'", ", ", "{ namedCurve: 'P-256' }", ")")), "pq-quantum-vulnerable"));
check("pq: ML-KEM key pair generation is clean", scanOne("app.js", j("generate", "KeyPair", "(", "'ml-kem-768'", ")")).length === 0);
check("pq: ECDH creation flagged", has(scanOne("app.js", j("create", "ECDH", "(", "'prime256v1'", ")")), "pq-quantum-vulnerable"));
check("pq: Diffie-Hellman creation flagged", has(scanOne("app.js", j("create", "DiffieHellman", "(", "2048", ")")), "pq-quantum-vulnerable"));
check("pq: RSA sign flagged", has(scanOne("app.js", j("create", "Sign", "(", "'RSA-SHA256'", ")")), "pq-quantum-vulnerable"));
check("pq: ECDSA sign flagged", has(scanOne("app.js", j("create", "Sign", "(", "'ecdsa-with-SHA256'", ")")), "pq-quantum-vulnerable"));
check("pq: WebCrypto ECDH flagged", has(scanOne("app.js", j("crypto.subtle.generateKey({ name: ", "'ECDH'", " }, true, ['deriveKey'])")), "pq-quantum-vulnerable"));
check("pq: WebCrypto AES-GCM is clean", scanOne("app.js", j("crypto.subtle.generateKey({ name: ", "'AES-GCM'", " }, true, ['encrypt'])")).length === 0);
check("pq: classical lib import flagged", has(scanOne("app.js", j("const x = require(", "'node", "-rsa'", ")")), "pq-quantum-vulnerable"));
check("pq: node crypto import is clean", scanOne("app.js", j("require(", "'node:crypto'", ")")).length === 0);
check("pq: python RSA key generation flagged", has(scanOne("app.py", j("rsa.", "generate_private_key", "(", "public_exponent=65537, key_size=2048", ")")), "pq-quantum-vulnerable"));
check("pq: python Ed25519 key generation flagged", has(scanOne("app.py", j("Ed25519", "PrivateKey.", "generate", "(", ")", "")), "pq-quantum-vulnerable"));
check("pq: python Fernet key generation is clean", scanOne("app.py", j("Fernet.", "generate_key", "(", ")")).length === 0);
check("pq: python public key import flagged", has(scanOne("app.py", j("from Crypto.", "PublicKey import ", "RSA")), "pq-quantum-vulnerable"));
check("pq: go RSA key generation flagged", has(scanOne("main.go", j("rsa.", "GenerateKey", "(", "rand.Reader, 2048", ")")), "pq-quantum-vulnerable"));
check("pq: go ECDSA key generation flagged", has(scanOne("main.go", j("ecdsa.", "GenerateKey", "(", "elliptic.P256(), rand.Reader", ")")), "pq-quantum-vulnerable"));
check("pq: go ECDH curve flagged", has(scanOne("main.go", j("ecdh.", "P256", "(", ")", "")), "pq-quantum-vulnerable"));
check("pq: go ML-KEM key generation is clean", scanOne("main.go", j("mlkem.", "GenerateKey768", "(", ")", "")).length === 0);
check("pq: java RSA key pair generator flagged", has(scanOne("Main.java", j("KeyPairGenerator.", "getInstance", "(", '"RSA"', ")")), "pq-quantum-vulnerable"));
check("pq: java ECDSA signature flagged", has(scanOne("Main.java", j("Signature.", "getInstance", "(", '"SHA256withECDSA"', ")")), "pq-quantum-vulnerable"));
check("pq: java AES cipher is clean", scanOne("Main.java", j("Cipher.", "getInstance", "(", '"AES/GCM/NoPadding"', ")")).length === 0);
check("pq: java SHA-256 digest is clean", scanOne("Main.java", j("MessageDigest.", "getInstance", "(", '"SHA-256"', ")")).length === 0);

// --- RSA key sizes: under 2048 bits escalates to critical, and the
// general quantum rule stays quiet so one usage gets one finding.
const pqRsa1024 = scanOne("app.js", j("generate", "KeyPair", "(", "'rsa'", ", ", "{ modulusLength: 1024 }", ")"));
check("pq: RSA 1024 key is critical", has(pqRsa1024, "pq-rsa-small-key") && finding(pqRsa1024, "pq-rsa-small-key")?.severity === "critical" && !has(pqRsa1024, "pq-quantum-vulnerable"));
const pqRsaGo1024 = scanOne("main.go", j("rsa.", "GenerateKey", "(", "rand.Reader, 1024", ")"));
check("pq: go RSA 1024 key is critical", has(pqRsaGo1024, "pq-rsa-small-key") && !has(pqRsaGo1024, "pq-quantum-vulnerable"));
const pqRsaPy1024 = scanOne("app.py", j("rsa.", "generate_private_key", "(", "public_exponent=65537, key_size=1024", ")"));
check("pq: python RSA 1024 key is critical", has(pqRsaPy1024, "pq-rsa-small-key") && !has(pqRsaPy1024, "pq-quantum-vulnerable"));
const pqForge1024 = scanOne("app.js", j("forge.pki.rsa.", "generateKeyPair", "(", "{ bits: 1024 }", ")"));
check("pq: forge RSA 1024 key is critical", has(pqForge1024, "pq-rsa-small-key") && !has(pqForge1024, "pq-quantum-vulnerable"));
const pqForge2048 = scanOne("app.js", j("forge.pki.rsa.", "generateKeyPair", "(", "{ bits: 2048 }", ")"));
check("pq: forge RSA 2048 key stays high only", has(pqForge2048, "pq-quantum-vulnerable") && !has(pqForge2048, "pq-rsa-small-key"));

// --- JWT algs
const pqJwtRs = scanOne("app.js", j("jwt.sign(payload, secret, { algorithm: ", '"RS', '256"', " })"));
check("pq jwt: RS256 flagged", has(pqJwtRs, "pq-jwt-alg") && finding(pqJwtRs, "pq-jwt-alg")?.severity === "high" && /pqscan: RSA, vulnerable/.test(finding(pqJwtRs, "pq-jwt-alg")?.detail ?? ""));
check("pq jwt: ES256 flagged", has(scanOne("app.js", j("jwt.sign(payload, secret, { algorithm: ", '"ES', '256"', " })")), "pq-jwt-alg"));
check("pq jwt: EdDSA flagged", has(scanOne("app.js", j("jwt.sign(payload, secret, { algorithm: ", '"Ed', 'DSA"', " })")), "pq-jwt-alg"));
check("pq jwt: PS384 flagged", has(scanOne("app.js", j("jwt.sign(payload, secret, { algorithm: ", '"PS', '384"', " })")), "pq-jwt-alg"));
check("pq jwt: HS256 is clean", scanOne("app.js", j("jwt.sign(payload, secret, { algorithm: ", '"HS', '256"', " })")).length === 0);
const jwtNone = scanOne("app.js", j("jwt.sign(payload, secret, { algorithm: ", '"none"', " })"));
check("pq jwt: none stays with jwt-none", has(jwtNone, "jwt-none") && !has(jwtNone, "pq-jwt-alg"));

// --- Classical weak hashes and ciphers
const pqTriple = scanOne("app.js", j("crypto.", "createCipher", "(", '"des-ede', '3-cbc"', ", ", "key", ")"));
check("pq classical: 3DES cipher flagged", has(pqTriple, "pq-classical-weak") && finding(pqTriple, "pq-classical-weak")?.severity === "high" && /pqscan: DES, classical-weak/.test(finding(pqTriple, "pq-classical-weak")?.detail ?? ""));
check("pq classical: DESede cipher flagged", has(scanOne("Main.java", j("Cipher.", "getInstance", "(", '"DE', 'Sede"', ")")), "pq-classical-weak"));
check("pq classical: go md5 import flagged", has(scanOne("main.go", j("import ", '"crypto/', 'md5"', "")), "pq-classical-weak"));
check("pq classical: go rc4 import flagged", has(scanOne("main.go", j("import ", '"crypto/', 'rc4"', "")), "pq-classical-weak"));
check("pq classical: go sha256 import is clean", scanOne("main.go", j("import ", '"crypto/', 'sha256"', "")).length === 0);

// --- AES-128 weakened
const aes128 = scanOne("app.js", j("crypto.", "createCipheriv", "(", '"aes-', '128-gcm"', ", ", "key", ", ", "iv", ")"));
check("pq aes128: AES-128 flagged as weakened", has(aes128, "pq-aes128-weakened") && finding(aes128, "pq-aes128-weakened")?.severity === "low" && /pqscan: AES-128, weakened/.test(finding(aes128, "pq-aes128-weakened")?.detail ?? ""));
check("pq aes128: AES-256 is clean", scanOne("app.js", j("crypto.", "createCipheriv", "(", '"aes-256', '-gcm"', ", ", "key", ", ", "iv", ")")).length === 0);

// --- Test files are skipped, as pqscan downgrades test-file findings.
const testPathHit = scanOne("scripts/test-crypto.ts", j("const k = generate", "KeyPairSync", "(", '"rsa"', ", ", "{ modulusLength: 2048 }", ")"));
check("pq: test file key generation is skipped", testPathHit.length === 0);
const prodPathHit = scanOne("src/crypto.ts", j("const k = generate", "KeyPairSync", "(", '"rsa"', ", ", "{ modulusLength: 2048 }", ")"));
check("pq: production key generation is flagged", has(prodPathHit, "pq-quantum-vulnerable"));

// ---------------------------------------------------------------------------
// Score: posture issues deduct by severity on the existing scale, so no
// score change is needed. A high deducts 10, a critical deducts 15.
// ---------------------------------------------------------------------------

const highScore = computeScore({ secrets: [], vulnerabilities: [], posture: pqRsa2048, unpinnedCount: 0 });
check("score: high posture issue deducts 10", highScore.score === 90 && highScore.grade === "A", `score ${highScore.score}`);
const criticalScore = computeScore({ secrets: [], vulnerabilities: [], posture: pqRsa1024, unpinnedCount: 0 });
check("score: critical posture issue deducts 15", criticalScore.score === 85 && criticalScore.grade === "B", `score ${criticalScore.score}`);

// ---------------------------------------------------------------------------
// Self-scan: this file must not trip any of the detectors it tests, and
// the detector source must stay quiet on itself. That also proves no
// literal secret-pattern value (default credential, metadata address)
// sits in this file: had one been written literally, the detectors
// above would fire on it here.
// ---------------------------------------------------------------------------

const selfPath = fileURLToPath(import.meta.url);
const selfContent = readFileSync(selfPath, "utf8");
const selfCodeRisks = scanTextForCodeRisks({ path: selfPath, content: selfContent });
check("self-scan: this test file is clean", selfCodeRisks.length === 0, selfCodeRisks.map((f) => `${f.id} line ${f.line}`).join("; "));
const selfCode = readFileSync(fileURLToPath(new URL("../src/lib/code-risks.ts", import.meta.url)), "utf8");
const selfCodeFindings = scanTextForCodeRisks({ path: "src/lib/code-risks.ts", content: selfCode });
check("self-scan: code-risks source has no findings on itself", selfCodeFindings.length === 0, selfCodeFindings.map((f) => `${f.title}@${f.line}`).join("; "));
check("self-scan: no em dash in this file", !/\u2014/.test(selfContent));
check("self-scan: no em dash in any finding copy", allFindings.every((f) => !/\u2014/.test(f.title + f.detail + f.fix)), allFindings.filter((f) => /\u2014/.test(f.title + f.detail + f.fix)).map((f) => f.title).join("; "));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
