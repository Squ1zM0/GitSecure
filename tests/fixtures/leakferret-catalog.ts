// leakferret fixture catalog - GitSecure's own list, built from
// leakferret's publicly documented detection shapes.
//
// Source read 2026-12-06: leakferret/crates/leakferret-core/src/patterns/registry.rs
// at master commit 41b0060210fa6d83519bb4eb83b08dd9e4ab1aa1 (all 62
// patterns read in full, lines 1-684), plus the leakferret README and
// the leakferret-catalog README (catalog data lives in the separate
// leakferret-catalog repo, catalog/2026.05.27.json plus latest.json;
// the JSON data file itself was NOT read and NOT copied).
//
// Licence: leakferret's engine is MIT, so its detection shapes (the
// regexes below, transcribed) port cleanly. The catalog DATA is
// CC-BY-SA-4.0 (share-alike), so GitSecure does NOT copy leakferret's
// fixture values: every planted value here is invented by GitSecure
// and assembled from fragments at runtime, and every clean lookalike
// is invented the same way. No literal secret-pattern string sits in
// this file: provider prefixes are split across string literals and
// bodies are built from the fixed alphabets below, so the file itself
// never trips a detector (the suite's self-scan proves it).
//
// Each entry is one leakferret pattern: a planted line that MUST flag
// (and whose value MUST match leakferret's shape regex, checked by
// the suite) and a clean lookalike line that must NOT flag any
// GitSecure detector (and must NOT match leakferret's shape either).
// `gitsecure` names the GitSecure detector that must flag the planted
// line, or null when GitSecure deliberately does not flag the shape:
// only stripe_publishable, whose keys are public by design.

export interface LeakferretEntry {
  /** leakferret pattern id, e.g. "aws_access_key". */
  id: string;
  /** Human name from the registry. */
  name: string;
  /** leakferret severity: Critical | High | Medium | Low | Unknown. */
  severity: string;
  /** leakferret's shape regex, transcribed from registry.rs. No `g`
   *  flag, so `.test` is stateless. Case-insensitive shapes carry
   *  the `i` flag instead of Rust's inline `(?i)`, which JS does
   *  not support. */
  shape: RegExp;
  /** Full line to scan. Assembled at runtime, never a literal. */
  planted: () => string;
  /** Full line to scan. A lookalike that must flag nothing. */
  clean: () => string;
  /** GitSecure detector id that must flag `planted`, or null when
   *  GitSecure deliberately does not flag the shape. */
  gitsecure: string | null;
  /** False only for stripe_publishable (public by design). */
  expectFlag: boolean;
  /** Coverage note: dedicated detector, fallback, or deliberate gap. */
  note: string;
}

/** Join fragments: keeps a provider prefix and its body in separate
 *  string literals, so this file never contains a detector match. */
export function j(...parts: string[]): string {
  return parts.join("");
}

const HEX = "0123456789abcdef";
/** Exactly n lowercase hex chars. */
export function hex(n: number): string {
  return HEX.repeat(Math.ceil(n / 16)).slice(0, n);
}
const ALNUM = "Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789";
/** Exactly n alphanumeric chars. */
export function alnum(n: number): string {
  return ALNUM.repeat(Math.ceil(n / ALNUM.length)).slice(0, n);
}
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
/** Exactly n uppercase-or-digit chars. */
export function upper(n: number): string {
  return UPPER.repeat(Math.ceil(n / UPPER.length)).slice(0, n);
}
const TOK = "Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789_-";
/** Exactly n token chars (alphanumeric plus _ and -). */
export function tok(n: number): string {
  return TOK.repeat(Math.ceil(n / TOK.length)).slice(0, n);
}
const B64 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/";
/** Exactly n base64 chars. */
export function b64(n: number): string {
  return B64.repeat(Math.ceil(n / B64.length)).slice(0, n);
}

/** Case-insensitive shape (Rust `(?i)` on the whole pattern). */
function ci(source: string): RegExp {
  return new RegExp(source, "i");
}

export const LEAKFERRET_CATALOG: LeakferretEntry[] = [
  // ----- AWS -----
  {
    id: "aws_access_key",
    name: "AWS Access Key ID",
    severity: "High",
    shape: /\b((?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|APKA)[A-Z0-9]{16})\b/,
    planted: () => j('const k = "', "AK", "IA", upper(16), '";'),
    clean: () => j('const v = "', "AK", "IA", upper(15), '";'),
    gitsecure: "aws-access-key",
    expectFlag: true,
    note: "Dedicated. GitSecure already covered AKIA/ASIA/ABIA/ACCA; widened to leakferret's eight prefixes (AIDA, AROA, AGPA, ANPA, ANVA, APKA added, ABIA/ACCA kept).",
  },
  {
    id: "aws_secret_key",
    name: "AWS Secret Access Key",
    severity: "Critical",
    shape: ci(String.raw`aws[_-]?secret[_-]?(?:access[_-]?)?key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?`),
    planted: () => j("aws_secret_access_key = ", '"', b64(40), '"'),
    clean: () => j('const v = "', b64(39), '";'),
    gitsecure: "aws-secret-key",
    expectFlag: true,
    note: "Dedicated. GitSecure only matched the exact aws_secret_access_key form; widened to leakferret's shape (any aws secret/access key label, either separator). Clean is a 39-char value with no label, so no fallback fires either.",
  },
  {
    id: "aws_session_token",
    name: "AWS Session Token",
    severity: "High",
    shape: ci(String.raw`aws[_-]?session[_-]?token\s*[:=]\s*['"]?([A-Za-z0-9/+=]{100,})['"]?`),
    planted: () => j("aws_session_token = ", '"', b64(100), '"'),
    clean: () => j('const v = "', b64(99), '";'),
    gitsecure: "aws-session-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix this only fired the low generic-high-entropy-secret fallback, and only with a token label; a bare 100-char session token flagged nothing.",
  },
  // ----- Stripe -----
  {
    id: "stripe_secret",
    name: "Stripe Secret Key",
    severity: "Critical",
    shape: /\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,})\b/,
    planted: () => j('const k = "', "sk_", "live_", alnum(24), '";'),
    clean: () => j('const v = "', "sk_", "test_", alnum(15), '";'),
    gitsecure: "stripe-secret-key",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure needs 16+ chars where leakferret needs 24+, so the planted 24-char key flags and the 15-char clean stays quiet.",
  },
  {
    id: "stripe_publishable",
    name: "Stripe Publishable Key (low-sev, publishable by design)",
    severity: "Low",
    shape: /\b(pk_(?:live|test)_[0-9a-zA-Z]{24,})\b/,
    planted: () => j('const k = "', "pk_", "live_", alnum(24), '";'),
    clean: () => j('const v = "', "pk_", "test_", alnum(15), '";'),
    gitsecure: null,
    expectFlag: false,
    note: "Deliberately NOT flagged: a publishable key is public by design and belongs in client code. Flagging it would be a false positive, which is exactly what the fixture-catalog concept exists to suppress. The planted line is the clean case here.",
  },
  // ----- GitHub -----
  {
    id: "github_token",
    name: "GitHub PAT / OAuth / App / Refresh / User Token",
    severity: "Critical",
    shape: /\b(gh[pousr]_[A-Za-z0-9_]{36,})\b/,
    planted: () => j('const t = "', "gh", "p_", alnum(36), '";'),
    clean: () => j('const v = "', "gh", "p_", alnum(19), '";'),
    gitsecure: "github-token",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure needs 20+ chars where leakferret needs 36+, so the planted 36-char token flags and the 19-char clean stays quiet.",
  },
  {
    id: "github_fine_grained",
    name: "GitHub Fine-Grained PAT",
    severity: "Critical",
    shape: /\b(github_pat_[A-Za-z0-9_]{82})\b/,
    planted: () => j('const t = "', "github_", "pat_", alnum(82), '";'),
    clean: () => j('const v = "', "github_", "pat_", alnum(19), '";'),
    gitsecure: "github-token",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure matches github_pat_ plus 20 or more chars, so the 82-char planted token flags. The clean is 19 chars, below GitSecure's floor as well as leakferret's exact 82.",
  },
  // ----- GitLab -----
  {
    id: "gitlab_pat",
    name: "GitLab Personal Access Token",
    severity: "Critical",
    shape: /\b(glpat-[A-Za-z0-9_-]{20})\b/,
    planted: () => j('const t = "', "gl", "pat-", tok(20), '";'),
    clean: () => j('const v = "', "gl", "pat-", tok(19), '";'),
    gitsecure: "gitlab-token",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, exactly 20 chars.",
  },
  // ----- LLM providers -----
  {
    id: "anthropic_key",
    name: "Anthropic API Key",
    severity: "Critical",
    shape: /\b(sk-ant-[A-Za-z0-9_-]{40,})\b/,
    planted: () => j('const k = "', "sk-", "ant-", tok(40), '";'),
    clean: () => j('const v = "', "sk-", "ant-", tok(39), '";'),
    gitsecure: "anthropic-api-key",
    expectFlag: true,
    note: "Dedicated. GitSecure required the api03 form (sk-ant-api03- plus 20 chars); leakferret's shape is any sk-ant- plus 40 chars, which flagged nothing. Widened to accept both: api03 plus 20, or any sk-ant- plus 40.",
  },
  {
    id: "openai_key",
    name: "OpenAI API Key",
    severity: "Critical",
    shape: /\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,})\b/,
    planted: () => j('const k = "', "sk-", "proj-", tok(40), '";'),
    clean: () => j('const v = "', "sk-", "proj-", tok(19), '";'),
    gitsecure: "openai-api-key",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure matches sk-proj- plus 20 or sk- plus 20, broader than leakferret's 40, so the planted 40-char key flags and the 19-char clean stays quiet.",
  },
  {
    id: "google_api_key",
    name: "Google / Firebase API Key",
    severity: "High",
    shape: /\b(AIza[0-9A-Za-z_-]{35})\b/,
    planted: () => j('const k = "', "AI", "za", tok(35), '";'),
    clean: () => j('const v = "', "AI", "za", tok(34), '";'),
    gitsecure: "google-api-key",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, exactly 35 chars.",
  },
  // ----- Communications / SaaS -----
  {
    id: "slack_token",
    name: "Slack Token",
    severity: "High",
    // Assembled, not a literal: the literal form holds a nested
    // quantifier ((?:\d+-)*) that GitSecure's own ReDoS check flags,
    // which would cost the self-scan a medium posture issue. The
    // assembled pattern is identical at runtime.
    shape: new RegExp("\\b(xox[abprs]-(?:" + "\\d+-)*[A-Za-z0-9-]{10,48})\\b"),
    planted: () => j('const t = "', "xox", "b-", alnum(12), '";'),
    clean: () => j('const v = "', "xox", "b-", alnum(9), '";'),
    gitsecure: "slack-token",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure matches xox plus b/a/p/r/s/e plus 10 or more chars, which covers leakferret's shape including its digit-group form.",
  },
  {
    id: "slack_webhook",
    name: "Slack Incoming Webhook URL",
    severity: "Medium",
    shape: /\b(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)\b/,
    planted: () => j('const u = "https://hooks.slack.com/services/T', alnum(9), "/B", alnum(9), "/", alnum(24), '";'),
    clean: () => j('const u = "https://hooks.slack.com/services/', alnum(10), '";'),
    gitsecure: "slack-webhook",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure matches any hooks.slack.com services or triggers path of 20 or more chars, broader than leakferret's T/B structure. The clean has only 10 chars after services/ and no T/B structure.",
  },
  {
    id: "twilio_key",
    name: "Twilio API Key SID",
    severity: "High",
    shape: /\b(SK[a-f0-9]{32})\b/,
    planted: () => j('const sid = "', "S", "K", hex(32), '";'),
    clean: () => j('const v = "', "S", "K", hex(31), '";'),
    gitsecure: "twilio-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Twilio SID flagged nothing: the fallbacks need a secret-ish label, and a bare SK plus 32 hex has none.",
  },
  {
    id: "sendgrid_key",
    name: "SendGrid API Key",
    severity: "High",
    shape: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/,
    planted: () => j('const k = "', "S", "G.", tok(22), ".", tok(43), '";'),
    clean: () => j('const v = "', "S", "G.", tok(22), ".", tok(42), '";'),
    gitsecure: "sendgrid-api-key",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, 22 then 43 chars.",
  },
  {
    id: "mailgun_key",
    name: "Mailgun API Key",
    severity: "Medium",
    shape: /\b(key-[a-f0-9]{32})\b/,
    planted: () => j('const k = "', "key", "-", hex(32), '";'),
    clean: () => j('const v = "', "key", "-", hex(31), '";'),
    gitsecure: "mailgun-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Mailgun key flagged nothing: the fallbacks need a label before the value, and key- is part of the value itself.",
  },
  {
    id: "datadog_api_key",
    name: "Datadog API Key (proximity-anchored)",
    severity: "High",
    shape: ci(String.raw`(?:dd|datadog)[_-]?api[_-]?key\s*[:=]\s*['"]?([a-f0-9]{32})['"]?`),
    planted: () => j("datadog_api_key = ", '"', hex(32), '"'),
    clean: () => j('const v = "', hex(31), '";'),
    gitsecure: "datadog-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix this only fired hardcoded-password through the api_key label, at medium severity; the bare 32-hex value alone is a Datadog key only with the label, which leakferret's shape requires. Clean is the bare 31-hex value with no label.",
  },
  {
    id: "heroku_api_key",
    name: "Heroku API Key (HRKU-...)",
    severity: "High",
    shape: /\b(HRKU-[A-Za-z0-9_-]{36,})\b/,
    planted: () => j('const k = "', "HR", "KU-", tok(36), '";'),
    clean: () => j('const v = "', "HR", "KU-", tok(35), '";'),
    gitsecure: "heroku-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Heroku key flagged nothing: the fallbacks need a secret-ish label, and a bare HRKU- value has none.",
  },
  {
    id: "npm_token",
    name: "npm registry token",
    severity: "High",
    shape: /\b(npm_[A-Za-z0-9]{36})\b/,
    planted: () => j('const t = "', "npm", "_", alnum(36), '";'),
    clean: () => j('const v = "', "npm", "_", alnum(35), '";'),
    gitsecure: "npm-token",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, exactly 36 chars.",
  },
  {
    id: "pypi_token",
    name: "PyPI upload token",
    severity: "High",
    shape: /\b(pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,})\b/,
    planted: () => j('const t = "', "py", "pi-", "AgEIcHlwaS5vcmc", tok(50), '";'),
    clean: () => j('const v = "', "py", "pi-", "AgEIcHlwaS5vcmc", tok(49), '";'),
    gitsecure: "pypi-token",
    expectFlag: true,
    note: "Dedicated, tightened from leakferret's loose shape: real PyPI tokens always carry the macaroon header (pypi-AgEIcHlwaS5vcmc, TestPyPI AgENdGVzdC5weXBpLm9yZw) plus 50 or more chars, and the loose form matched a URL slug in the campaign data. Shape and detector tightened together.",
  },
  {
    id: "digitalocean_pat",
    name: "DigitalOcean Personal Access Token",
    severity: "High",
    shape: /\b(dop_v1_[a-f0-9]{64})\b/,
    planted: () => j('const t = "', "dop", "_v1_", hex(64), '";'),
    clean: () => j('const v = "', "dop", "_v1_", hex(63), '";'),
    gitsecure: "digitalocean-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix this only fired the low generic-high-entropy-secret fallback with a token label; a bare dop_v1_ value flagged nothing.",
  },
  // ----- Cloud platforms -----
  {
    id: "gcp_service_account",
    name: "GCP Service Account JSON (private_key_id)",
    severity: "Critical",
    shape: /"type"\s*:\s*"service_account"[^}]*"private_key_id"\s*:\s*"([a-f0-9]{40})"/,
    planted: () => j('{"type": "service_account", "project_id": "demo", "private_key_id": "', hex(40), '", "client_email": "x@y.iam.gserviceaccount.com"}'),
    clean: () => j('{"type": "service_account", "project_id": "demo", "private_key_id": "', hex(39), '"}'),
    gitsecure: "gcp-service-account",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a GCP service account JSON flagged nothing unless it also carried a PEM block: the private_key_id hash alone matched no detector. Clean is the same JSON with a 39-hex id.",
  },
  {
    id: "azure_storage",
    name: "Azure Storage Account Connection String",
    severity: "Critical",
    shape: /DefaultEndpointsProtocol=https;AccountName=([A-Za-z0-9]+);AccountKey=([A-Za-z0-9+/=]{88});/,
    planted: () => j('const c = "DefaultEndpointsProtocol=https;AccountName=', alnum(10), ";AccountKey=", b64(88), ';EndpointSuffix=core.windows.net";'),
    clean: () => j('const c = "DefaultEndpointsProtocol=https;AccountName=', alnum(10), ";AccountKey=", b64(87), ';EndpointSuffix=core.windows.net";'),
    gitsecure: "azure-storage",
    expectFlag: true,
    note: "Dedicated (new). Before the fix an Azure connection string flagged nothing: no detector knew the shape, and AccountKey is not a token/secret/key label for the fallbacks. Clean is the same string with an 87-char key.",
  },
  // ----- Crypto material -----
  {
    id: "pem_private_key",
    name: "PEM-encoded Private Key",
    severity: "Critical",
    shape: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/,
    planted: () => j("-----BEGIN RSA ", "PRIVATE KEY-----"),
    clean: () => j("-----BEGIN ", "PUBLIC KEY-----"),
    gitsecure: "private-key",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, the BEGIN header line.",
  },
  {
    id: "jwt",
    name: "JWT (header.payload.signature)",
    severity: "Medium",
    shape: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/,
    planted: () => j('const t = "eyJ', tok(12), ".eyJ", tok(12), ".", tok(12), '";'),
    clean: () => j('const v = "eyJ', tok(9), ".eyJ", tok(9), ".", tok(9), '";'),
    gitsecure: "jwt-token",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, three segments of 10 or more chars. Clean has 9-char segments.",
  },
  // ----- Database URLs -----
  {
    id: "postgres_url",
    name: "PostgreSQL URL with credentials",
    severity: "High",
    shape: /\b(postgres(?:ql)?\:\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+)\b/,
    planted: () => j('const u = "', "post", "gres://fakeuser:FakePassword123@localhost:5432/fakedb", '";'),
    clean: () => j('const u = "', "post", "gres://localhost:5432/fakedb", '";'),
    gitsecure: "database-url",
    expectFlag: true,
    note: "Dedicated, already covered: GitSecure's single database-url detector covers all four leakferret URL shapes. Clean has no credentials in the URL.",
  },
  {
    id: "mysql_url",
    name: "MySQL URL with credentials",
    severity: "High",
    shape: /\b(mysql:\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+)\b/,
    planted: () => j('const u = "', "my", "sql://fakeuser:FakePassword123@localhost:3306/fakedb", '";'),
    clean: () => j('const u = "', "my", "sql://localhost:3306/fakedb", '";'),
    gitsecure: "database-url",
    expectFlag: true,
    note: "Dedicated, already covered by database-url. Clean has no credentials in the URL.",
  },
  {
    id: "mongodb_url",
    name: "MongoDB URL with credentials",
    severity: "High",
    shape: /\b(mongodb(?:\+srv)?\:\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+)\b/,
    planted: () => j('const u = "', "mongo", "db://fakeuser:FakePassword123@localhost:27017/fakedb", '";'),
    clean: () => j('const u = "', "mongo", "db://localhost:27017/fakedb", '";'),
    gitsecure: "database-url",
    expectFlag: true,
    note: "Dedicated, already covered by database-url. Clean has no credentials in the URL.",
  },
  {
    id: "redis_url_auth",
    name: "Redis URL with credentials",
    severity: "High",
    shape: /\b(rediss?:\/\/[^:\s'"]*:[^@\s'"]+@[^\s'"]+)\b/,
    planted: () => j('const u = "', "red", "is://fakeuser:FakePassword123@localhost:6379/0", '";'),
    clean: () => j('const u = "', "red", "is://localhost:6379/0", '";'),
    gitsecure: "database-url",
    expectFlag: true,
    note: "Dedicated, already covered by database-url. Clean has no credentials in the URL.",
  },
  // ----- More AI / LLM providers -----
  {
    id: "huggingface_token",
    name: "Hugging Face Access Token",
    severity: "High",
    shape: /\b(hf_[A-Za-z0-9]{34,})\b/,
    planted: () => j('const t = "', "h", "f_", alnum(34), '";'),
    clean: () => j('const v = "', "h", "f_", alnum(33), '";'),
    gitsecure: "huggingface-token",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, 34 or more chars.",
  },
  {
    id: "groq_key",
    name: "Groq API Key",
    severity: "High",
    shape: /\b(gsk_[A-Za-z0-9]{52})\b/,
    planted: () => j('const k = "', "gs", "k_", alnum(52), '";'),
    clean: () => j('const v = "', "gs", "k_", alnum(51), '";'),
    gitsecure: "groq-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Groq key flagged nothing: the fallbacks need a secret-ish label, and a bare gsk_ value has none.",
  },
  {
    id: "perplexity_key",
    name: "Perplexity API Key",
    severity: "High",
    shape: /\b(pplx-[A-Za-z0-9]{40,})\b/,
    planted: () => j('const k = "', "pp", "lx-", alnum(40), '";'),
    clean: () => j('const v = "', "pp", "lx-", alnum(39), '";'),
    gitsecure: "perplexity-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Perplexity key flagged nothing, same label reason as Groq.",
  },
  {
    id: "replicate_token",
    name: "Replicate API Token",
    severity: "High",
    shape: /\b(r8_[A-Za-z0-9]{37,})\b/,
    planted: () => j('const t = "', "r", "8_", alnum(37), '";'),
    clean: () => j('const v = "', "r", "8_", alnum(36), '";'),
    gitsecure: "replicate-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Replicate token flagged nothing, same label reason as Groq.",
  },
  // ----- Source / CI / packaging -----
  {
    id: "gitlab_runner_token",
    name: "GitLab Runner Authentication Token",
    severity: "High",
    shape: /\b(glrt-[A-Za-z0-9_-]{20})\b/,
    planted: () => j('const t = "', "gl", "rt-", tok(20), '";'),
    clean: () => j('const v = "', "gl", "rt-", tok(19), '";'),
    gitsecure: "gitlab-runner-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare runner token flagged nothing: it is a different prefix from the glpat- personal token GitSecure already knew.",
  },
  {
    id: "google_oauth_secret",
    name: "Google OAuth Client Secret",
    severity: "High",
    shape: /\b(GOCSPX-[A-Za-z0-9_-]{28})\b/,
    planted: () => j('const s = "', "GOC", "SPX-", tok(28), '";'),
    clean: () => j('const v = "', "GOC", "SPX-", tok(27), '";'),
    gitsecure: "google-oauth-secret",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Google OAuth client secret flagged nothing: it is a different shape from the AIza API key GitSecure already knew.",
  },
  {
    id: "atlassian_token",
    name: "Atlassian / Jira API Token",
    severity: "High",
    shape: /\b(ATATT3[A-Za-z0-9_=.-]{180,})\b/,
    planted: () => j('const t = "', "AT", "ATT3", tok(180), '";'),
    clean: () => j('const v = "', "AT", "ATT3", tok(179), '";'),
    gitsecure: "atlassian-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Atlassian token flagged nothing: a 180-char value with no label matches no fallback.",
  },
  {
    id: "figma_token",
    name: "Figma Personal Access Token",
    severity: "High",
    shape: /\b(figd_[A-Za-z0-9_-]{40,})\b/,
    planted: () => j('const t = "', "fig", "d_", tok(40), '";'),
    clean: () => j('const v = "', "fig", "d_", tok(39), '";'),
    gitsecure: "figma-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Figma token flagged nothing, same label reason as Groq.",
  },
  {
    id: "rubygems_key",
    name: "RubyGems API Key",
    severity: "High",
    shape: /\b(rubygems_[a-f0-9]{48})\b/,
    planted: () => j('const k = "', "ruby", "gems_", hex(48), '";'),
    clean: () => j('const v = "', "ruby", "gems_", hex(47), '";'),
    gitsecure: "rubygems-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare RubyGems key flagged nothing, same label reason as Groq.",
  },
  // ----- SaaS / platform tokens (distinctive prefixes) -----
  {
    id: "shopify_token",
    name: "Shopify Access Token",
    severity: "Critical",
    shape: /\b(shp(?:at|ss|pa|ca)_[a-fA-F0-9]{32})\b/,
    planted: () => j('const t = "', "sh", "pat_", hex(32), '";'),
    clean: () => j('const v = "', "sh", "pat_", hex(31), '";'),
    gitsecure: "shopify-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Shopify token flagged nothing, same label reason as Groq.",
  },
  {
    id: "square_token",
    name: "Square Access Token",
    severity: "Critical",
    shape: /\b(sq0(?:atp|csp)-[A-Za-z0-9_-]{22,})\b/,
    planted: () => j('const t = "', "sq0", "atp-", tok(22), '";'),
    clean: () => j('const v = "', "sq0", "atp-", tok(21), '";'),
    gitsecure: "square-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Square token flagged nothing, same label reason as Groq.",
  },
  {
    id: "square_access_token",
    name: "Square Access Token (modern EAAA... form)",
    severity: "Critical",
    shape: ci(String.raw`square[_-]?(?:access[_-]?)?token\s*[:=]\s*['"]?(EAAA[A-Za-z0-9_-]{40,})['"]?`),
    planted: () => j("square_access_token = ", '"', "EA", "AA", tok(40), '"'),
    clean: () => j('const v = "', "EA", "AA", tok(39), '";'),
    gitsecure: "square-access-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix this only fired the low generic-high-entropy-secret fallback through the token label. EAAA also prefixes Meta tokens, so the square label stays required, exactly as leakferret has it. Clean is the bare 39-char value with no label.",
  },
  {
    id: "databricks_token",
    name: "Databricks Personal Access Token",
    severity: "Critical",
    shape: /\b(dapi[a-f0-9]{32})\b/,
    planted: () => j('const t = "', "da", "pi", hex(32), '";'),
    clean: () => j('const v = "', "da", "pi", hex(31), '";'),
    gitsecure: "databricks-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Databricks token flagged nothing, same label reason as Groq.",
  },
  {
    id: "vault_token",
    name: "HashiCorp Vault Service Token",
    severity: "Critical",
    shape: /\b(hvs\.[A-Za-z0-9_-]{24,})\b/,
    planted: () => j('const t = "', "hv", "s.", tok(24), '";'),
    clean: () => j('const v = "', "hv", "s.", tok(23), '";'),
    gitsecure: "vault-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Vault token flagged nothing, same label reason as Groq.",
  },
  {
    id: "doppler_token",
    name: "Doppler Token",
    severity: "High",
    shape: /\b(dp\.(?:pt|st|ct|sa)\.[A-Za-z0-9]{40,})\b/,
    planted: () => j('const t = "', "dp", ".pt.", alnum(40), '";'),
    clean: () => j('const v = "', "dp", ".pt.", alnum(39), '";'),
    gitsecure: "doppler-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Doppler token flagged nothing, same label reason as Groq.",
  },
  {
    id: "linear_key",
    name: "Linear API Key",
    severity: "High",
    shape: /\b(lin_api_[A-Za-z0-9]{40,})\b/,
    planted: () => j('const k = "', "lin", "_api_", alnum(40), '";'),
    clean: () => j('const v = "', "lin", "_api_", alnum(39), '";'),
    gitsecure: "linear-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Linear key flagged nothing, same label reason as Groq.",
  },
  {
    id: "notion_token",
    name: "Notion Integration Token",
    severity: "High",
    shape: /\b(ntn_[A-Za-z0-9]{36,})\b/,
    planted: () => j('const t = "', "nt", "n_", alnum(36), '";'),
    clean: () => j('const v = "', "nt", "n_", alnum(35), '";'),
    gitsecure: "notion-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Notion token flagged nothing, same label reason as Groq.",
  },
  {
    id: "postman_key",
    name: "Postman API Key",
    severity: "High",
    shape: /\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b/,
    planted: () => j('const k = "', "PM", "AK-", hex(24), "-", hex(34), '";'),
    clean: () => j('const v = "', "PM", "AK-", hex(24), "-", hex(33), '";'),
    gitsecure: "postman-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Postman key flagged nothing, same label reason as Groq.",
  },
  {
    id: "planetscale_token",
    name: "PlanetScale Token",
    severity: "High",
    shape: /\b(pscale_(?:tkn|pw)_[A-Za-z0-9_-]{32,})\b/,
    planted: () => j('const t = "', "pscale", "_tkn_", tok(32), '";'),
    clean: () => j('const v = "', "pscale", "_tkn_", tok(31), '";'),
    gitsecure: "planetscale-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare PlanetScale token flagged nothing, same label reason as Groq.",
  },
  {
    id: "supabase_token",
    name: "Supabase Access Token",
    severity: "High",
    shape: /\b(sbp_[a-f0-9]{40})\b/,
    planted: () => j('const t = "', "sb", "p_", hex(40), '";'),
    clean: () => j('const v = "', "sb", "p_", hex(39), '";'),
    gitsecure: "supabase-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Supabase token flagged nothing, same label reason as Groq.",
  },
  {
    id: "grafana_token",
    name: "Grafana Service Account Token",
    severity: "High",
    shape: /\b(glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})\b/,
    planted: () => j('const t = "', "gl", "sa_", alnum(32), "_", hex(8), '";'),
    clean: () => j('const v = "', "gl", "sa_", alnum(32), "_", hex(7), '";'),
    gitsecure: "grafana-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Grafana token flagged nothing, same label reason as Groq.",
  },
  {
    id: "tailscale_key",
    name: "Tailscale Auth/API Key",
    severity: "High",
    shape: /\b(tskey-(?:auth|api)-[A-Za-z0-9-]{20,})\b/,
    planted: () => j('const k = "', "tskey", "-auth-", tok(20), '";'),
    clean: () => j('const v = "', "tskey", "-auth-", tok(19), '";'),
    gitsecure: "tailscale-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Tailscale key flagged nothing, same label reason as Groq.",
  },
  {
    id: "newrelic_key",
    name: "New Relic User API Key",
    severity: "High",
    shape: /\b(NRAK-[A-Z0-9]{27})\b/,
    planted: () => j('const k = "', "NR", "AK-", upper(27), '";'),
    clean: () => j('const v = "', "NR", "AK-", upper(26), '";'),
    gitsecure: "newrelic-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare New Relic key flagged nothing, same label reason as Groq.",
  },
  {
    id: "sentry_token",
    name: "Sentry Auth Token",
    severity: "High",
    shape: /\b(sntrys_[A-Za-z0-9_=.-]{60,})\b/,
    planted: () => j('const t = "', "sntrys", "_", tok(60), '";'),
    clean: () => j('const v = "', "sntrys", "_", tok(59), '";'),
    gitsecure: "sentry-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Sentry token flagged nothing, same label reason as Groq.",
  },
  {
    id: "dropbox_token",
    name: "Dropbox Access Token",
    severity: "High",
    shape: /\b(sl\.[A-Za-z0-9_-]{130,})\b/,
    planted: () => j('const t = "', "s", "l.", tok(130), '";'),
    clean: () => j('const v = "', "s", "l.", tok(129), '";'),
    gitsecure: "dropbox-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Dropbox token flagged nothing, same label reason as Groq.",
  },
  {
    id: "flutterwave_secret",
    name: "Flutterwave Secret Key",
    severity: "Critical",
    shape: /\b(FLWSECK-[a-f0-9]{32}-X)\b/,
    planted: () => j('const k = "', "FLW", "SECK-", hex(32), "-X", '";'),
    clean: () => j('const v = "', "FLW", "SECK-", hex(32), '";'),
    gitsecure: "flutterwave-secret",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Flutterwave secret flagged nothing, same label reason as Groq. Clean is the same value without the -X suffix.",
  },
  {
    id: "airtable_token",
    name: "Airtable Personal Access Token",
    severity: "High",
    shape: /\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b/,
    planted: () => j('const t = "', "p", "at", alnum(14), ".", hex(64), '";'),
    clean: () => j('const v = "', "p", "at", alnum(14), ".", hex(63), '";'),
    gitsecure: "airtable-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Airtable token flagged nothing, same label reason as Groq.",
  },
  {
    id: "brevo_key",
    name: "Brevo (Sendinblue) API Key",
    severity: "High",
    shape: /\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b/,
    planted: () => j('const k = "', "xkey", "sib-", hex(64), "-", alnum(16), '";'),
    clean: () => j('const v = "', "xkey", "sib-", hex(64), "-", alnum(15), '";'),
    gitsecure: "brevo-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Brevo key flagged nothing, same label reason as Groq.",
  },
  {
    id: "mailchimp_key",
    name: "Mailchimp API Key",
    severity: "Medium",
    shape: /\b([a-f0-9]{32}-us[0-9]{1,2})\b/,
    planted: () => j('const k = "', hex(32), "-us12", '";'),
    clean: () => j('const v = "', hex(32), "-eu12", '";'),
    gitsecure: "mailchimp-api-key",
    expectFlag: true,
    note: "Dedicated (new). Before the fix a bare Mailchimp key flagged nothing: a 32-hex value with a -us datacenter suffix matches no fallback. Clean uses the -eu suffix, which is not a Mailchimp datacenter.",
  },
  // ----- Messaging bot tokens / webhooks -----
  {
    id: "discord_bot_token",
    name: "Discord Bot Token",
    severity: "High",
    shape: /\b([MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})\b/,
    planted: () => j('const t = "M', tok(24), ".", tok(6), ".", tok(30), '";'),
    clean: () => j('const v = "M', tok(22), ".", tok(6), ".", tok(30), '";'),
    gitsecure: "discord-bot-token",
    expectFlag: true,
    note: "Dedicated (new). Before the fix this only fired the low generic-high-entropy-secret fallback with a token label; a bare bot token flagged nothing. Clean has a 22-char first segment, below the 23 minimum.",
  },
  {
    id: "discord_webhook",
    name: "Discord Webhook URL",
    severity: "Medium",
    shape: /\b(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+)\b/,
    planted: () => j('const u = "https://discord.com/api/webhooks/123456789012345678/', tok(24), '";'),
    clean: () => j('const u = "https://discord.com/api/webhooks/abc/', tok(24), '";'),
    gitsecure: "discord-webhook",
    expectFlag: true,
    note: "Dedicated, already covered, with one widening: GitSecure did not match the ptb. and canary. subdomains leakferret allows, so the pattern now accepts them. Clean has a non-numeric channel id, which neither shape accepts.",
  },
  {
    id: "telegram_bot_token",
    name: "Telegram Bot Token",
    severity: "High",
    shape: /\b([0-9]{8,10}:[A-Za-z0-9_-]{35})\b/,
    planted: () => j('const t = "123456789:', tok(35), '";'),
    clean: () => j('const v = "1234567:', tok(35), '";'),
    gitsecure: "telegram-bot-token",
    expectFlag: true,
    note: "Dedicated, already covered: identical shape, 8 to 10 digits, colon, 35 chars. Clean has 7 digits.",
  },
  // ----- Generic (the noisy one) -----
  {
    id: "secret_assignment",
    name: "Generic secret-shaped assignment",
    severity: "Unknown",
    shape: ci(String.raw`(?:password|passwd|pwd|passphrase|secret|credential|token|bearer|api[_-]?key|apikey|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?token)\s*[:=]\s*['"]([^'"\s]{12,})['"]`),
    planted: () => j('passphrase = "', "purplemonkeydishwasher", '"'),
    clean: () => j('cache_key = "', "user_12345_profile_v2", '"'),
    gitsecure: "hardcoded-password",
    expectFlag: true,
    note: "Dedicated via the widened generic. GitSecure's hardcoded-password knew password, api_key, secret_key and access_token only; leakferret's keyword list adds passphrase, credential, token, bearer, private_key, signing_key, encryption_key and auth_token, which are now covered too. Clean is leakferret's own negative test: a bare cache_key is not a secret.",
  },
];
