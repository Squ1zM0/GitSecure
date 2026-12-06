# OSS security tools inventory (Phase 22, Step 1)

Surveyed Dec 5, 2026. Hard constraint: Vercel serverless, pure
JavaScript/TypeScript only, no binary execution, no new host, no new
paid service. A tool that ships as a Go/Rust/Python binary cannot be
executed here. For those, the integration is porting its rule set or
detection logic into GitSecure's own detectors, written from the
rule concept, not by copying the tool's code. Where a tool's rules
carry a licence that bars redistribution in a competing product or
SaaS, only the concept is ported and the rule is written fresh.

## Survey method and safety rule (Freddy, Dec 5)

Stars are NOT a quality filter. GitSecure itself has zero stars,
so a low star count says nothing about whether a tool is useful;
obscure tools are surveyed alongside the well-known ones, and the
obscure section below is filled in from that survey. Safety rule,
from Freddy: do not reveal ourselves to security problems and
risks in the process. No untrusted code from a tool under
evaluation is ever executed; it is read first, and nothing from a
low-star or unfamiliar repo is run without vetting. Each tool's
code is vetted for malicious behaviour (exfiltration, backdoors,
unexpected network calls) before any part of it is integrated.
Rule definitions (patterns, regexes, check logic) are ported in
preference to running the tool's code. GitSecure's source,
findings, and any secret or token are never sent to an external
service or tool. If a tool must be run to evaluate it, it is run
only against synthetic fixtures, never against the GitSecure repo
or any real repo. The vetting for each tool is recorded with it:
what was read, what it does, and why it is safe to integrate.

## Secret scanners

### gitleaks (gitleaks/gitleaks)
- What it checks: hardcoded secrets in git history, working trees,
  files, stdin. 222 default rules, regex plus Shannon entropy,
  keywords pre-filter, allowlists, baselines, decode/archive
  traversal.
- Licence: MIT. CLI fully open source. Note: the official GitHub
  Action changed to a proprietary licence at v2.0.0 and needs a free
  org licence key; the CLI itself stays MIT. Feature complete,
  security patches only; the author now builds Betterleaks.
- Can it run here: No. Go binary, no binary execution on Vercel.
- Integration: port rule concepts. GitSecure's secrets.ts already
  covers the main provider types; gitleaks' keyword plus entropy
  model and its pre-commit shape inform the new "missing pre-commit
  secret scanning config" hygiene check (a repo with no gitleaks,
  trufflehog, detect-secrets or secretlint config gets flagged).
  Its default ruleset (config/gitleaks.toml) is MIT, so rule
  patterns may be read and re-implemented, not copied verbatim.

### trufflehog (trufflesecurity/trufflehog)
- What it checks: leaked credentials across git, filesystems, S3,
  GCS, Docker images, Postman, Jenkins, Hugging Face and more.
  800+ detectors, and its defining feature is live verification:
  it logs into the issuing service to prove a credential is live.
- Licence: AGPL-3.0. That matters for a hosted service: AGPL
  requires source disclosure for network-deployed instances.
- Can it run here: No. Go binary. Also ruled out on two further
  grounds: GitSecure never live-validates a secret (standing rule),
  so the verification feature cannot be used, and the AGPL
  copyleft does not fit a hosted scanner.
- Integration: detector-pattern concepts only, where they add a
  type secrets.ts does not already cover. No live verification,
  no AGPL code.

### detect-secrets (Yelp/detect-secrets)
- What it checks: secrets in code, built around a committed
  baseline file (.secrets.baseline) so a pre-commit hook fails
  only on NEW secrets. 27 detectors: regex rules for AWS, GitHub,
  GitLab, Slack, Stripe, OpenAI, npm, PyPI, Telegram, Twilio,
  private keys; entropy detectors for Base64 and hex; a keyword
  detector for assignments to names like `password`.
- Licence: Apache-2.0.
- Can it run here: No. Python package, no binary execution.
- Integration: its baseline plus pre-commit model is the source
  of the "missing pre-commit secret scanning config" hygiene
  check. Its keyword detector concept (flag an assignment to a
  secret-like name regardless of value) informs the default
  credentials check.

### secretlint (secretlint/secretlint)
- What it checks: a pluggable linting framework for secrets in
  files, with preset rule sets and a config file. Written in
  TypeScript, MIT.
- Can it run here: In principle it is JavaScript, but it is a
  linting framework, not a rule set GitSecure lacks. Its detection
  model is subsumed by secrets.ts.
- Integration: none. Noted here so the survey is complete. The
  useful part (a repo configured for secret linting counts as
  having pre-commit secret scanning) is folded into the hygiene
  check's config list.

### Betterleaks (betterleaks/betterleaks)
- What it checks: a Go secrets scanner from the gitleaks author,
  regex plus entropy, with Expr-based filtering, opt-in live
  credential validation, and a revocation command.
- Licence: MIT.
- Can it run here: No. Go binary.
- Integration: none beyond gitleaks. Live validation is ruled
  out by the never-validate-live rule.

## Static analysis (SAST)

### semgrep (semgrep/semgrep)
- What it checks: pattern-based static analysis over 30+ languages,
  rules written in the target language's syntax, taint tracking.
  Community Edition is intraprocedural (single function); cross
  file taint is a paid feature.
- Licence: the ENGINE is LGPL 2.1, but the registry rules are
  under the Semgrep Rules License v1.0, which since Dec 2024
  allows use only for internal business purposes and bars
  distributing the rules or offering them to others as a service.
  Opengrep is a community fork of the 1.100.0 engine, also
  LGPL 2.1, reading the same rule format.
- Can it run here: No. OCaml binary, no binary execution.
- Integration: rule CONCEPTS only, written fresh. The new code
  extensions (prototype pollution, ReDoS patterns, open redirects)
  are semgrep rule concepts, implemented as GitSecure's own
  line patterns in code-risks.ts, never by copying registry
  rules. The licence bar is the reason the concepts are
  re-implemented, not the rules.

### Bandit (PyCQA/bandit)
- What it checks: AST-based static security scanner for Python:
  subprocess shell, pickle deserialisation, weak crypto, hardcoded
  passwords, SQL injection, weak randomness.
- Licence: Apache-2.0.
- Can it run here: No. Python, no binary execution.
- Integration: rule concepts ported into code-risks.ts where they
  are language-agnostic (weak crypto and unsafe deserialisation
  are already there; hardcoded passwords and weak randomness feed
  the default credentials and weak-random checks).

## Infrastructure as code

### Checkov (bridgecrewio/checkov)
- What it checks: 3,000+ policies over Terraform, CloudFormation,
  Kubernetes, Helm, ARM, Bicep, Dockerfile, Serverless. Covers
  CIS benchmarks and vendor best practices. Custom policies in
  Python or YAML.
- Licence: Apache-2.0.
- Can it run here: No. Python, no binary execution.
- Integration: port check concepts with their IDs cited in the
  finding (for example CKV_AWS_18 S3 versioning, CKV_AWS_20 S3
  public ACL, CKV_AWS_21 S3 public access block, CKV_AWS_24/25/26
  security group ingress, CKV_AWS_53/54/55 S3 encryption,
  CKV_AWS_40/41/42 IAM wildcards). The IaC checks in this phase
  are Checkov concepts re-implemented as HCL text patterns.

### tfsec (aquasecurity/tfsec, now Trivy config)
- What it checks: Terraform-specific misconfigurations, HCL
  native parsing, understands count, for_each, dynamic blocks
  and variable defaults.
- Licence: MIT. Merged into Trivy in 2024 as `trivy config`;
  the standalone binary is in maintenance mode and new rules
  ship in Trivy.
- Can it run here: No. Go binary.
- Integration: port rule concepts (tfsec check IDs such as
  AWS002 S3 public ACL, AWS017/018 security group ingress)
  into the same HCL text patterns as the Checkov ports.

### KICS (Checkmarx/kics)
- What it checks: 2,600+ OPA queries over 20+ IaC frameworks
  (Terraform, Kubernetes, Docker, CloudFormation, Ansible, Helm,
  Pulumi).
- Licence: Apache-2.0.
- Can it run here: No. Go plus OPA, no binary execution.
- Integration: query concepts ported where they add a check
  Checkov and tfsec do not already name (notably the K8s
  manifest queries, which KICS covers broadly).

### Terrascan (tenable/terrascan)
- What it checks: 500+ Rego policies over Terraform, K8s, Helm,
  CloudFormation, ARM, Kustomize.
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: none beyond the Checkov/tfsec/KICS ports; its
  rule set overlaps them. Listed for completeness.

### Trivy config (aquasecurity/trivy)
- What it checks: the `trivy config` command is tfsec folded
  into Trivy: Terraform, Kubernetes YAML, Helm, Dockerfile,
  CloudFormation misconfigurations, plus image, filesystem and
  repo scanning, secrets, licences, SBOM.
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: its IaC and Dockerfile rule concepts feed the
  IaC and container checks. Its vulnerability matching is
  already covered by GitSecure's OSV integration, and its SBOM
  output is not needed (GitSecure builds its own dep inventory
  from lockfiles).

## Kubernetes

### Kubeaudit (Shopify/kubeaudit)
- What it checks: Kubernetes manifest auditing, privileged
  containers, hostNetwork/hostPID/hostIPC, runAsRoot,
  allowPrivilegeEscalation, capabilities, hostPath volumes,
  image tags, resource limits.
- Licence: MIT.
- Can it run here: No. Go binary. Also NOTE: the project is
  archived, so it is a source of check concepts, not a
  dependency. Its checks are still the right ones.
- Integration: its check list is the basis for the K8s manifest
  checks in this phase, re-implemented as YAML text patterns
  over the manifests infra.ts already parses.

### Kubescape (kubescape/kubescape)
- What it checks: Kubernetes posture, NSA/CISA and MITRE
  frameworks, manifest and live-cluster scanning.
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: its manifest check concepts overlap Kubeaudit
  and KICS; cited where a check comes from its framework
  mapping.

### kube-bench (aquasecurity/kube-bench)
- What it checks: CIS Kubernetes Benchmark compliance of a
  live cluster's configuration.
- Licence: Apache-2.0.
- Can it run here: No, and not applicable in any case: it
  audits a running cluster, and GitSecure scans repos, not
  live clusters.
- Integration: none.

## Supply chain and dependencies

### Grype (anchore/grype)
- What it checks: vulnerability matching for container images
  and filesystems, from an SBOM or directly, with a fail-on
  severity gate.
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: none beyond OSV. GitSecure already queries OSV
  for every pinned dependency; Grype's matching adds nothing
  on this stack.

### Syft (anchore/syft)
- What it checks: SBOM generation (SPDX, CycloneDX, Syft JSON)
  for images and filesystems.
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: none. GitSecure builds its own dependency
  inventory from lockfiles and manifests; it does not need an
  SBOM generator.

### osv-scanner (google/osv-scanner)
- What it checks: scans lockfiles and SBOMs against the OSV
  database.
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: none. GitSecure already calls the OSV API
  directly (src/lib/osv.ts); osv-scanner would be a second
  client for the same data.

### Dockle (goodwithtech/dockle)
- What it checks: container image build best practice, CIS
  Docker Benchmark items on the image (USER root, ADD instead
  of COPY, no HEALTHCHECK, secrets in ENV, latest tag).
- Licence: Apache-2.0.
- Can it run here: No. Go binary.
- Integration: its check concepts extend the existing container
  hardening checks in infra.ts (USER root, .env copied into
  the image, unpinned base image tag).

## What is NOT integrated, and why

- Anything that needs a binary: gitleaks, trufflehog,
  detect-secrets, semgrep, Bandit, Checkov, tfsec, Trivy,
  KICS, Terrascan, Kubeaudit, Kubescape, Grype, Syft,
  osv-scanner, Dockle. All are ported as rule concepts, never
  executed.
- Live credential verification (trufflehog, Betterleaks):
  ruled out by the standing rule that GitSecure never
  live-validates a secret, and by trufflehog's AGPL-3.0 for a
  hosted service.
- Semgrep registry rules: barred by the Semgrep Rules License
  v1.0 from redistribution in a competing product or SaaS.
  Concepts only, written fresh.
- kube-bench: audits a live cluster, GitSecure scans repos.
- Grype, Syft, osv-scanner: subsumed by the existing OSV
  integration and lockfile inventory.
- secretlint: subsumed by secrets.ts; its config presence is
  still counted by the hygiene check.

## What IS built from this inventory (Phase 22)

- IaC checks from Checkov, tfsec/Trivy config and KICS
  concepts, with upstream check IDs cited in the finding.
- K8s manifest checks from Kubeaudit, KICS and Kubescape
  concepts.
- Supply chain checks: dependency confusion and
  typosquatting, lockfile drift, missing integrity hashes,
  unpinned git URL deps, submodules.
- Hygiene checks from the gitleaks, trufflehog,
  detect-secrets and secretlint pre-commit model: .gitignore
  gaps, missing SECURITY.md, missing pre-commit secret
  scanning config.
- Code extensions from semgrep and Bandit concepts:
  prototype pollution, ReDoS patterns, open redirects, the
  cloud metadata endpoint, default credentials, weak random.
- Web config extensions from the frontend hardening space:
  external scripts without integrity hashes, no CSP.
- Container extensions from Dockle and Trivy concepts:
  USER root, .env copied into the image, unpinned base tag.

## Obscure tools (surveyed Dec 5-6, 2026; read-only, nothing executed)

Stars are facts only, never a filter. Each tool below was vetted
by reading its README and at least one source or data file; the
vetting note says what was read and what was found. Nothing was
cloned, installed, or executed, and no GitSecure material was
sent anywhere. Two reads failed on transient errors and were
not retried (noted per tool); vetting for those rests on what
was actually read.

### pqscan (valen-xx/pqscan) - NEW: post-quantum crypto inventory
- What it checks: quantum-vulnerable cryptography in code
  (RSA/ECDSA/ECDH/Ed25519/DH/DSA usage and key sizes, JWT algs,
  weak hashes and ciphers MD5/SHA-1/DES/3DES/RC4/AES-128),
  ML-KEM/ML-DSA inventory, committed private keys, certificate
  key types and sizes. Also ships TLS probing, headers, secrets,
  deps and active web probes, which are NOT ported.
- Licence: Apache-2.0. Stars: 0. Created Dec 3, 2026.
- What was read: full README plus src/rules.ts (full, 18 regex
  rules) and src/catalog.ts (full, algorithm knowledge base).
- What the code does: pure regexes per language (Node
  generateKeyPair/createECDH/createSign, WebCrypto names, JWT
  alg, Python cryptography/PyCryptodome, Go rsa.GenerateKey
  and crypto/mlkem, Java JCA getInstance, nginx
  ssl_ecdh_curve). The catalog classifies each family as
  vulnerable (Shor-broken), classical-weak, weakened
  (Grover-halved, for example AES-128) or safe (ML-KEM, ML-DSA,
  SLH-DSA, AES-256), with NIST FIPS 203/204/205 references and
  migration advice; RSA under 2048 bits escalates to critical.
- Vetting: clean in the files read. No network calls, no exec,
  no obfuscation, zero runtime dependencies. Caveat: the tagline
  says "AI-powered" but there are no LLM calls in the code read.
  The repo also ships active probing and an OFFENSIVE-ENGINE.md;
  do not port those.
- GitSecure mapping: NEW check, post-quantum crypto inventory
  and readiness. Extends the weak-crypto checks with a
  quantum-risk dimension and per-algorithm migration advice.
  TypeScript, so the rules port almost verbatim into
  code-risks.ts. Port only the passive code rules plus the
  catalog, never the active probers.

### SecretSentinel (macorifice/secretsentinel) - design concepts, no new check
- What it checks: hard-coded secrets in working tree, staged
  changes and git history. 8 YAML rules: AWS AKIA/ASIA, GitHub
  gh[pousr]_, Google AIza, Slack xox[baprs], Stripe sk_live_,
  PEM private-key blocks, generic password assignment, generic
  api-key/secret/token assignment, each with a Shannon-entropy
  threshold on regex capture group 1.
- Licence: Apache-2.0. Stars: 0. Created Nov 9, 2026; v0.1 alpha.
- What was read: full README plus
  src/secretsentinel/rules/default.yaml (full, all 8 rules) and
  pyproject.toml.
- What the code does: regex plus entropy scan,
  .secretsentinelignore path skips, allowlist by rule, path or
  SHA-256 digest, JSON/SARIF output with redacted previews,
  pre-commit hook.
- Vetting: clean and consistent with its local-only claim.
  Dependencies are only click, rich, pyyaml and gitpython; no
  network libraries at all.
- GitSecure mapping: no new detection check, all 8 rules are
  subsumed by secrets.ts and gitleaks. Two portable design
  concepts: a SHA-256-digest allowlist that never stores the
  secret itself, and entropy measured on capture group 1 only.
  Its config name also belongs in the pre-commit hygiene
  check's config list.

### typosquat-detector (omni-line/typosquat-detector) - implementation for the planned check
- What it checks: dependency names 1-2 edits from a popular
  package, across 9 ecosystems (npm, PyPI, Cargo, Composer, Go,
  Maven, RubyGems, Docker, Conan). Also scoped-peer checks
  (@acme/authh vs @acme/auth).
- Licence: MIT. Stars: 3. Created Oct 1, 2026; cosign-signed
  checksums, SBOMs, SLSA attestations.
- What was read: full README plus internal/corpus/meta.json
  (full: 9 ecosystems, npm 25,000 names, others 10,000, Conan
  140; sources packages.ecosyste.ms and top-pypi-packages) plus
  the internal/ package listing.
- What the code does (per README and layout): walks manifests,
  loads an embedded gzipped corpus (no registry calls at scan
  time), Levenshtein distance against length-bucketed
  candidates, separator-stripped comparison so crossenv vs
  cross-env counts as distance 1, adjacent transposition counts
  as 1 edit, short names (under 5 chars) only flagged at
  distance 1. Distance 1 is critical, distance 2 high. Each
  finding names a technique (separator, transposition,
  extra-character, missing-character, substitution).
- Vetting: clean structure; no network package in internal/,
  consistent with the offline claim; corpus sources are
  documented public datasets. Limitation: internal/distance/
  distance.go was not read (fetch failed, not retried), so the
  distance implementation is README-level only.
- GitSecure mapping: the planned typosquatting check, with the
  concrete offline implementation (embedded popular-name corpus
  plus Damerau-Levenshtein, zero registry calls at scan time).
  Fit note: a 25k-name npm corpus needs a compact or trimmed
  form for serverless. Its sibling omni-line/omni-audit
  (dependency confusion via live HEAD checks plus OpenSSF MAL-
  DB plus .npmrc/pip.conf audit) is worth a follow-up look.

### phantom-deps (hahahahahahahahah6/phantom-deps) - NEW checks
- What it checks: PHANTOM, a dependency name that does not
  exist on PyPI or npm at all (the AI-hallucination and
  slopsquatting case; USENIX Security 2025: 19.7% of
  LLM-suggested packages never existed); NEW, a package first
  published under 30 days ago (configurable window). Scans
  requirements.txt, pyproject.toml, package.json and bare
  Python imports (with best-effort import-to-distribution
  mapping, for example bs4 to beautifulsoup4).
- Licence: MIT. Stars: 0. Created Oct 11, 2026.
- What was read: full README plus src/phantom_deps/registry.py
  (full, 386 lines) and the module listing.
- What the code does: only network calls are GETs to
  pypi.org/pypi/{name}/json and registry.npmjs.org/{name} with
  UA phantom-deps/0.1.0; first-release age from PyPI
  upload_time_iso_8601 and npm time.created; 7-day local JSON
  cache under ~/.cache/phantom-deps/; network failures fail
  open (verdict OK plus an error note, never a false PHANTOM);
  404 means PHANTOM.
- Vetting: clean. No exfiltration (only package names are
  sent, which is the check itself), no obfuscation, no exec,
  stdlib only.
- GitSecure mapping: NEW checks, nonexistent dependency names
  in manifests and bare imports, plus a newly-published package
  age gate. GitSecure fit: needs registry metadata calls (PyPI
  JSON API and npm registry), the same class as its existing
  OSV calls and cacheable. Limitation: npm and PyPI only.

### depdrift (mgkvibez/depdrift) - extends the planned lockfile-drift check
- What it checks: diffs two npm package-lock.json files
  (v1/2/3) and flags typosquat (critical, edit distance at
  most 2, at most 1 for short names), install-script (high, a
  new package declares install or postinstall), git-dependency
  (high, resolves from a git ref), non-default-registry
  (medium, resolved host is not registry.npmjs.org or
  registry.yarnpkg.com), major-version-jump (medium),
  diff-size (low).
- Licence: MIT. Stars: 4. Created Oct 29, 2026.
- What was read: full README plus depdrift/review.py (full,
  376 lines) and the package listing.
- What the code does: pure local diff plus rule pass; imports
  only dataclasses and urllib.parse.urlparse. Hand-rolled
  Levenshtein, embedded popular-name list in
  depdrift/popular.py. Renders Markdown, JSON and SARIF.
- Vetting: clean. No network, no exec, no file writes beyond
  the report. Two nits: the README says diff-size fires above
  50 packages but the code says above 40 (doc and code drift);
  a dead branch.
- GitSecure mapping: the planned lockfile-drift check, plus its
  two highest-value rules, install-script on newly added
  packages and non-default-registry, and a diff-based (old vs
  new lockfile) framing rather than single-lockfile analysis.
  npm only.

### pwned-deps (mkbhardwas12/pwned-deps) - NEW checks
- What it checks: whether any pinned lockfile version is a
  publicly flagged compromised release (maintainer hijack,
  typosquat, dependency confusion, retroactively trojanised
  release) across npm, PyPI, Maven, Cargo, Go, RubyGems and
  Packagist. Sources: OSV.dev API plus a curated, Sigstore-
  signed campaign feed (extras.json: event-stream,
  eslint-scope, ua-parser-js, coa, rc, ctx, node-ipc,
  torchtriton, @ledgerhq/connect-kit, xz-utils, @lottiefiles,
  tj-actions/changed-files, Shai-Hulud, Mini Shai-Hulud, and
  more) plus registry publish timestamps.
- Licence: Apache-2.0. Stars: 163. Created May 5, 2026; SLSA L3.
- What was read: full README (including module map,
  architecture, network footprint, campaign table) plus
  src/pwned_deps/advisory/extras.py (full, 365 lines).
- What the code does: two-tier matching, CONFIRMED exact
  (name, version) against a campaign's packages block is
  CRITICAL; SUSPECT package name under a
  compromised_maintainers entry with a compromise time window
  is HIGH (lockfiles carry no publish timestamp, so it cannot
  confirm). A --min-age flag refuses versions published fewer
  than N days ago. Exit 4 means UNCHECKED (scan incomplete),
  never reported as clean. audit-repo does a SHA-256 file-IoC
  walk. Network per README: api.osv.dev always; registries
  only on SUSPECT hits or --min-age.
- Vetting: extras.py is pure matching and loading; the bundled
  feed loads from package resources; user-supplied feeds are
  accepted only as filesystem paths, with URL fetching
  explicitly the CLI's allow-listed job. No exfiltration, no
  obfuscation. Partial: cli.py (which owns the --feed-url
  fetching) was not read, and version_match.py fetch failed, so
  the URL-fetch gating is README-level only.
- GitSecure mapping: NEW checks, a curated compromised-version
  campaign feed (named incidents with tarball SHA-256s, file
  IoCs and remediation, ahead of OSV ingestion), a min-age
  cooling-off gate for newly published versions, and honest
  UNCHECKED reporting. GitSecure fit: OSV is already queried,
  so the incremental part is a GitSecure-maintained campaign
  data file in the extras.json shape (exact name plus version
  plus compromised-maintainer windows).

### siteprobe (saimulft/siteprobe) - NEW checks for web config
- What it checks: about 100 checks over security, SEO and speed,
  using only fetch. Security: CSP (missing, unsafe-inline,
  unsafe-eval), clickjacking, HSTS (missing, short max-age, no
  includeSubDomains), X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, COOP/CORP/COEP, HTTP to HTTPS redirect,
  mixed content, forms posting to HTTP, cookie flags
  (HttpOnly, Secure, SameSite), CORS (wildcard with
  credentials, Origin reflection), HTTP methods (TRACE, PUT,
  DELETE via OPTIONS), exposed files (.env, .git/HEAD, SQL
  dumps, phpinfo.php, wp-config.php, logs, .DS_Store,
  phpMyAdmin, Adminer, /admin, /wp-login.php, content-verified,
  not status-code), info leakage (Server and X-Powered-By
  versions, stack traces, robots.txt, emails in source), page
  source (leaked keys, missing SRI, missing CSRF tokens,
  password autocomplete, inline handlers, target="_blank"
  without noopener, meta refresh), open-redirect params,
  security.txt.
- Licence: MIT. Stars: 0. Created Nov 20, 2026; published on npm.
- What was read: full README plus src/security.ts lines 1-367
  of 1420 (header checks, info-leak, cookies, HTTPS redirect,
  CORS start).
- What the code does: findings carry stable IDs
  (missing-csp, weak-hsts-maxage, cookie-no-httponly,
  missing-sri, server-version-disclosure, and more), OWASP
  references, evidence and remediation. The CORS probe sends
  Origin: https://evil-attacker-test.com as a header value
  only. Private hosts refused by default; 5 MiB body cap.
- Vetting: clean in the portion read, fetch-only to the target
  being scanned, no exfiltration, no obfuscation, zero
  dependencies. Limitation: only the first roughly 26% of
  security.ts was read; security-extended.ts (exposed files,
  page source) was not read line by line, so those checks are
  README-level.
- GitSecure mapping: NEW checks beyond the planned CSP plus
  SRI: CORS reflection, cookie flags, HSTS max-age and
  subdomains, content-verified exposed .env and .git, server
  version disclosure, TRACE method. Major fit caveat: siteprobe
  scans a live site by fetching it; GitSecure scans repos. The
  portable form is checking the repo's own config for the
  equivalent (vercel.json, _headers, nginx headers, .env files
  present in the tree, SRI on script tags in HTML). Its finding
  IDs are directly reusable. The most portable tool surveyed:
  pure TypeScript, matching GitSecure's JS and TS only
  constraint.

### jactionlint (jdx/jactionlint) - NEW CATEGORY, CI and workflow security
- What it checks: static checker for GitHub Actions workflows,
  composite actions, dependabot.yml and Actions lockfiles.
  Security rules (following zizmor's audits): script and
  template injection, excessive token permissions, dangerous
  triggers (pull_request_target), cache poisoning (per-action
  table: actions/cache, actions/setup-node, setup-python,
  setup-java, setup-dotnet, setup-go, ruby/setup-ruby,
  astral-sh/setup-uv, swatinem/rust-cache,
  docker/build-push-action cache-from type=gha,
  gradle/actions/setup-gradle, oven-sh/setup-bun, and more,
  version-aware, for example setup-go caching on by default
  since v4), credentials left in checkout, AI-agent actions
  steerable by outsiders, unpinned actions (tag vs commit SHA),
  missing permissions, timeout or concurrency, archived and
  impostor actions, repojacking. Opt-in --online adds GitHub
  API checks (archived repos, impostor commits, advisories).
  Also lints correctness and can auto-fix.
- Licence: MIT. Stars: 373. Created Oct 5, 2026; 2,755 commits
  (imported actionlint history); by jdx, the mise author.
- What was read: PyPI pages (full) plus the repo file listing
  (rule files visible: rule_cache_poisoning.go,
  rule_argument_injection.go, rule_action_release_cooldown.go,
  rule_agentic_actions.go, rule_archived_uses.go,
  actions_lock.go, and more) plus rule_cache_poisoning.go
  lines 1-443 of 1693.
- What the code does: pure AST analysis over parsed workflows,
  a table of known cache-restoring actions with per-action
  input logic (lookup-only, cache false, version gates). No
  network in the rule file; network lives only in the opt-in
  --online path.
- Vetting: clean in the file read. Note: jactionlint run
  executes workflows locally in sandboxes; never port that,
  only the rule concepts.
- GitSecure mapping: NEW CATEGORY. The inventory had no CI or
  workflow scanner at all (no zizmor, poutine or actionlint
  entry). Most portable rules: the cache-poisoning action
  table, unpinned-action detection, pull_request_target plus
  script injection, token-permission scope. GitSecure fit:
  workflow YAML is already in the repo; parse
  .github/workflows/*.yml as text and YAML patterns. Go binary,
  so concepts only, never executed.

### kubesec (controlplaneio/kubesec) - NEW vs the inventory's K8s entries
- What it checks: security risk analysis for K8s manifests,
  40+ rules, each a selector plus reason plus point score per
  resource: CAP_SYS_ADMIN (-30), allowPrivilegeEscalation (-7),
  runAsNonRoot (+1 advise), AppArmor and seccomp profile
  presence, automountServiceAccountToken, capDropAll and
  capDropAny, RBAC bindings to system:anonymous, hostPath,
  hostNetwork, hostPID, read-only root filesystem, image tags,
  resource limits.
- Licence: Apache-2.0. Stars: 1,490. Created 2017; 1,004
  commits; 25 releases; v2 current (v1 API deprecated).
- What was read: full README plus the pkg/rules/ listing (one
  small Go file per rule, each with a _test.go) plus
  pkg/rules/capSysAdmin.go (full, 54 lines).
- What the code does: each rule is a tiny pure function, a
  JSONQ selector over the manifest (for example
  securityContext.capabilities.add contains SYS_ADMIN)
  returning a verdict; the engine sums points into a
  per-resource score.
- Vetting: clean. No network or exec in the rule file. Caveats:
  the hosted v2.kubesec.io/scan API must never receive
  sensitive YAML (README warns); the default schema fetch from
  upstream (kubeconform) is a network call. GitSecure ports
  rules only, not the fetcher.
- GitSecure mapping: NEW against the inventory (which lists
  Kubeaudit, Kubescape and kube-bench but not kubesec): the
  scoring model (points per rule, per-resource score) and rules
  Kubeaudit's list does not name, automountServiceAccountToken,
  AppArmor and seccomp presence, RBAC bindings to
  system:anonymous, capDropAll. Rule format ports directly as
  data (selector, reason, points, kinds).

### leakferret (leakferrethq/leakferret) - one portable concept; weakest vetting
- What it checks: hard-coded secrets via a five-station
  pipeline: scan (regex, 60+ secret types, respects .gitignore,
  reads dotfiles, --git walks history), catalog (signed DB of
  known-public example credentials, FIXTURE verdict), classify
  (offline heuristics, or the host agent's own LLM), verify
  (live provider call, about 25 providers: AWS SigV4, GitHub,
  Stripe, OpenAI, Slack, Twilio, npm, PyPI, Hugging Face, and
  more; trufflehog fallback), rewrite (literal to ENV.fetch,
  os.environ or process.env, seeds .env.example). HMAC baseline
  fingerprints (never the raw secret). Also leakferret org
  (scan a whole GitHub org's public repos) and an MCP server.
- Licence: MIT (engine, CLI, MCP); catalog data CC-BY-SA-4.0.
  Stars: 4. Created May 30, 2026; 125 commits; 9 releases.
- What was read: full README plus docs via search. NO source
  file was read; the crates/leakferret-core listing hit GitHub
  API 403 and was not retried. Vetting for this tool is
  README-level only; treat it as lower-confidence than the
  other nine.
- What the code does (per README): the privacy invariant is
  that the raw secret never leaves disk; only a redacted
  preview is written to reports, logs and network messages;
  verification calls go straight from the user's machine to
  the provider.
- Vetting: unverifiable from what was read, no network, exec
  or obfuscation assessment possible. Do not treat as vetted;
  the patterns file to read before any port is under
  crates/leakferret-core/src/.
- GitSecure mapping: verify, rewrite and org-scan are ruled
  out (live validation is barred by the standing rule;
  rewriting mutates code). One genuinely new portable concept:
  the fixture catalog, suppressing known-public example keys
  (Stripe test keys, jwt.io samples, RFC and AWS-docs examples)
  to cut false positives in secrets.ts. Licence flag: the
  catalog data is CC-BY-SA-4.0 (share-alike), so the concept
  ports cleanly but the data file itself may not; GitSecure
  would build its own fixture list. The HMAC-baseline model is
  a second, smaller concept (an alternative to detect-secrets'
  baseline).

## Considered but not given a full entry

- dotenv-secrets-scanner (Quarrezz, MIT): 30+ secret patterns
  including regional Turkish services (Iyzico, PayTR);
  overlaps gitleaks and secrets.ts, only the regional-service
  patterns are marginal additions.
- sitevigil (PyPI, zero-dep Python): live-site auditor like
  siteprobe (exposed .env and .git, CORS reflection, cookie
  flags, missing SRI, TRACE, TLS expiry, security.txt, open DB
  ports); overlaps siteprobe, siteprobe preferred because it is
  TypeScript.
- dockerfile-hardener (macbuildssys, PyPI): 10 Dockerfile rules
  plus auto-fix; overlaps Dockle, only marginal additions are
  DH003 (shell and debug tools in final stage) and DH009
  (privileged EXPOSE ports).
- driftcheck-py (yunaremaia): docs-vs-toolchain version drift
  (README says Node 18, package.json says 24) including
  lockfile drifts; hygiene, not security; niche.
- Dep-Vet (nassih-yassine, Rust): pre-install vetting (install
  hooks, publisher history, typosquat, OSV); overlaps depdrift
  and pwned-deps.
- omni-audit (omni-line, sibling of typosquat-detector):
  dependency confusion via live registry HEAD checks, OpenSSF
  MAL- DB, .npmrc and pip.conf audit; worth a follow-up look
  for the confusion half.
- slop-deps (6 stars): same space as phantom-deps; phantom-deps
  was vetted more thoroughly.
- typomania (Rust Foundation, academic typogard port) and
  netstar-labs/snare (bounded Damerau-Levenshtein library):
  alternative implementations of the distance function
  typosquat-detector already supplies.

## Cross-cutting notes

- Two whole categories missing from the inventory that these
  tools fill: CI and workflow security (jactionlint) and
  post-quantum crypto inventory (pqscan). Siteprobe fills the
  live-site web-config space beyond the planned CSP plus SRI.
- Portability ranking for the Vercel pure-JS and TS constraint:
  siteprobe (TS, fetch-only) and pqscan (TS, pure regex) port
  most directly; everything else ports as rule concepts or
  data, never as executed code.
- Do-not-port list: leakferret and trufflehog-style live
  verification, pqscan's active probers and honeypot,
  jactionlint's local workflow runner, kubesec's hosted API and
  schema fetcher, pwned-deps' --feed-url fetching (unvetted CLI
  path).
