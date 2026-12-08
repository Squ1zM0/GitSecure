// Phase 22 tests: Terraform/IaC risks and Kubernetes risks (iac-risks.ts).
// Run: npx tsx scripts/test-phase22-iac.ts
//
// Fixture discipline (Phase 14): no literal secret-pattern string is
// committed anywhere in this file, and no literal sink plus tainted
// input sits in it. Fixtures are assembled from fragments at
// runtime so the self-scan check at the end proves the file is clean.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanTextForIacRisks, scanTextForK8sRisks } from "../src/lib/iac-risks";
import { scanTextForCiRisks } from "../src/lib/ci-risks";
import { scanTextForCodeRisks } from "../src/lib/code-risks";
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

const has = (list: PostureIssue[], id: string): boolean =>
  list.some((f) => f.id.startsWith(`iac-${id}-`) || f.id.startsWith(`k8s-${id}-`));

const byId = (list: PostureIssue[], id: string): PostureIssue | undefined =>
  list.find((f) => f.id.startsWith(`iac-${id}-`) || f.id.startsWith(`k8s-${id}-`));

const lacks = (list: PostureIssue[], id: string): boolean => !has(list, id);

// ---------------------------------------------------------------------------
// 1. Terraform (scanTextForIacRisks)
// ---------------------------------------------------------------------------

const res = (type: string, label: string): string => j("res", "ource ", '"', type, '"', ' "', label, '" {');

function s3Bucket(aclLine: string, withBlock: boolean, withSse: boolean): string {
  const lines = [res("aws_s3_bucket", "bucket"), aclLine];
  if (withSse) {
    lines.push(
      j("  server_side_encryption_configuration", " {"),
      "    rule {",
      "      apply_server_side_encryption_by_default {",
      '        sse_algorithm = "AES256"',
      "      }",
      "    }",
      "  }",
    );
  }
  lines.push("}");
  if (withBlock) {
    lines.push(
      res("aws_s3_bucket_public_access_block", "bucket"),
      "  bucket = aws_s3_bucket.bucket.id",
      "  block_public_acls = true",
      "  block_public_policy = true",
      "  ignore_public_acls = true",
      "  restrict_public_buckets = true",
      "}",
    );
  }
  return lines.join("\n");
}

const s3PublicAcl = s3Bucket(j("  acl", ' = "public', '-read"'), true, true);
const s3PublicFindings = scanTextForIacRisks({ path: "main.tf", content: s3PublicAcl });
check(
  "iac s3: public read ACL flagged",
  has(s3PublicFindings, "s3-public-acl") &&
    s3PublicFindings[0].severity === "high" &&
    s3PublicFindings[0].category === "iac" &&
    s3PublicFindings[0].detail.includes("CKV_AWS_20") &&
    s3PublicFindings[0].file === "main.tf" &&
    (s3PublicFindings[0].line ?? 0) > 0 &&
    s3PublicFindings[0].fix.length > 0,
  s3PublicFindings.map((f) => f.title).join("; "),
);

const s3PublicWrite = s3Bucket(j("  acl", ' = "public-read', '-write"'), true, true);
check("iac s3: public read-write ACL flagged", has(scanTextForIacRisks({ path: "main.tf", content: s3PublicWrite }), "s3-public-acl"));

const s3Private = s3Bucket(j("  acl", ' = "pri', 'vate"'), true, true);
check("iac s3: private ACL with access block and encryption is clean", scanTextForIacRisks({ path: "main.tf", content: s3Private }).length === 0);

const s3NoBlock = s3Bucket(j("  acl", ' = "pri', 'vate"'), false, true);
const s3NoBlockFindings = scanTextForIacRisks({ path: "main.tf", content: s3NoBlock });
check(
  "iac s3: bucket with no public access block flagged",
  has(s3NoBlockFindings, "s3-public-acl") && s3NoBlockFindings.some((f) => f.title.includes("no public access block")),
  s3NoBlockFindings.map((f) => f.title).join("; "),
);

const s3NoSse = s3Bucket(j("  acl", ' = "pri', 'vate"'), true, false);
const s3NoSseFindings = scanTextForIacRisks({ path: "main.tf", content: s3NoSse });
check(
  "iac s3: bucket with no encryption configured flagged",
  has(s3NoSseFindings, "s3-unencrypted") && s3NoSseFindings.length === 1 && s3NoSseFindings[0].severity === "medium",
  s3NoSseFindings.map((f) => f.title).join("; "),
);

const openCidr = j("    cidr_blocks = [", '"0.0.0', '.0/0"]');
const privateCidr = j("    cidr_blocks = [", '"10.0.0', '.0/8"]');
const openIpv6 = j("    ipv6_cidr_blocks = [", '"::', '/0"]');

function sgGroup(from: number, to: number, cidrLine: string, protocol = "tcp"): string {
  return [
    res("aws_security_group", "web"),
    "  ingress {",
    `    from_port = ${from}`,
    `    to_port = ${to}`,
    `    protocol = "${protocol}"`,
    cidrLine,
    "  }",
    "}",
  ].join("\n");
}

const sgOpen = sgGroup(22, 22, openCidr);
const sgFindings = scanTextForIacRisks({ path: "main.tf", content: sgOpen });
check(
  "iac sg: ingress to 22 from anywhere flagged",
  has(sgFindings, "sg-open-ingress") && sgFindings[0].severity === "high" && sgFindings[0].detail.includes("CKV_AWS_24"),
  sgFindings.map((f) => f.title).join("; "),
);

check("iac sg: private CIDR is clean", scanTextForIacRisks({ path: "main.tf", content: sgGroup(22, 22, privateCidr) }).length === 0);

function sgRule(type: string, from: number, to: number, cidrLine: string): string {
  return [
    res("aws_security_group_rule", "db"),
    j("  type", ' = "', type, '"'),
    `    from_port = ${from}`,
    `    to_port = ${to}`,
    '    protocol = "tcp"',
    cidrLine,
    "}",
  ].join("\n");
}

check("iac sg: standalone rule to 5432 over IPv6 anywhere flagged", has(scanTextForIacRisks({ path: "main.tf", content: sgRule("ingress", 5432, 5432, openIpv6) }), "sg-open-ingress"));
check("iac sg: egress rule to anywhere is clean", scanTextForIacRisks({ path: "main.tf", content: sgRule("egress", 22, 22, openCidr) }).length === 0);
check("iac sg: open CIDR to web ports only is clean", scanTextForIacRisks({ path: "main.tf", content: sgGroup(80, 443, openCidr) }).length === 0);
check("iac sg: open CIDR to all ports flagged", has(scanTextForIacRisks({ path: "main.tf", content: sgGroup(0, 65535, openCidr) }), "sg-open-ingress"));

const iamWide = [
  res("aws_iam_policy", "wide"),
  "  policy = jsonencode({",
  "    Statement = [{",
  j("      Action", ' = "', '*"'),
  j("      Resource", ' = "', '*"'),
  "    }]",
  "  })",
  "}",
].join("\n");
const iamFindings = scanTextForIacRisks({ path: "main.tf", content: iamWide });
check(
  "iac iam: wildcard action and resource flagged",
  has(iamFindings, "iam-wildcard") && iamFindings.length === 2 && iamFindings[0].severity === "high" && iamFindings[0].detail.includes("CKV_AWS_40"),
  iamFindings.map((f) => f.title).join("; "),
);

const iamClean = [
  res("aws_iam_policy", "scoped"),
  "  policy = jsonencode({",
  "    Statement = [{",
  '      Action = ["s3:GetObject"]',
  '      Resource = ["arn:aws:s3:::mybucket/*"]',
  "    }]",
  "  })",
  "}",
].join("\n");
check("iac iam: scoped action and resource is clean", scanTextForIacRisks({ path: "main.tf", content: iamClean }).length === 0);

const ebsOpen = [res("aws_ebs_volume", "data"), '  availability_zone = "us-west-2a"', "  size = 10", j("  encrypted", " = ", "false"), "}"].join("\n");
const ebsFindings = scanTextForIacRisks({ path: "main.tf", content: ebsOpen });
check("iac ebs: explicitly unencrypted volume flagged", has(ebsFindings, "ebs-rds-unencrypted") && ebsFindings[0].severity === "high");

const rdsOpen = [res("aws_db_instance", "db"), j("  storage_encrypted", " = ", "false"), "}"].join("\n");
check("iac rds: explicitly unencrypted instance flagged", has(scanTextForIacRisks({ path: "main.tf", content: rdsOpen }), "ebs-rds-unencrypted"));

const ebsClean = [res("aws_ebs_volume", "data"), '  availability_zone = "us-west-2a"', "  size = 10", "  encrypted = true", "}"].join("\n");
check("iac ebs: encrypted volume is clean", scanTextForIacRisks({ path: "main.tf", content: ebsClean }).length === 0);

const ebsNoSetting = [res("aws_ebs_volume", "data"), '  availability_zone = "us-west-2a"', "  size = 10", "}"].join("\n");
check("iac ebs: volume with no encryption setting is clean (absence not flagged)", scanTextForIacRisks({ path: "main.tf", content: ebsNoSetting }).length === 0);

check("iac: non-Terraform file returns nothing", scanTextForIacRisks({ path: "app.js", content: s3PublicAcl }).length === 0);

// ---------------------------------------------------------------------------
// 2. Kubernetes (scanTextForK8sRisks)
// ---------------------------------------------------------------------------

const kHead = (kind: string): string[] => [
  j("api", "Version: apps/v1"),
  j("kind", ": ", kind),
  "metadata:",
  "  name: app",
  "spec:",
  "  template:",
  "    spec:",
];

const fullResources = [
  "        resources:",
  "          limits:",
  "            cpu: 500m",
  "            memory: 512Mi",
  "          requests:",
  "            cpu: 250m",
  "            memory: 256Mi",
];

const containerWith = (imageLine: string, resources: string[]): string[] => ["      containers:", "      - name: app", imageLine, ...resources];

const cleanContainer = (): string[] => containerWith(j("        image", ": app:1.2.3"), fullResources);

const containerWithCtx = (ctxLines: string[]): string[] => [
  "      containers:",
  "      - name: app",
  j("        image", ": app:1.2.3"),
  "        securityContext:",
  ...ctxLines,
  ...fullResources,
];

const kManifest = (kind: string, extraPod: string[], container: string[]): string => [...kHead(kind), ...extraPod, ...container].join("\n");

const cleanManifest = kManifest("Deployment", [], cleanContainer());

const privManifest = kManifest("Deployment", [], containerWithCtx([j("          privileged", ": true")]));
const privFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: privManifest });
check(
  "k8s privileged: container flagged",
  has(privFindings, "privileged") && privFindings[0].severity === "high" && privFindings[0].category === "k8s" && privFindings[0].detail.includes("Kubeaudit"),
  privFindings.map((f) => f.title).join("; "),
);
check(
  "k8s privileged: container without privilege is clean",
  scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWithCtx([j("          privileged", ": false")])) }).length === 0,
);

check("k8s host network: pod flagged", has(scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [j("    host", "Network: true")], cleanContainer()) }), "host-namespace"));
check("k8s host PID: pod flagged", has(scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [j("    host", "PID: true")], cleanContainer()) }), "host-namespace"));
check("k8s host IPC: pod flagged", has(scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [j("    host", "IPC: true")], cleanContainer()) }), "host-namespace"));
check(
  "k8s host network: host networking off is clean",
  scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [j("    host", "Network: false")], cleanContainer()) }).length === 0,
);

const runAsNonRoot = scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWithCtx([j("          runAsNonRoot", ": false")])) });
check("k8s run as root: non-root disabled flagged", has(runAsNonRoot, "run-as-root") && runAsNonRoot[0].severity === "medium");
check(
  "k8s run as root: user zero flagged",
  has(scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWithCtx([j("          runAsUser", ": 0")])) }), "run-as-root"),
);
check(
  "k8s run as root: non-root user is clean",
  scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWithCtx([j("          runAsNonRoot", ": true"), j("          runAsUser", ": 1000")])) }).length === 0,
);

check(
  "k8s privilege escalation: allowed flagged",
  has(scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWithCtx([j("          allowPrivilegeEscalation", ": true")])) }), "allow-privilege-escalation"),
);
check(
  "k8s privilege escalation: disallowed is clean",
  scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWithCtx([j("          allowPrivilegeEscalation", ": false")])) }).length === 0,
);

const noResources = ["      containers:", "      - name: app", j("        image", ": app:1.2.3")];
const noResFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], noResources) });
check("k8s limits: container with no resources flagged for limits and requests", has(noResFindings, "missing-limits") && has(noResFindings, "missing-requests"));

const requestsOnly = [...noResources, "        resources:", "          requests:", "            cpu: 250m", "            memory: 256Mi"];
const requestsOnlyFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], requestsOnly) });
check("k8s limits: requests only flagged for limits, not requests", has(requestsOnlyFindings, "missing-limits") && lacks(requestsOnlyFindings, "missing-requests"));

const limitsOnly = [...noResources, "        resources:", "          limits:", "            cpu: 500m", "            memory: 512Mi"];
const limitsOnlyFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], limitsOnly) });
check("k8s limits: limits only flagged for requests, not limits", has(limitsOnlyFindings, "missing-requests") && lacks(limitsOnlyFindings, "missing-limits"));

check("k8s limits: limits and requests set is clean", scanTextForK8sRisks({ path: "deploy.yaml", content: cleanManifest }).length === 0);

const latestFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWith(j("        image", ": app:", "latest"), fullResources)) });
check("k8s image: latest tag flagged", has(latestFindings, "image-latest") && latestFindings[0].severity === "medium");
check(
  "k8s image: untagged image flagged",
  has(scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWith(j("        image", ": app"), fullResources)) }), "image-latest"),
);
check(
  "k8s image: digest pinned image is clean",
  scanTextForK8sRisks({ path: "deploy.yaml", content: kManifest("Deployment", [], containerWith(j("        image", ": app@sha256:abcdef1234567890"), fullResources)) }).length === 0,
);

const hostPathManifest = [...kHead("Deployment"), ...cleanContainer(), "      volumes:", "      - name: host-vol", j("        host", "Path:"), "          path: /var/data"].join("\n");
const hostPathFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: hostPathManifest });
check("k8s hostPath: volume flagged", has(hostPathFindings, "host-path") && hostPathFindings[0].severity === "high");
const emptyDirManifest = [...kHead("Deployment"), ...cleanContainer(), "      volumes:", "      - name: data", "        emptyDir: {}"].join("\n");
check("k8s hostPath: emptyDir volume is clean", scanTextForK8sRisks({ path: "deploy.yaml", content: emptyDirManifest }).length === 0);

const capInline = kManifest("Deployment", [], [
  "      containers:",
  "      - name: app",
  j("        image", ": app:1.2.3"),
  "        securityContext:",
  "          capabilities:",
  j("            add", ": [ALL]"),
  ...fullResources,
]);
const capFindings = scanTextForK8sRisks({ path: "deploy.yaml", content: capInline });
check("k8s capabilities: inline ALL flagged", has(capFindings, "capabilities-all") && capFindings[0].severity === "high");

const capList = kManifest("Deployment", [], [
  "      containers:",
  "      - name: app",
  j("        image", ": app:1.2.3"),
  "        securityContext:",
  "          capabilities:",
  "            add:",
  j("              - ", "ALL"),
  ...fullResources,
]);
check("k8s capabilities: list ALL flagged", has(scanTextForK8sRisks({ path: "deploy.yaml", content: capList }), "capabilities-all"));

const capNamed = kManifest("Deployment", [], [
  "      containers:",
  "      - name: app",
  j("        image", ": app:1.2.3"),
  "        securityContext:",
  "          capabilities:",
  j("            add", ": [NET_BIND_SERVICE]"),
  ...fullResources,
]);
check("k8s capabilities: single named capability is clean", scanTextForK8sRisks({ path: "deploy.yaml", content: capNamed }).length === 0);

const configMap = [j("api", "Version: v1"), j("kind", ": ConfigMap"), "metadata:", "  name: app", "data:", "  key: value", ""].join("\n");
check("k8s: non-workload YAML returns nothing", scanTextForK8sRisks({ path: "config.yaml", content: configMap }).length === 0);
check("k8s: non-YAML file returns nothing", scanTextForK8sRisks({ path: "deploy.txt", content: privManifest }).length === 0);

// ---------------------------------------------------------------------------
// 3. Kubesec extras (Phase 22 integration): automountServiceAccountToken,
// seccomp, AppArmor, RBAC. Only the explicit form is flagged; a pod
// that never sets automountServiceAccountToken, or a container that
// adds one named capability without dropping ALL, is clean by design.
// ---------------------------------------------------------------------------

const automountFindings = scanTextForK8sRisks({
  path: "deploy.yaml",
  content: kManifest("Deployment", [j("    automountServiceAccountToken", ": true")], cleanContainer()),
});
check(
  "k8s automount: token mounted flagged",
  has(automountFindings, "automount-service-account-token") && byId(automountFindings, "automount-service-account-token")?.severity === "medium",
  automountFindings.map((f) => f.id).join("; "),
);
check(
  "k8s automount: token not mounted is clean",
  scanTextForK8sRisks({
    path: "deploy.yaml",
    content: kManifest("Deployment", [j("    automountServiceAccountToken", ": false")], cleanContainer()),
  }).length === 0,
);
check(
  "k8s automount: field absent is clean",
  scanTextForK8sRisks({ path: "deploy.yaml", content: cleanManifest }).length === 0,
);

const seccompFindings = scanTextForK8sRisks({
  path: "deploy.yaml",
  content: kManifest(
    "Deployment",
    [],
    containerWithCtx([j("          seccompProfile", ":"), j("            type", ": Unconfined")]),
  ),
});
check(
  "k8s seccomp: Unconfined flagged",
  has(seccompFindings, "seccomp-unconfined") && byId(seccompFindings, "seccomp-unconfined")?.severity === "medium",
  seccompFindings.map((f) => f.id).join("; "),
);
check(
  "k8s seccomp: RuntimeDefault is clean",
  scanTextForK8sRisks({
    path: "deploy.yaml",
    content: kManifest(
      "Deployment",
      [],
      containerWithCtx([j("          seccompProfile", ":"), j("            type", ": RuntimeDefault")]),
    ),
  }).length === 0,
);

const apparmorManifest = [
  j("api", "Version: apps/v1"),
  j("kind", ": Deployment"),
  "metadata:",
  "  name: app",
  "  annotations:",
  j("    container.apparmor.security.beta.kubernetes.io/app", ": unconfined"),
  "spec:",
  "  template:",
  "    spec:",
  ...cleanContainer(),
].join("\n");
check("k8s apparmor: unconfined flagged", has(scanTextForK8sRisks({ path: "deploy.yaml", content: apparmorManifest }), "apparmor-unconfined"));
const apparmorClean = apparmorManifest.replace(": unconfined", ": localhost/my-profile");
check("k8s apparmor: named profile is clean", scanTextForK8sRisks({ path: "deploy.yaml", content: apparmorClean }).length === 0);

const rbacManifest = (kind: string, subjects: string[]): string =>
  [j("api", "Version: rbac.authorization.k8s.io/v1"), j("kind", ": ", kind), "metadata:", "  name: app", "subjects:", ...subjects].join("\n");
const rbacAnon = scanTextForK8sRisks({
  path: "rbac.yaml",
  content: rbacManifest("ClusterRoleBinding", ["- kind: User", j("  name: system:", "anonymous")]),
});
check(
  "k8s rbac: anonymous binding flagged",
  has(rbacAnon, "rbac-anonymous") && byId(rbacAnon, "rbac-anonymous")?.severity === "high",
  rbacAnon.map((f) => f.id).join("; "),
);
check(
  "k8s rbac: unauthenticated binding flagged",
  has(
    scanTextForK8sRisks({
      path: "rbac.yaml",
      content: rbacManifest("RoleBinding", ["- kind: Group", j("  name: system:", "unauthenticated")]),
    }),
    "rbac-anonymous",
  ),
);
check(
  "k8s rbac: named user is clean",
  scanTextForK8sRisks({
    path: "rbac.yaml",
    content: rbacManifest("ClusterRoleBinding", ["- kind: User", "  name: alice"]),
  }).length === 0,
);
check(
  "k8s rbac: authenticated group is clean",
  scanTextForK8sRisks({
    path: "rbac.yaml",
    content: rbacManifest("RoleBinding", ["- kind: Group", j("  name: system:", "authenticated")]),
  }).length === 0,
);

// ---------------------------------------------------------------------------
// 3. Phase 25: ELB listener old TLS policy (Terraform + CloudFormation)
// ---------------------------------------------------------------------------

function tfElb(policy: string): string {
  return [
    j('resource "aws_lb_listener" "https" {'),
    "  load_balancer_arn = aws_lb.default.arn",
    "  port = 443",
    '  protocol = "HTTPS"',
    j("  ssl_policy = ", '"', policy, '"'),
    "}",
  ].join("\n");
}

function cfnListener(policy: string): string {
  return [
    "AWSTemplateFormatVersion: 2010-09-09",
    "Resources:",
    "  Listener:",
    j("    Type: AWS::ElasticLoadBalancingV2::", "Listener"),
    "    Properties:",
    j("      SslPolicy: ", policy),
  ].join("\n");
}

function cfnListenerJson(policy: string): string {
  return [
    "{",
    '  "Resources": {',
    '    "Listener": {',
    j('      "Type": "AWS::ElasticLoadBalancingV2::', 'Listener",'),
    j('      "SslPolicy": "', policy, '"'),
    "    }",
    "  }",
    "}",
  ].join("\n");
}

const elbOld = scanTextForIacRisks({ path: "main.tf", content: tfElb("ELBSecurityPolicy-TLS-1-0-2015") });
check("elb: Terraform TLS 1.0 policy flagged", has(elbOld, "elb-old-tls-policy") && elbOld[0].severity === "medium", elbOld.map((f) => f.title).join("; "));
check("elb: Terraform TLS 1.1 policy flagged", has(scanTextForIacRisks({ path: "main.tf", content: tfElb("ELBSecurityPolicy-TLS-1-1-2017-01") }), "elb-old-tls-policy"));
check("elb: Terraform 2016-08 policy flagged", has(scanTextForIacRisks({ path: "main.tf", content: tfElb("ELBSecurityPolicy-2016-08") }), "elb-old-tls-policy"));
check("elb: Terraform FS 1.1 policy flagged", has(scanTextForIacRisks({ path: "main.tf", content: tfElb("ELBSecurityPolicy-FS-1-1-2019-09") }), "elb-old-tls-policy"));
check("elb: Terraform TLS 1.2 policy is clean", scanTextForIacRisks({ path: "main.tf", content: tfElb("ELBSecurityPolicy-TLS-1-2-2017-01") }).length === 0);
check("elb: Terraform TLS 1.3 policy is clean", scanTextForIacRisks({ path: "main.tf", content: tfElb("ELBSecurityPolicy-TLS13-1-2-2021-06") }).length === 0);
check(
  "elb: Terraform listener with no ssl_policy is clean",
  scanTextForIacRisks({
    path: "main.tf",
    content: [
      j('resource "aws_lb_listener" "https" {'),
      "  load_balancer_arn = aws_lb.default.arn",
      "  port = 443",
      '  protocol = "HTTPS"',
      "}",
    ].join("\n"),
  }).length === 0,
);
check(
  "elb: Terraform ssl_policy in a comment is clean",
  scanTextForIacRisks({ path: "main.tf", content: j("# ssl_policy = ", '"ELBSecurityPolicy-TLS-1-0-2015"') }).length === 0,
);
check("elb: CloudFormation YAML TLS 1.0 policy flagged", has(scanTextForIacRisks({ path: "template.yaml", content: cfnListener("ELBSecurityPolicy-TLS-1-0-2015") }), "elb-old-tls-policy"));
check("elb: CloudFormation JSON TLS 1.1 policy flagged", has(scanTextForIacRisks({ path: "template.json", content: cfnListenerJson("ELBSecurityPolicy-TLS-1-1-2017-01") }), "elb-old-tls-policy"));
check("elb: CloudFormation TLS 1.2 policy is clean", scanTextForIacRisks({ path: "template.yaml", content: cfnListener("ELBSecurityPolicy-TLS-1-2-2017-01") }).length === 0);
check(
  "elb: YAML with an SslPolicy line but no listener is clean",
  scanTextForIacRisks({ path: "other.yaml", content: j("SslPolicy: ", "ELBSecurityPolicy-TLS-1-0-2015") }).length === 0,
);

// ---------------------------------------------------------------------------
// Self-scan: this file must not trip any of the detectors it tests.
// The Terraform and Kubernetes checks run the file's own text through
// the scanners under a Terraform / manifest path, so a literal
// pattern sitting in a fixture would fail here.
// ---------------------------------------------------------------------------

const selfPath = fileURLToPath(import.meta.url);
const selfContent = readFileSync(selfPath, "utf8");
const selfIac = scanTextForIacRisks({ path: "main.tf", content: selfContent });
const selfK8s = scanTextForK8sRisks({ path: "deploy.yaml", content: selfContent });
const selfCodeRisks = scanTextForCodeRisks({ path: selfPath, content: selfContent });
const selfCiRisks = scanTextForCiRisks({ path: selfPath, content: selfContent });
check(
  "self-scan: this test file is clean",
  selfIac.length === 0 && selfK8s.length === 0 && selfCodeRisks.length === 0 && selfCiRisks.length === 0,
  [...selfIac, ...selfK8s, ...selfCodeRisks, ...selfCiRisks].map((f) => `${f.id} line ${f.line}`).join("; "),
);

check("self-scan: no em dash in this file", !selfContent.includes("\u2014"));
const copyFindings = [...s3PublicFindings, ...sgFindings, ...iamFindings, ...privFindings, ...capFindings];
check(
  "self-scan: no em dash in any finding copy",
  copyFindings.length > 0 && copyFindings.every((f) => !/\u2014/.test(f.title + f.detail + f.fix)),
  copyFindings.map((f) => f.title).join("; "),
);

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
