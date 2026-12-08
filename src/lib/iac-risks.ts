// IaC and Kubernetes risks (Phase 22, open-source tool integration).
// Text-pattern detectors in the shape of code-risks.ts and ci-risks.ts:
// scanTextForIacRisks covers Terraform/HCL, scanTextForK8sRisks covers
// Kubernetes YAML manifests. Each finding carries file, line, severity,
// a short fix, and the upstream check ID it mirrors (Checkov, tfsec,
// Kubeaudit, KICS) in its detail.
//
// NOTE: the "iac" and "k8s" categories are not in the PostureIssue
// category union in src/lib/types.ts yet, so tsc fails on those two
// strings until integration adds them. That is expected; the categories
// are used as written and the wiring is given in the workstream report.
//
// Severity scale (same as score.ts posture deductions: high 10,
// medium 5, low 2): public S3 and open security groups to sensitive
// ports are high; unencrypted S3 is medium; an IAM wildcard is high;
// an explicit encrypted = false opt-out is high; privileged and host
// namespace K8s settings are high; missing resource limits/requests
// are medium; an unpinned image is medium.

import type { PostureIssue, Severity } from "./types";
import { isK8sManifest, parseDockerImage } from "./infra";

type IacRuleId =
  | "s3-public-acl"
  | "s3-unencrypted"
  | "sg-open-ingress"
  | "iam-wildcard"
  | "ebs-rds-unencrypted"
  | "elb-old-tls-policy";

type K8sRuleId =
  | "privileged"
  | "host-namespace"
  | "run-as-root"
  | "allow-privilege-escalation"
  | "missing-limits"
  | "missing-requests"
  | "image-latest"
  | "host-path"
  | "capabilities-all"
  | "automount-service-account-token"
  | "seccomp-unconfined"
  | "apparmor-unconfined"
  | "rbac-anonymous";

function isTf(path: string): boolean {
  return /\.tf$/.test(path) || /\.hcl$/.test(path);
}

/** True when an ELB security policy still allows TLS 1.0 or 1.1:
 *  any policy whose name carries TLS-1-0 or TLS-1-1, the forward
 *  secrecy policies built on 1.0/1.1, or the 2016-08 policy (TLS
 *  1.0). TLS 1.2 and 1.3 policies are clean. */
function elbPolicyIsOld(policy: string): boolean {
  if (policy === "ELBSecurityPolicy-2016-08") return true;
  if (/TLS-1-[01]\b/.test(policy)) return true;
  if (/FS-1-[01]\b/.test(policy)) return true;
  return false;
}

/** True when the file is a CloudFormation template declaring an
 *  ELBv2 listener. Only such files are read for the listener TLS
 *  policy, so a policy string in unrelated YAML or JSON is never
 *  flagged. */
function isCfnListener(file: { path: string; content: string }): boolean {
  if (!/\.(ya?ml|json)$/i.test(file.path)) return false;
  return /AWS::ElasticLoadBalancingV2::Listener/.test(file.content);
}

function isYaml(path: string): boolean {
  return /\.ya?ml$/.test(path);
}

function slug(path: string): string {
  return path.replace(/[^A-Za-z0-9]/g, "-");
}

function isComment(line: string): boolean {
  const t = line.trim();
  return t.startsWith("#") || t.startsWith("//");
}

/** Count braces on one line. HCL strings holding braces inside the
 *  blocks this file reads are not expected; a stray brace in a string
 *  would shift a block end by a line, which only moves a finding's
 *  line number, never invents one. */
function braceDelta(line: string): number {
  let d = 0;
  for (const ch of line) {
    if (ch === "{") d++;
    else if (ch === "}") d--;
  }
  return d;
}

interface HclBlock {
  kind: "resource" | "data";
  type: string;
  label: string;
  /** 1-based line of the opening line. */
  startLine: number;
  /** 1-based line of the closing brace line. */
  endLine: number;
  /** Lines of the block, starting at the opening line. */
  lines: string[];
}

/** Find top level resource and data blocks of the given types.
 *  Nested blocks are not returned, only the outer block; callers
 *  that need a nested block (ingress, capabilities) scan inside. */
function hclBlocks(lines: string[], types: Set<string>): HclBlock[] {
  const out: HclBlock[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{/.exec(lines[i]);
    if (!m || !types.has(m[2])) continue;
    let depth = braceDelta(lines[i]);
    let end = i;
    for (let j = i + 1; j < lines.length && depth > 0; j++) {
      depth += braceDelta(lines[j]);
      end = j;
    }
    out.push({
      kind: m[1] as "resource" | "data",
      type: m[2],
      label: m[3],
      startLine: i + 1,
      endLine: end + 1,
      lines: lines.slice(i, end + 1),
    });
    i = end;
  }
  return out;
}

/** Nested brace blocks inside a block, e.g. ingress { ... } inside an
 *  aws_security_group resource. Returns start offset (0-based, relative
 *  to the block lines) and the block lines. */
function nestedBlocks(blockLines: string[], header: RegExp): { start: number; lines: string[] }[] {
  const out: { start: number; lines: string[] }[] = [];
  for (let i = 0; i < blockLines.length; i++) {
    if (!header.test(blockLines[i])) continue;
    let depth = braceDelta(blockLines[i]);
    let end = i;
    for (let j = i + 1; j < blockLines.length && depth > 0; j++) {
      depth += braceDelta(blockLines[j]);
      end = j;
    }
    out.push({ start: i, lines: blockLines.slice(i, end + 1) });
    i = end;
  }
  return out;
}

const SENSITIVE_PORTS = new Set([22, 3389, 5432, 3306, 6379, 27017]);

function portOf(lines: string[], name: "from_port" | "to_port"): number | null {
  for (const line of lines) {
    const m = new RegExp(`\\b${name}\\s*=\\s*(\\d+)`).exec(line);
    if (m) return parseInt(m[1], 10);
  }
  return null;
}

function protocolOf(lines: string[]): string | null {
  for (const line of lines) {
    const m = /\bprotocol\s*=\s*"([^"]*)"/.exec(line);
    if (m) return m[1];
  }
  return null;
}

/** True when the port range covers a sensitive port, or is all ports:
 *  protocol -1 / all, 0 to 65535, or 0 to 0 (the AWS all-traffic form).
 *  Limitation: a range that covers a sensitive port only because it is
 *  wide (for example 20 to 30, which covers 22) is flagged the same as
 *  an exact 22; the finding names the range so the reader can tell. */
function rangeIsOpen(from: number | null, to: number | null, protocol: string | null): string | null {
  if (protocol === "-1" || protocol === "all") return "all ports (protocol -1)";
  if (from === null || to === null) return null;
  if ((from === 0 && to === 65535) || (from === 0 && to === 0)) return "all ports";
  for (const p of SENSITIVE_PORTS) {
    if (from <= p && p <= to) return `port ${p}`;
  }
  return null;
}

function pushIac(
  findings: PostureIssue[],
  seen: Set<string>,
  file: { path: string },
  rule: IacRuleId,
  title: string,
  severity: Severity,
  detail: string,
  fix: string,
  lineNo: number,
): void {
  const key = `${rule}:${lineNo}`;
  if (seen.has(key)) return;
  seen.add(key);
  findings.push({
    id: `iac-${rule}-${slug(file.path)}-${lineNo}`,
    title,
    severity,
    detail,
    fix,
    category: "iac",
    file: file.path,
    line: lineNo,
  });
}

/** Scan one Terraform/HCL file. Returns no findings for non-Terraform
 *  files. One finding per rule per line, except the file level absence
 *  checks, which give one finding per bucket. */
export function scanTextForIacRisks(file: { path: string; content: string }): PostureIssue[] {
  const findings: PostureIssue[] = [];
  if (!file.content) return findings;
  // CloudFormation ELBv2 listener with an old TLS policy. This
  // branch runs before the Terraform guard because a template is
  // YAML or JSON, not HCL. Only files that declare a listener are
  // read.
  if (isCfnListener(file)) {
    const cfnSeen = new Set<string>();
    file.content.split("\n").forEach((line, idx) => {
      const t = line.trim();
      if (t.startsWith("#") || t.startsWith("//")) return;
      const m = /SslPolicy["']?\s*[:=]\s*["']?([A-Za-z0-9-]+)/.exec(line);
      if (!m) return;
      if (!elbPolicyIsOld(m[1])) return;
      pushIac(
        findings,
        cfnSeen,
        file,
        "elb-old-tls-policy",
        `Load balancer uses old TLS policy ${m[1]}`,
        "medium",
        `This listener sets SslPolicy to ${m[1]}, which still allows TLS 1.0 or 1.1, so clients can negotiate a TLS version with known attacks.`,
        "Set SslPolicy to a current policy such as ELBSecurityPolicy-TLS13-1-2-2021-06.",
        idx + 1,
      );
    });
  }
  if (!isTf(file.path)) return findings;
  const lines = file.content.split("\n");
  const seen = new Set<string>();

  const buckets = hclBlocks(lines, new Set(["aws_s3_bucket"]));
  const bucketAcls = hclBlocks(lines, new Set(["aws_s3_bucket_acl"]));

  // S3 public ACL. The acl line is checked inside the bucket block
  // and inside a separate aws_s3_bucket_acl block (modern Terraform
  // splits the ACL out of the bucket). Limitation: an ACL set by a
  // module, or by a policy document, is not seen here.
  const aclRe = /\bacl\s*=\s*"(public-read|public-read-write)"/;
  for (const block of [...buckets, ...bucketAcls]) {
    block.lines.forEach((line, idx) => {
      if (isComment(line)) return;
      const m = aclRe.exec(line);
      if (!m) return;
      pushIac(
        findings,
        seen,
        file,
        "s3-public-acl",
        "S3 bucket allows public read access",
        "high",
        `This bucket sets acl to "${m[1]}", so anyone on the internet can read its objects. Checkov CKV_AWS_20/21, tfsec AWS002.`,
        "Set the ACL to private and add an aws_s3_bucket_public_access_block that blocks public ACLs and public policies.",
        block.startLine + idx,
      );
    });
  }

  // S3 public access block, absence check. Limitation: this is file
  // scoped. A block defined in another .tf file in the same module
  // is not seen, so a bucket flagged here may already be protected
  // elsewhere; the detail says so.
  const hasPublicAccessBlock = /resource\s+"aws_s3_bucket_public_access_block"\s+"[^"]+"\s*\{/.test(file.content);
  if (!hasPublicAccessBlock) {
    for (const block of buckets) {
      pushIac(
        findings,
        seen,
        file,
        "s3-public-acl",
        "S3 bucket has no public access block",
        "high",
        `This bucket has no aws_s3_bucket_public_access_block in this file, so nothing stops a public ACL or public bucket policy from taking effect. Checkov CKV_AWS_20/21, tfsec AWS002. The block may live in another file in the same module; check there before treating this as open.`,
        "Add an aws_s3_bucket_public_access_block for this bucket with block_public_acls, block_public_policy, ignore_public_acls, and restrict_public_buckets all true.",
        block.startLine,
      );
    }
  }

  // S3 unencrypted, absence check. Limitation: same file scope as
  // above, and modern Terraform usually sets encryption in a separate
  // aws_s3_bucket_server_side_encryption_configuration resource, which
  // is why the check looks for the setting anywhere in the file, not
  // only inside the bucket block. A setting in another file is missed.
  const hasSse = /server_side_encryption_configuration/.test(file.content);
  if (!hasSse) {
    for (const block of buckets) {
      pushIac(
        findings,
        seen,
        file,
        "s3-unencrypted",
        "S3 bucket has no server-side encryption configured",
        "medium",
        `This bucket has no server_side_encryption_configuration in this file, so its objects are not explicitly encrypted at rest. Checkov CKV_AWS_19/53/54/55. The setting may live in another file in the same module; check there before treating this as unencrypted.`,
        "Add a server_side_encryption_configuration with an AES256 or KMS rule, or an aws_s3_bucket_server_side_encryption_configuration resource for this bucket.",
        block.startLine,
      );
    }
  }

  // Security group open ingress. Two shapes: ingress blocks inside
  // an aws_security_group resource, and standalone
  // aws_security_group_rule resources with type ingress. Egress rules
  // are never flagged. CIDR lines are checked for the open ranges and
  // the port range for sensitive ports or all ports; a rule with no
  // from_port/to_port is skipped because its ports cannot be told.
  // Limitation: CIDRs built from variables (for example a list
  // variable) are not resolved, so a variable holding 0.0.0.0/0 is missed.
  const sgGroups = hclBlocks(lines, new Set(["aws_security_group"]));
  const sgRules = hclBlocks(lines, new Set(["aws_security_group_rule"]));
  const checkSgLines = (blockLines: string[], blockStart: number, label: string) => {
    const from = portOf(blockLines, "from_port");
    const to = portOf(blockLines, "to_port");
    const protocol = protocolOf(blockLines);
    const open = rangeIsOpen(from, to, protocol);
    if (!open) return;
    const range = from !== null && to !== null ? `${from} to ${to}` : "unknown ports";
    blockLines.forEach((line, idx) => {
      if (isComment(line)) return;
      if (!/\bcidr_blocks\b|\bipv6_cidr_blocks\b/.test(line)) return;
      const cidr = line.includes("0.0.0.0/0") ? "0.0.0.0/0" : line.includes("::/0") ? "::/0" : null;
      if (!cidr) return;
      pushIac(
        findings,
        seen,
        file,
        "sg-open-ingress",
        `Security group allows ${open} from anywhere`,
        "high",
        `${label} opens ${open} (ports ${range}) to ${cidr}, so anyone on the internet can reach it. Checkov CKV_AWS_24/25/26, tfsec AWS017/018.`,
        "Restrict the CIDR to the networks that need access, or remove the rule if nothing outside the VPC needs it.",
        blockStart + idx,
      );
    });
  };
  for (const group of sgGroups) {
    for (const ingress of nestedBlocks(group.lines, /^\s*ingress\s*\{/)) {
      checkSgLines(ingress.lines, group.startLine + ingress.start, `Security group ${group.label}`);
    }
  }
  for (const rule of sgRules) {
    const type = /\btype\s*=\s*"([^"]*)"/.exec(rule.lines.join("\n"))?.[1];
    if (type !== "ingress") continue;
    checkSgLines(rule.lines, rule.startLine, `Security group rule ${rule.label}`);
  }

  // IAM wildcard Action or Resource. Checked inside IAM policy
  // resources and aws_iam_policy_document data blocks. Only an exact
  // "*" counts: "s3:*" or an ARN ending in /* is scoped and clean.
  // Limitation: policies built by a module, loaded from a JSON file,
  // or assembled with jsonencode outside these blocks are not seen.
  const iamBlocks = hclBlocks(
    lines,
    new Set(["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy", "aws_iam_policy_document"]),
  );
  for (const block of iamBlocks) {
    block.lines.forEach((line, idx) => {
      if (isComment(line)) return;
      const key = /^\s*"?(Action|Resource)"?\s*[:=]/.exec(line);
      if (!key) return;
      if (!/"\*"/.test(line)) return;
      pushIac(
        findings,
        seen,
        file,
        "iam-wildcard",
        `IAM policy uses a wildcard ${key[1]}`,
        "high",
        `This policy sets ${key[1]} to "*", so it grants every action or every resource instead of the ones it needs. Checkov CKV_AWS_40/41/42.`,
        "Replace the wildcard with the exact actions and resource ARNs the workload needs.",
        block.startLine + idx,
      );
    });
  }

  // Unencrypted EBS/RDS. Only an explicit encrypted = false (EBS) or
  // storage_encrypted = false (RDS) inside the matching resource
  // counts; a missing setting is not flagged here because AWS defaults
  // and account level settings can cover it, and flagging the absence
  // would be noisy. Limitation: encryption set through a module or a
  // launch template is not seen.
  const storageBlocks = hclBlocks(lines, new Set(["aws_ebs_volume", "aws_db_instance", "aws_db_cluster", "aws_rds_cluster"]));
  const encRe = /\b(encrypted|storage_encrypted)\s*=\s*false\b/;
  for (const block of storageBlocks) {
    block.lines.forEach((line, idx) => {
      if (isComment(line)) return;
      const m = encRe.exec(line);
      if (!m) return;
      pushIac(
        findings,
        seen,
        file,
        "ebs-rds-unencrypted",
        `${block.type} is explicitly unencrypted`,
        "high",
        `This ${block.type} sets ${m[1]} = false, so its data is stored unencrypted at rest. Checkov EBS/RDS encryption checks.`,
        "Remove the false setting or set it to true, and use a KMS key for the encryption.",
        block.startLine + idx,
      );
    });
  }

  // ELB listener with an old TLS policy. Only an explicit ssl_policy
  // line counts; a listener with no ssl_policy uses the AWS default
  // (TLS 1.2), so its absence is clean. Limitation: a policy set
  // through a variable or a module is not resolved.
  const elbPolicyRe = /\bssl_policy\s*=\s*"([^"]+)"/;
  lines.forEach((line, idx) => {
    if (isComment(line)) return;
    const m = elbPolicyRe.exec(line);
    if (!m) return;
    if (!elbPolicyIsOld(m[1])) return;
    pushIac(
      findings,
      seen,
      file,
      "elb-old-tls-policy",
      `Load balancer uses old TLS policy ${m[1]}`,
      "medium",
      `This listener sets ssl_policy to ${m[1]}, which still allows TLS 1.0 or 1.1, so clients can negotiate a TLS version with known attacks.`,
      "Set ssl_policy to a current policy such as ELBSecurityPolicy-TLS13-1-2-2021-06.",
      idx + 1,
    );
  });

  return findings;
}

function pushK8s(
  findings: PostureIssue[],
  seen: Set<string>,
  file: { path: string },
  rule: K8sRuleId,
  title: string,
  severity: Severity,
  detail: string,
  fix: string,
  lineNo: number,
): void {
  const key = `${rule}:${lineNo}`;
  if (seen.has(key)) return;
  seen.add(key);
  findings.push({
    id: `k8s-${rule}-${slug(file.path)}-${lineNo}`,
    title,
    severity,
    detail,
    fix,
    category: "k8s",
    file: file.path,
    line: lineNo,
  });
}

interface K8sContainer {
  /** 1-based line of the "- name:" (or "- image:") line. */
  startLine: number;
  /** 0-based index into the file lines where the block ends (exclusive). */
  endIdx: number;
  lines: string[];
}

/** Container blocks under a top level "containers:" key. A container
 *  starts at a "- name:" or "- image:" item and runs until the next
 *  line at or above the item indent. initContainers are not covered:
 *  they run once and usually need the same checks, but this pass
 *  stays with the long lived containers. Limitation: a container
 *  written as a single line mapping, or with its name on a later
 *  line, is missed. */
function k8sContainers(lines: string[]): K8sContainer[] {
  const out: K8sContainer[] = [];
  let containersIndent: number | null = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*(#.*)?$/.test(line)) continue;
    const indent = line.match(/^ */)?.[0].length ?? 0;
    if (containersIndent !== null && indent <= containersIndent && !/^\s*-\s/.test(line)) containersIndent = null;
    if (/^\s*containers\s*:\s*$/.test(line)) {
      containersIndent = indent;
      continue;
    }
    if (containersIndent === null) continue;
    const item = /^(\s*)-\s+(name|image)\s*:/.exec(line);
    if (!item) continue;
    const dashIndent = item[1].length;
    let end = i + 1;
    while (end < lines.length) {
      const next = lines[end];
      if (/^\s*(#.*)?$/.test(next)) {
        end++;
        continue;
      }
      const nextIndent = next.match(/^ */)?.[0].length ?? 0;
      if (nextIndent <= dashIndent) break;
      end++;
    }
    out.push({ startLine: i + 1, endIdx: end, lines: lines.slice(i, end) });
    i = end - 1;
  }
  return out;
}

/** RBAC manifests: Role, ClusterRole, RoleBinding, ClusterRoleBinding.
 *  Not workloads, so isK8sManifest does not accept them; the RBAC
 *  check runs in its own branch of scanTextForK8sRisks. */
const K8S_RBAC_KINDS = new Set(["Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"]);

function isK8sRbacManifest(content: string): boolean {
  if (!/^\s*apiVersion:\s*\S+/m.test(content)) return false;
  const kind = /^\s*kind:\s*([A-Za-z]+)\s*$/m.exec(content)?.[1];
  return !!kind && K8S_RBAC_KINDS.has(kind);
}

/** Scan one Kubernetes YAML manifest. Returns no findings for files
 *  that are not a recognised workload manifest (Deployment,
 *  StatefulSet, DaemonSet, Job, CronJob, Pod). One finding per rule
 *  per line, except the resource limit/request checks, which give one
 *  finding per container. */
export function scanTextForK8sRisks(file: { path: string; content: string }): PostureIssue[] {
  const findings: PostureIssue[] = [];
  if (!file.content) return findings;
  if (!isYaml(file.path)) return findings;
  // RBAC manifests are Kubernetes manifests too, but not workloads,
  // so they get their own branch: the only RBAC check is a binding
  // that grants access to the anonymous user. Kubesec RBAC.
  if (isK8sRbacManifest(file.content)) {
    const rbacLines = file.content.split("\n");
    const rbacSeen = new Set<string>();
    rbacLines.forEach((line, idx) => {
      if (/^\s*#/.test(line)) return;
      if (/^\s*name\s*:\s*system:(anonymous|unauthenticated)\b/.test(line) || /^\s*-\s*system:(anonymous|unauthenticated)\b/.test(line)) {
        pushK8s(findings, rbacSeen, file, "rbac-anonymous", "Kubernetes RBAC grants access to the anonymous user", "high", "This binding grants access to system:anonymous (or system:unauthenticated), so anyone without credentials can use the granted permissions. Kubesec RBAC.", "Remove system:anonymous from the binding and grant access only to named users, groups, or service accounts.", idx + 1);
      }
    });
    return findings;
  }
  if (!isK8sManifest(file.content)) return findings;
  const lines = file.content.split("\n");
  const seen = new Set<string>();
  // A seccompProfile type of Unconfined is only meaningful when the
  // file actually sets a seccomp profile; the line check below is
  // gated on this so a stray "type: Unconfined" elsewhere cannot fire.
  const hasSeccomp = /seccompProfile\s*:/.test(file.content);

  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (/^\s*#/.test(line)) return;
    if (/^\s*privileged\s*:\s*true\s*(#.*)?$/.test(line)) {
      pushK8s(findings, seen, file, "privileged", "Kubernetes container runs privileged", "high", "This container sets privileged: true, giving it full access to the host, effectively root on the node. Kubeaudit privileged, KICS.", "Remove privileged: true and grant only the specific Linux capabilities the container needs.", lineNo);
      return;
    }
    const hostNs = /^\s*(hostNetwork|hostPID|hostIPC)\s*:\s*true\s*(#.*)?$/.exec(line);
    if (hostNs) {
      const nsLabel = hostNs[1] === "hostNetwork" ? "network" : hostNs[1] === "hostPID" ? "PID" : "IPC";
      const nsTitle = hostNs[1] === "hostNetwork" ? "Kubernetes pod uses the host network" : `Kubernetes pod uses the host ${nsLabel} namespace`;
      pushK8s(findings, seen, file, "host-namespace", nsTitle, "high", `This pod sets ${hostNs[1]}: true, so it shares the host ${hostNs[1] === "hostNetwork" ? "network" : hostNs[1] === "hostPID" ? "process" : "IPC"} namespace and can see host activity. Kubeaudit host namespaces, KICS.`, `Remove ${hostNs[1]}: true and expose the pod through a Service instead.`, lineNo);
      return;
    }
    if (/^\s*runAsNonRoot\s*:\s*false\s*(#.*)?$/.test(line)) {
      pushK8s(findings, seen, file, "run-as-root", "Kubernetes container allows running as root", "medium", "This container sets runAsNonRoot: false, so it is allowed to run as root. Kubeaudit runAsNonRoot, KICS.", "Set runAsNonRoot: true and runAsUser to a non-zero UID.", lineNo);
      return;
    }
    if (/^\s*runAsUser\s*:\s*0\s*(#.*)?$/.test(line)) {
      pushK8s(findings, seen, file, "run-as-root", "Kubernetes container runs as root (UID 0)", "medium", "This container sets runAsUser: 0, so it runs as root. Kubeaudit runAsNonRoot, KICS.", "Set runAsUser to a non-zero UID, for example runAsUser: 1000, and make sure the image supports running as that user.", lineNo);
      return;
    }
    if (/^\s*allowPrivilegeEscalation\s*:\s*true\s*(#.*)?$/.test(line)) {
      pushK8s(findings, seen, file, "allow-privilege-escalation", "Kubernetes container allows privilege escalation", "high", "This container sets allowPrivilegeEscalation: true, so a process in it can gain more privileges than the container started with. Kubeaudit allowPrivilegeEscalation, KICS.", "Set allowPrivilegeEscalation: false.", lineNo);
      return;
    }
    // Kubesec extras (Phase 22). Only the explicit form is flagged:
    // a pod that never sets automountServiceAccountToken also mounts
    // the token by default, but flagging that absence would fire on
    // nearly every manifest, and a container that adds one named
    // capability without dropping ALL is a common legitimate pattern,
    // so the capDropAll absence check is deliberately not ported; the
    // dangerous capability case (add ALL) is already covered above.
    if (/^\s*automountServiceAccountToken\s*:\s*true\s*(#.*)?$/.test(line)) {
      pushK8s(findings, seen, file, "automount-service-account-token", "Kubernetes pod mounts the service account token", "medium", "This pod sets automountServiceAccountToken: true, so every container gets a service account token and can call the Kubernetes API. Kubesec automountServiceAccountToken.", "Set automountServiceAccountToken: false unless the pod needs to call the Kubernetes API.", lineNo);
      return;
    }
    if (hasSeccomp && /^\s*type\s*:\s*Unconfined\s*(#.*)?$/.test(line)) {
      pushK8s(findings, seen, file, "seccomp-unconfined", "Kubernetes seccomp profile is explicitly disabled", "medium", "This manifest sets a seccomp profile type of Unconfined, so the container runs with no syscall filtering. Kubesec seccomp.", "Set the seccomp profile type to RuntimeDefault or a named profile.", lineNo);
      return;
    }
    if (/apparmor/i.test(line) && /unconfined/i.test(line)) {
      pushK8s(findings, seen, file, "apparmor-unconfined", "Kubernetes AppArmor profile is explicitly unconfined", "medium", "This manifest sets an AppArmor profile of unconfined, so the container runs with no mandatory access control profile. Kubesec AppArmor.", "Set an AppArmor profile for the container instead of unconfined.", lineNo);
      return;
    }
    if (/^\s*hostPath\s*:/.test(line)) {
      pushK8s(findings, seen, file, "host-path", "Kubernetes pod mounts a hostPath volume", "high", "This pod mounts a hostPath volume, so a container can read or write files on the host node. Kubeaudit hostPath, KICS.", "Mount a PersistentVolume or an emptyDir instead of hostPath. If host access is truly needed, mount one read-only path and nothing else.", lineNo);
      return;
    }
    const image = /^\s*image\s*:\s*["']?([^\s"'#]+)["']?/.exec(line);
    if (image) {
      const parsed = parseDockerImage(image[1]);
      if (parsed && parsed.unpinned) {
        pushK8s(findings, seen, file, "image-latest", "Kubernetes container image is not pinned to a version", "medium", `This container runs image ${image[1]} with no pinned version (tag "latest" or no tag), so a redeploy can silently pull a different image. Kubeaudit image tag, KICS.`, "Pin the image to a specific versioned tag or a digest, for example image: myapp:1.2.3.", lineNo);
      }
      return;
    }
  });

  // Resource limits and requests, one finding per container per
  // missing half. A "limits:" or "requests:" key anywhere inside the
  // container block counts, so a container that sets them under a
  // nested key is treated as covered; that is the narrow side of the
  // check. A container with limits but no requests still gets a
  // requests finding, and vice versa.
  for (const container of k8sContainers(lines)) {
    const hasLimits = container.lines.some((l) => /^\s*limits\s*:/.test(l));
    const hasRequests = container.lines.some((l) => /^\s*requests\s*:/.test(l));
    if (!hasLimits) {
      pushK8s(findings, seen, file, "missing-limits", "Kubernetes container has no resource limits", "medium", "This container sets no resource limits, so it can use all the CPU and memory on the node and starve its neighbours. Kubeaudit resource limits, KICS.", "Add resources.limits for cpu and memory to this container.", container.startLine);
    }
    if (!hasRequests) {
      pushK8s(findings, seen, file, "missing-requests", "Kubernetes container has no resource requests", "medium", "This container sets no resource requests, so the scheduler cannot place it on a node with room for it. Kubeaudit resource limits, KICS.", "Add resources.requests for cpu and memory to this container.", container.startLine);
    }
  }

  // Capabilities adding ALL. A capabilities block is found by its
  // "capabilities:" key, then an "add:" key inside it, with ALL either
  // inline ([ALL]) or as a list item (- ALL). Only ALL is flagged;
  // a single named capability is not. Limitation: an "add:" list
  // written on one line without brackets, or capabilities set through
  // a variable, is missed.
  for (let i = 0; i < lines.length; i++) {
    const cap = /^(\s*)capabilities\s*:\s*$/.exec(lines[i]);
    if (!cap) continue;
    const capIndent = cap[1].length;
    for (let j = i + 1; j < lines.length; j++) {
      const line = lines[j];
      if (/^\s*(#.*)?$/.test(line)) continue;
      const indent = line.match(/^ */)?.[0].length ?? 0;
      if (indent <= capIndent) break;
      const add = /^(\s*)add\s*:\s*(.*)$/.exec(line);
      if (!add) continue;
      const addIndent = add[1].length;
      const badInline = /\bALL\b/.test(add[2]);
      let badItem = false;
      let badLine = j + 1;
      if (!badInline) {
        for (let k = j + 1; k < lines.length; k++) {
          const item = lines[k];
          if (/^\s*(#.*)?$/.test(item)) continue;
          const itemIndent = item.match(/^ */)?.[0].length ?? 0;
          if (itemIndent <= addIndent) break;
          const m = /^(\s*)-\s*(\S+)/.exec(item);
          if (m && m[2].replace(/[\[\]"',]/g, "") === "ALL") {
            badItem = true;
            badLine = k + 1;
          }
        }
      }
      if (badInline || badItem) {
        pushK8s(findings, seen, file, "capabilities-all", "Kubernetes container adds ALL Linux capabilities", "high", "This container adds ALL Linux capabilities, giving it broad powers over the host, close to privileged. Kubeaudit capabilities, KICS.", "Remove ALL from the capabilities add list and grant only the specific capability the container needs.", badInline ? j + 1 : badLine);
      }
      break;
    }
  }

  return findings;
}
