// Secret detectors. Each detector is a regex + human-readable metadata.
// The scanner never returns, logs, or renders a raw match - only
// redactSecret(match) (see redact.ts). No detector ever calls the service
// the credential belongs to (no live validation).

import { redactSecret } from "./redact";
import type { SecretFinding, Severity } from "./types";

export interface Detector {
  id: string;
  title: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  pattern: RegExp;
  fix: string;
  plainEnglish: string;
  /** Literal substrings every match must contain. If set and NONE of
   *  them occurs in the file, the detector cannot match and is skipped
   *  without running its regex - a cheap `includes` (native memmem)
   *  instead of a full regex pass. This is what makes scanning a
   *  97k-file repo affordable: most files contain none of these
   *  literals at all. Each literal is a NECESSARY condition of the
   *  pattern above it - verified by inspection, never a heuristic. */
  prefilter?: string[];
}

export const DETECTORS: Detector[] = [
  {
    id: "discord-webhook",
    title: "Discord webhook URL",
    severity: "critical",
    confidence: "high",
    // Widened Phase 22b to leakferret's discord_webhook shape: the
    // ptb. and canary. subdomains are real Discord webhook hosts.
    pattern: /https:\/\/(?:ptb\.|canary\.)?(?:discord\.com|discordapp\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/g,
    prefilter: ["discord.com/api/webhooks", "discordapp.com/api/webhooks"],
    fix: "Delete this webhook in Discord Server Settings > Integrations, create a fresh one, and store it as a secret - never commit it. The URL in git history still works until the webhook is deleted.",
    plainEnglish: "Anyone with this link can post messages to your Discord server with no login. This is the exact leak that hit a repo in November 2026.",
  },
  {
    id: "slack-webhook",
    title: "Slack webhook URL",
    severity: "critical",
    confidence: "high",
    pattern: /https:\/\/hooks\.slack\.com\/(?:services|triggers)\/[A-Za-z0-9/_-]{20,}/g,
    prefilter: ["hooks.slack.com/"],
    fix: "Revoke this webhook in Slack, create a fresh one, and store it as a secret - never commit it.",
    plainEnglish: "Anyone with this link can post messages into your Slack workspace with no login.",
  },
  {
    id: "slack-token",
    title: "Slack API token",
    severity: "critical",
    confidence: "high",
    pattern: /xox[baprse]-[A-Za-z0-9-]{10,}/g,
    prefilter: ["xox"],
    fix: "Revoke this token in Slack and issue a new one stored as a secret.",
    plainEnglish: "This token can act in Slack as the app or user it belongs to.",
  },
  {
    id: "gitlab-token",
    title: "GitLab personal access token",
    severity: "critical",
    confidence: "high",
    pattern: /\bglpat-[A-Za-z0-9_-]{20}\b/g,
    prefilter: ["glpat-"],
    fix: "Revoke this token at gitlab.com (Preferences > Access Tokens) and create a new one with only the scopes it needs, stored as a secret.",
    plainEnglish: "This token can act on GitLab as the account that created it, including reading and writing repos.",
  },
  {
    id: "anthropic-api-key",
    title: "Anthropic API key",
    severity: "critical",
    confidence: "high",
    // Widened Phase 22b to leakferret's anthropic_key shape: the
    // api03 form keeps its 20-char floor, and any other sk-ant- key
    // needs 40 chars, which is leakferret's bar.
    pattern: /\bsk-ant-(?:api03-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{40,})\b/g,
    prefilter: ["sk-ant-"],
    fix: "Revoke this key in the Anthropic console and create a new one stored as a server-side secret.",
    plainEnglish: "This key can spend money on your Anthropic account and call its models as you.",
  },
  {
    id: "google-api-key",
    title: "Google API key",
    severity: "critical",
    confidence: "high",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    prefilter: ["AIza"],
    fix: "Restrict or delete this key in Google Cloud Console (APIs & Services > Credentials) and store the replacement as a server-side secret.",
    plainEnglish: "This key can call Google APIs as your project, and can run up billing if it is unrestricted.",
  },
  {
    id: "npm-token",
    title: "npm access token",
    severity: "critical",
    confidence: "high",
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
    prefilter: ["npm_"],
    fix: "Revoke this token at npmjs.com (Access Tokens) and create a new granular token stored as a secret - never commit it.",
    plainEnglish: "This token can publish packages to npm as the account that created it.",
  },
  {
    id: "pypi-token",
    title: "PyPI API token",
    severity: "critical",
    confidence: "high",
    // Tightened 2026-12-06: real PyPI tokens always carry the macaroon
    // header (pypi-AgEIcHlwaS5vcmc, TestPyPI AgENdGVzdC5weXBpLm9yZw)
    // plus 50 or more base64url chars. The loose pypi- plus 20 form
    // matched a URL slug (the phylum reference URL in the pwned
    // campaign data) and flagged it as a genuine leak.
    pattern: /\bpypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,}\b/g,
    prefilter: ["pypi-"],
    fix: "Revoke this token at pypi.org (Account settings > API tokens) and create a new project-scoped token stored as a secret.",
    plainEnglish: "This token can upload packages to PyPI as the account that created it.",
  },
  {
    id: "sendgrid-api-key",
    title: "SendGrid API key",
    severity: "critical",
    confidence: "high",
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    prefilter: ["SG."],
    fix: "Delete this key in the SendGrid dashboard (Settings > API Keys) and create a new one with only the permissions it needs, stored as a secret.",
    plainEnglish: "This key can send email through your SendGrid account, including as your domain.",
  },
  {
    id: "telegram-bot-token",
    title: "Telegram bot token",
    severity: "high",
    confidence: "high",
    pattern: /\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b/g,
    fix: "Revoke this token with @BotFather (/revoke) and store the new one as a secret - never commit it.",
    plainEnglish: "This token lets anyone control your Telegram bot and read the messages sent to it.",
  },
  {
    id: "huggingface-token",
    title: "Hugging Face access token",
    severity: "critical",
    confidence: "high",
    pattern: /\bhf_[A-Za-z0-9]{34}\b/g,
    prefilter: ["hf_"],
    fix: "Revoke this token at huggingface.co (Settings > Access Tokens) and create a new fine-grained token stored as a secret.",
    plainEnglish: "This token can act on Hugging Face as the account that created it, including reading private models and datasets.",
  },
  // ----- Phase 22b: leakferret provider shapes -----
  // Ported from leakferret's pattern registry (MIT engine,
  // crates/leakferret-core/src/patterns/registry.rs, master
  // 41b00602, read 2026-12-06). Each shape was proven uncovered by
  // the leakferret fixture catalog before it was added: a bare
  // provider-prefixed value flagged nothing, because the generic
  // fallbacks need a secret-ish label the bare value has none of.
  // Stripe publishable keys are deliberately NOT here: pk_live_ /
  // pk_test_ are public by design, and flagging them would be a
  // false positive.
  {
    id: "twilio-api-key",
    title: "Twilio API key SID",
    severity: "high",
    confidence: "high",
    pattern: /\bSK[a-f0-9]{32}\b/g,
    fix: "Revoke this key in the Twilio console and issue a new one stored as a secret.",
    plainEnglish: "This key can use your Twilio account to send messages and make calls.",
  },
  {
    id: "mailgun-api-key",
    title: "Mailgun API key",
    severity: "medium",
    confidence: "high",
    pattern: /\bkey-[a-f0-9]{32}\b/g,
    prefilter: ["key-"],
    fix: "Revoke this key in the Mailgun dashboard and create a new one stored as a secret.",
    plainEnglish: "This key can send email through your Mailgun account.",
  },
  {
    id: "heroku-api-key",
    title: "Heroku API key",
    severity: "high",
    confidence: "high",
    pattern: /\bHRKU-[A-Za-z0-9_-]{36,}\b/g,
    prefilter: ["HRKU-"],
    fix: "Revoke this key in the Heroku dashboard and create a new one stored as a secret.",
    plainEnglish: "This key can manage your Heroku apps and account.",
  },
  {
    id: "digitalocean-token",
    title: "DigitalOcean personal access token",
    severity: "high",
    confidence: "high",
    pattern: /\bdop_v1_[a-f0-9]{64}\b/g,
    prefilter: ["dop_v1_"],
    fix: "Revoke this token in DigitalOcean (API settings) and create a new one stored as a secret.",
    plainEnglish: "This token can manage your DigitalOcean account, including droplets and billing.",
  },
  {
    id: "aws-session-token",
    title: "AWS session token",
    severity: "high",
    confidence: "high",
    pattern: /\baws[_-]?session[_-]?token\s*[:=]\s*['"]?[A-Za-z0-9/+=]{100,}['"]?\b/gi,
    prefilter: ["aws_session_token", "aws-session-token", "AWS_SESSION_TOKEN", "AWS-SESSION-TOKEN"],
    fix: "This session token expires on its own, but the credentials that issued it may still be live: rotate the underlying key and store it in a secrets manager.",
    plainEnglish: "This is a temporary AWS credential. It expires, but it proves a live key pair exists somewhere.",
  },
  {
    id: "datadog-api-key",
    title: "Datadog API key",
    severity: "high",
    confidence: "high",
    // The label is part of the shape: a bare 32-hex value would
    // collide with every md5, so leakferret anchors on dd/datadog.
    pattern: /\b(?:dd|datadog)[_-]?api[_-]?key\s*[:=]\s*['"]?[a-f0-9]{32}['"]?/gi,
    prefilter: ["datadog", "Datadog", "DATADOG", "dd_api_key", "dd-api-key", "DD_API_KEY", "DD-API-KEY"],
    fix: "Revoke this key in Datadog (Organization Settings > API Keys) and create a new one stored as a secret.",
    plainEnglish: "This key can send data to your Datadog account and read its configuration.",
  },
  {
    id: "gcp-service-account",
    title: "GCP service account key",
    severity: "critical",
    confidence: "high",
    pattern: /"type"\s*:\s*"service_account"[^}]*"private_key_id"\s*:\s*"[a-f0-9]{40}"/g,
    prefilter: ["service_account"],
    fix: "Delete this service account key in Google Cloud Console (IAM > Service Accounts) and create a new one stored in a secrets manager, never in code.",
    plainEnglish: "This is a Google Cloud service account key. Anyone with it can act as that service account.",
  },
  {
    id: "azure-storage",
    title: "Azure Storage connection string",
    severity: "critical",
    confidence: "high",
    pattern: /DefaultEndpointsProtocol=https;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+/=]{88};/g,
    prefilter: ["DefaultEndpointsProtocol"],
    fix: "Regenerate the storage account keys in the Azure portal and move the connection string into a secrets manager.",
    plainEnglish: "This connection string gives full access to an Azure Storage account.",
  },
  {
    id: "groq-api-key",
    title: "Groq API key",
    severity: "high",
    confidence: "high",
    pattern: /\bgsk_[A-Za-z0-9]{52}\b/g,
    prefilter: ["gsk_"],
    fix: "Revoke this key in the Groq console and create a new one stored as a secret.",
    plainEnglish: "This key can spend money on your Groq account and call its models as you.",
  },
  {
    id: "perplexity-api-key",
    title: "Perplexity API key",
    severity: "high",
    confidence: "high",
    pattern: /\bpplx-[A-Za-z0-9]{40,}\b/g,
    prefilter: ["pplx-"],
    fix: "Revoke this key in the Perplexity dashboard and create a new one stored as a secret.",
    plainEnglish: "This key can spend money on your Perplexity account and call its models as you.",
  },
  {
    id: "replicate-token",
    title: "Replicate API token",
    severity: "high",
    confidence: "high",
    pattern: /\br8_[A-Za-z0-9]{37,}\b/g,
    prefilter: ["r8_"],
    fix: "Revoke this token in the Replicate dashboard and create a new one stored as a secret.",
    plainEnglish: "This token can run models and spend money on your Replicate account.",
  },
  {
    id: "gitlab-runner-token",
    title: "GitLab runner authentication token",
    severity: "high",
    confidence: "high",
    pattern: /\bglrt-[A-Za-z0-9_-]{20}\b/g,
    prefilter: ["glrt-"],
    fix: "Reset this runner token in GitLab (Settings > CI/CD > Runners) and store the new one as a secret.",
    plainEnglish: "This token lets a machine register as a GitLab runner and run your CI jobs.",
  },
  {
    id: "google-oauth-secret",
    title: "Google OAuth client secret",
    severity: "high",
    confidence: "high",
    pattern: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g,
    prefilter: ["GOCSPX-"],
    fix: "Reset this client secret in Google Cloud Console (APIs & Services > Credentials) and store the new one as a server-side secret.",
    plainEnglish: "This secret is half of a Google OAuth client. Paired with its client ID it can complete logins as your app.",
  },
  {
    id: "atlassian-token",
    title: "Atlassian API token",
    severity: "high",
    confidence: "high",
    pattern: /\bATATT3[A-Za-z0-9_=.-]{180,}\b/g,
    prefilter: ["ATATT3"],
    fix: "Revoke this token at id.atlassian.com (Security > API tokens) and create a new one stored as a secret.",
    plainEnglish: "This token can act on Atlassian as the account that created it, including Jira and Confluence.",
  },
  {
    id: "figma-token",
    title: "Figma personal access token",
    severity: "high",
    confidence: "high",
    pattern: /\bfigd_[A-Za-z0-9_-]{40,}\b/g,
    prefilter: ["figd_"],
    fix: "Revoke this token in Figma (Settings > Security) and create a new one stored as a secret.",
    plainEnglish: "This token can read and write your Figma files as the account that created it.",
  },
  {
    id: "rubygems-api-key",
    title: "RubyGems API key",
    severity: "high",
    confidence: "high",
    pattern: /\brubygems_[a-f0-9]{48}\b/g,
    prefilter: ["rubygems_"],
    fix: "Revoke this key at rubygems.org (API Keys) and create a new one stored as a secret.",
    plainEnglish: "This key can publish gems to RubyGems as the account that created it.",
  },
  {
    id: "shopify-token",
    title: "Shopify access token",
    severity: "critical",
    confidence: "high",
    pattern: /\bshp(?:at|ss|pa|ca)_[a-fA-F0-9]{32}\b/g,
    prefilter: ["shpat_", "shpss_", "shppa_", "shpca_"],
    fix: "Revoke this token in Shopify (Settings > Apps) and create a new one stored as a server-side secret.",
    plainEnglish: "This token can read and write your Shopify store as the app it belongs to.",
  },
  {
    id: "square-token",
    title: "Square access token",
    severity: "critical",
    confidence: "high",
    pattern: /\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}\b/g,
    prefilter: ["sq0atp-", "sq0csp-"],
    fix: "Revoke this token in the Square Developer Dashboard and create a new one stored as a server-side secret.",
    plainEnglish: "This token can move money through your Square account.",
  },
  {
    id: "square-access-token",
    title: "Square access token (EAAA form)",
    severity: "critical",
    confidence: "high",
    // EAAA also prefixes Meta tokens, so the square label stays
    // required, exactly as leakferret has it.
    pattern: /\bsquare[_-]?(?:access[_-]?)?token\s*[:=]\s*['"]?EAAA[A-Za-z0-9_-]{40,}['"]?/gi,
    prefilter: ["square", "Square", "SQUARE"],
    fix: "Revoke this token in the Square Developer Dashboard and create a new one stored as a server-side secret.",
    plainEnglish: "This token can move money through your Square account.",
  },
  {
    id: "databricks-token",
    title: "Databricks personal access token",
    severity: "critical",
    confidence: "high",
    pattern: /\bdapi[a-f0-9]{32}\b/g,
    prefilter: ["dapi"],
    fix: "Revoke this token in Databricks (User Settings > Access Tokens) and create a new one stored as a secret.",
    plainEnglish: "This token can act on Databricks as the account that created it, including running jobs and reading data.",
  },
  {
    id: "vault-token",
    title: "HashiCorp Vault token",
    severity: "critical",
    confidence: "high",
    pattern: /\bhvs\.[A-Za-z0-9_-]{24,}\b/g,
    prefilter: ["hvs."],
    fix: "Revoke this token in Vault and issue a new one stored as a secret.",
    plainEnglish: "This token can read secrets from your Vault server as the identity it belongs to.",
  },
  {
    id: "doppler-token",
    title: "Doppler token",
    severity: "high",
    confidence: "high",
    pattern: /\bdp\.(?:pt|st|ct|sa)\.[A-Za-z0-9]{40,}\b/g,
    prefilter: ["dp.pt.", "dp.st.", "dp.ct.", "dp.sa."],
    fix: "Revoke this token in Doppler and create a new one stored as a secret.",
    plainEnglish: "This token can read your Doppler secrets as the identity it belongs to.",
  },
  {
    id: "linear-api-key",
    title: "Linear API key",
    severity: "high",
    confidence: "high",
    pattern: /\blin_api_[A-Za-z0-9]{40,}\b/g,
    prefilter: ["lin_api_"],
    fix: "Revoke this key in Linear (Settings > API) and create a new one stored as a secret.",
    plainEnglish: "This key can read and write your Linear workspace as the account that created it.",
  },
  {
    id: "notion-token",
    title: "Notion integration token",
    severity: "high",
    confidence: "high",
    pattern: /\bntn_[A-Za-z0-9]{36,}\b/g,
    prefilter: ["ntn_"],
    fix: "Revoke this token in Notion (Settings > Integrations) and create a new one stored as a secret.",
    plainEnglish: "This token can read and write the Notion pages shared with its integration.",
  },
  {
    id: "postman-api-key",
    title: "Postman API key",
    severity: "high",
    confidence: "high",
    pattern: /\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b/g,
    prefilter: ["PMAK-"],
    fix: "Revoke this key in Postman (Settings > API Keys) and create a new one stored as a secret.",
    plainEnglish: "This key can read and write your Postman account, including collections and environments.",
  },
  {
    id: "planetscale-token",
    title: "PlanetScale token",
    severity: "high",
    confidence: "high",
    pattern: /\bpscale_(?:tkn|pw)_[A-Za-z0-9_-]{32,}\b/g,
    prefilter: ["pscale_"],
    fix: "Revoke this token in PlanetScale and create a new one stored as a secret.",
    plainEnglish: "This token can manage your PlanetScale databases as the account that created it.",
  },
  {
    id: "supabase-token",
    title: "Supabase access token",
    severity: "high",
    confidence: "high",
    pattern: /\bsbp_[a-f0-9]{40}\b/g,
    prefilter: ["sbp_"],
    fix: "Revoke this token in Supabase (Account > Access Tokens) and create a new one stored as a secret.",
    plainEnglish: "This token can manage your Supabase projects as the account that created it.",
  },
  {
    id: "grafana-token",
    title: "Grafana service account token",
    severity: "high",
    confidence: "high",
    pattern: /\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b/g,
    prefilter: ["glsa_"],
    fix: "Revoke this token in Grafana (Administration > Service Accounts) and create a new one stored as a secret.",
    plainEnglish: "This token can act on Grafana as its service account, including reading dashboards and data sources.",
  },
  {
    id: "tailscale-key",
    title: "Tailscale auth/API key",
    severity: "high",
    confidence: "high",
    pattern: /\btskey-(?:auth|api)-[A-Za-z0-9-]{20,}\b/g,
    prefilter: ["tskey-"],
    fix: "Revoke this key in the Tailscale admin console and create a new one stored as a secret.",
    plainEnglish: "This key can join devices to your Tailscale network or call its API as your account.",
  },
  {
    id: "newrelic-key",
    title: "New Relic API key",
    severity: "high",
    confidence: "high",
    pattern: /\bNRAK-[A-Z0-9]{27}\b/g,
    prefilter: ["NRAK-"],
    fix: "Revoke this key in New Relic (API Keys) and create a new one stored as a secret.",
    plainEnglish: "This key can read and write your New Relic account data.",
  },
  {
    id: "sentry-token",
    title: "Sentry auth token",
    severity: "high",
    confidence: "high",
    pattern: /\bsntrys_[A-Za-z0-9_=.-]{60,}\b/g,
    prefilter: ["sntrys_"],
    fix: "Revoke this token in Sentry (Settings > Auth Tokens) and create a new one stored as a secret.",
    plainEnglish: "This token can read and write your Sentry organization as the account that created it.",
  },
  {
    id: "dropbox-token",
    title: "Dropbox access token",
    severity: "high",
    confidence: "high",
    pattern: /\bsl\.[A-Za-z0-9_-]{130,}\b/g,
    prefilter: ["sl."],
    fix: "Revoke this token in the Dropbox App Console and create a new one stored as a secret.",
    plainEnglish: "This token can read and write the Dropbox files its app can reach.",
  },
  {
    id: "flutterwave-secret",
    title: "Flutterwave secret key",
    severity: "critical",
    confidence: "high",
    pattern: /\bFLWSECK-[a-f0-9]{32}-X\b/g,
    prefilter: ["FLWSECK-"],
    fix: "Revoke this key in the Flutterwave dashboard and create a new one stored as a server-side secret.",
    plainEnglish: "This key can move money through your Flutterwave account.",
  },
  {
    id: "airtable-token",
    title: "Airtable personal access token",
    severity: "high",
    confidence: "high",
    pattern: /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b/g,
    fix: "Revoke this token in Airtable (Account > Personal Access Tokens) and create a new one stored as a secret.",
    plainEnglish: "This token can read and write the Airtable bases shared with it.",
  },
  {
    id: "brevo-api-key",
    title: "Brevo API key",
    severity: "high",
    confidence: "high",
    pattern: /\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b/g,
    prefilter: ["xkeysib-"],
    fix: "Revoke this key in the Brevo dashboard and create a new one stored as a secret.",
    plainEnglish: "This key can send email through your Brevo account.",
  },
  {
    id: "mailchimp-api-key",
    title: "Mailchimp API key",
    severity: "medium",
    confidence: "high",
    pattern: /\b[a-f0-9]{32}-us[0-9]{1,2}\b/g,
    fix: "Revoke this key in Mailchimp (Account > API Keys) and create a new one stored as a secret.",
    plainEnglish: "This key can read and write your Mailchimp audience and campaigns.",
  },
  {
    id: "discord-bot-token",
    title: "Discord bot token",
    severity: "high",
    confidence: "high",
    pattern: /\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b/g,
    fix: "Reset this token in the Discord Developer Portal (Bot > Reset Token) and store the new one as a secret.",
    plainEnglish: "This token lets anyone control your Discord bot and read the messages sent to it.",
  },
  {
    id: "aws-secret-key",
    title: "AWS secret access key",
    severity: "high",
    confidence: "high",
    // Widened Phase 22b to leakferret's aws_secret_key shape: any aws
    // secret key label (secret, secret access key, either separator),
    // not only the exact aws_secret_access_key form.
    pattern: /\baws[_-]?secret[_-]?(?:access[_-]?)?key\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}['"]?\b/gi,
    prefilter: ["aws_secret", "AWS_SECRET", "aws-secret", "AWS-SECRET", "awssecret", "AWSSECRET"],
    fix: "Deactivate and delete this key in AWS IAM, create a new one, and store it in a secrets manager - never in code.",
    plainEnglish: "This is the secret half of an AWS credential pair. Paired with its access key ID it can use your AWS account.",
  },
  {
    id: "aws-access-key",
    title: "AWS access key ID",
    severity: "high",
    confidence: "high",
    // Widened Phase 22b to leakferret's aws_access_key prefixes
    // (AIDA, AROA, AGPA, ANPA, ANVA, APKA added); ABIA and ACCA are
    // GitSecure's own additions, kept.
    pattern: /\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AGPA|ANPA|ANVA|APKA)[0-9A-Z]{16}\b/g,
    prefilter: ["AKIA", "ASIA", "ABIA", "ACCA", "AIDA", "AROA", "AGPA", "ANPA", "ANVA", "APKA"],
    fix: "Deactivate and delete this key in AWS IAM, create a new one, and store it in a secrets manager - never in code.",
    plainEnglish: "This is half of an AWS credential pair. Paired with its secret key it can use your AWS account.",
  },
  {
    id: "github-token",
    title: "GitHub personal access token",
    severity: "critical",
    confidence: "high",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    prefilter: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
    fix: "Revoke this token at github.com/settings/tokens and create a new fine-grained token with only the scopes it needs.",
    plainEnglish: "This token can act on GitHub as the account that created it, including reading and writing repos.",
  },
  {
    id: "stripe-secret-key",
    title: "Stripe secret key",
    severity: "critical",
    confidence: "high",
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    prefilter: ["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
    fix: "Roll this key in the Stripe dashboard and store the replacement as a server-side secret only.",
    plainEnglish: "A live Stripe secret key can move real money. It must never be in client code or a public repo.",
  },
  {
    id: "openai-api-key",
    title: "OpenAI API key",
    severity: "critical",
    confidence: "high",
    pattern: /\bsk-proj-[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/g,
    prefilter: ["sk-"],
    fix: "Revoke this key at platform.openai.com and create a new one stored as a server-side secret.",
    plainEnglish: "This key can spend money on your OpenAI account.",
  },
  {
    id: "private-key",
    title: "Private key",
    severity: "critical",
    confidence: "high",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    prefilter: ["PRIVATE KEY-----"],
    fix: "Treat this key as compromised: generate a new key pair, replace it everywhere it was used, and remove the old one from git history.",
    plainEnglish: "A private key in a public repo is no longer private. Anyone can impersonate whatever it unlocks.",
  },
  {
    id: "database-url",
    title: "Database URL with credentials",
    severity: "high",
    confidence: "high",
    pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s'"]+:[^\s'"]+@[^\s'"]+/g,
    prefilter: ["postgres://", "postgresql://", "mysql://", "mongodb", "redis://"],
    fix: "Rotate the database password, move the URL into an environment variable / secrets manager, and never commit it.",
    plainEnglish: "This URL contains a username and password for a database, in plain text.",
  },
  {
    id: "jwt-token",
    title: "JSON Web Token (JWT)",
    severity: "medium",
    confidence: "medium",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    prefilter: ["eyJ"],
    fix: "Check whether this token is still valid; if so, revoke the session / rotate the signing secret.",
    plainEnglish: "This looks like a signed login token. If it is still valid, it may let someone act as that user.",
  },
  {
    id: "hardcoded-password",
    title: "Hardcoded password / secret assignment",
    severity: "medium",
    confidence: "medium",
    // Widened Phase 22b to leakferret's secret_assignment keyword
    // list: passphrase, credential, token, bearer, private key,
    // signing key, encryption key and auth token join password,
    // api key, secret key and access token. Bare `_key` stays out
    // on purpose: it floods on cache_key and sort_key.
    pattern: /\b(?:password|passwd|pwd|passphrase|secret|credential|token|bearer|api[_-]?key|apikey|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?token|api[_-]?secret|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]/gi,
    fix: "Move this value into an environment variable or a secrets manager and reference it by name.",
    plainEnglish: "A password or secret is written directly in the code instead of being loaded from a safe place.",
  },
  {
    id: "generic-high-entropy-secret",
    title: "Possible high-entropy secret",
    severity: "low",
    confidence: "low",
    pattern: /\b(?:token|secret|key)\s*[:=]\s*['"][A-Za-z0-9+/=_-]{32,}['"]/gi,
    fix: "Confirm whether this is a real credential. If it is, rotate it and move it to a secrets manager.",
    plainEnglish: "This looks like a long random secret, but it could also be a harmless hash or test value. Worth a human check.",
  },
];

export interface ScannedFile {
  path: string;
  content: string;
  commit: string | null;
}

export interface ScannedLine {
  line: number;
  text: string;
}

/** Scan explicit (line number, text) pairs - the form history diffs arrive
 *  in, where line numbers come from hunk headers rather than a position in
 *  a whole file. scanTextForSecrets is a thin wrapper over this. */
export function scanLinesForSecrets(file: { path: string }, lines: ScannedLine[], commit: string | null): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const seen = new Set<string>();
  for (const detector of DETECTORS) {
    const re = new RegExp(detector.pattern.source, detector.pattern.flags);
    for (const { line: lineNo, text } of lines) {
      if (!text) continue;
      // No blanket "EXAMPLE" skip: a specific credential pattern (AKIA…,
      // ghp_…, a webhook URL) is worth flagging even on a line that says
      // "example" - a human can dismiss it, a scanner must not hide it.
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const raw = m[0];
        const key = `${detector.id}:${file.path}:${lineNo}:${redactSecret(raw)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          id: `${detector.id}-${file.path.replace(/[^A-Za-z0-9]/g, "-")}-${lineNo}`,
          type: detector.id,
          title: detector.title,
          severity: detector.severity,
          confidence: detector.confidence,
          file: file.path,
          line: lineNo,
          commit,
          fragment: redactSecret(raw),
          fix: detector.fix,
          plainEnglish: detector.plainEnglish,
        });
        if (m[0].length === 0) break;
      }
    }
  }
  return findings;
}

/** Scan a whole file's content for secrets.
 *
 *  Runs each detector regex ONCE over the whole content - not once per
 *  line, as the old implementation did. The old per-line loop cost
 *  ~56 s on torvalds/linux (97k files, ~30M lines: 12 detectors x
 *  every line). Line numbers come from the match offset via a
 *  forward cursor over the newlines, so a file with no matches costs
 *  only the regex passes, and a file with matches costs one extra
 *  forward pass at most.
 *
 *  Results are IDENTICAL to the old per-line scan (guarded by an
 *  equivalence test in scripts/test-scanner.ts that compares this
 *  function against scanLinesForSecrets line for line):
 *  - A match can only cross a line boundary by consuming the "\n"
 *    itself, and any match whose text contains "\n" is re-scanned
 *    line by line with the exact old method, so a value split across
 *    lines is never reported - and a real match hiding inside the
 *    spanned lines is never swallowed by the cross-line match.
 *  - `\b` behaves the same at a line edge in whole-content mode,
 *    because "\n" is a non-word character, exactly like a string
 *    boundary. No detector uses ^ or $.
 *  Detectors with a `prefilter` are skipped entirely when none of
 *  their literals occurs in the file (see Detector.prefilter). */
export function scanTextForSecrets(file: ScannedFile): SecretFinding[] {
  const { path, content, commit } = file;
  const findings: SecretFinding[] = [];
  if (!content) return findings;
  const seen = new Set<string>();
  const push = (detector: Detector, raw: string, lineNo: number) => {
    const key = `${detector.id}:${path}:${lineNo}:${redactSecret(raw)}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      id: `${detector.id}-${path.replace(/[^A-Za-z0-9]/g, "-")}-${lineNo}`,
      type: detector.id,
      title: detector.title,
      severity: detector.severity,
      confidence: detector.confidence,
      file: path,
      line: lineNo,
      commit,
      fragment: redactSecret(raw),
      fix: detector.fix,
      plainEnglish: detector.plainEnglish,
    });
  };
  for (const detector of DETECTORS) {
    if (detector.prefilter && !detector.prefilter.some((lit) => content.includes(lit))) continue;
    const re = new RegExp(detector.pattern.source, detector.pattern.flags);
    // Line cursor: matches arrive in ascending offset order, so one
    // forward pass over the newlines serves every match of this
    // detector.
    let cursorPos = 0;
    let cursorLine = 1;
    const lineAt = (index: number): number => {
      let pos = cursorPos;
      for (;;) {
        const nl = content.indexOf("\n", pos);
        if (nl === -1 || nl >= index) break;
        cursorLine++;
        pos = nl + 1;
      }
      cursorPos = pos;
      return cursorLine;
    };
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      const raw = m[0];
      if (raw.length === 0) break;
      if (raw.includes("\n")) {
        // Cross-line match: the old per-line scan could never have
        // found this match, but it may have found matches on the
        // lines this match spans - re-scan exactly those lines with
        // the per-line method so nothing is lost or invented.
        const startLine = lineAt(m.index);
        lineAt(m.index + raw.length); // advance the cursor past the spanned lines
        const regionStart = content.lastIndexOf("\n", m.index - 1) + 1;
        let regionEnd = content.indexOf("\n", m.index + raw.length);
        if (regionEnd === -1) regionEnd = content.length;
        const regionLines = content.slice(regionStart, regionEnd).split("\n");
        const lineRe = new RegExp(detector.pattern.source, detector.pattern.flags);
        regionLines.forEach((text, i) => {
          if (!text) return;
          lineRe.lastIndex = 0;
          let lm: RegExpExecArray | null;
          while ((lm = lineRe.exec(text)) !== null) {
            if (lm[0].length === 0) break;
            push(detector, lm[0], startLine + i);
          }
        });
        continue;
      }
      push(detector, raw, lineAt(m.index));
    }
  }
  return findings;
}

export function envFileFinding(path: string, commit: string | null): SecretFinding {
  return {
    id: `env-file-${path.replace(/[^A-Za-z0-9]/g, "-")}`,
    type: "env-file",
    title: "Committed .env file",
    severity: "high",
    confidence: "high",
    file: path,
    line: 1,
    commit,
    fragment: "••••••",
    fix: "Remove the file from the repo and from git history, add .env to .gitignore, and rotate every credential that was in it.",
    plainEnglish: "Environment files hold real credentials. This one is committed to the repo, so anyone can read it.",
  };
}
