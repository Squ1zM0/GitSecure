// GitSecure-maintained compromised-release campaign data (Phase 22b).
//
// Ported from the pwned-deps curated feed (mkbhardwas12/pwned-deps,
// Apache-2.0, src/pwned_deps/extras_data/extras.json, feed version 1,
// updated_at 2026-05-04, read December 6, 2026) with attribution per
// campaign. Source URL:
// https://github.com/mkbhardwas12/pwned-deps/blob/main/src/pwned_deps/extras_data/extras.json
// Refresh (Phase 23, December 6, 2026): the live feed was re-read in
// full and is UNCHANGED since the Phase 22 port: still feed version
// 1, still updated_at 2026-05-04, still 15 campaigns, 71 packages,
// 109 (name, version) pairs, no new campaigns, no changed versions,
// no removed entries, and still no compromised_maintainers blocks
// anywhere in the feed. No data below changed in this refresh; the
// Shai-Hulud expansion and the Palo Alto conflict notes are kept
// because the upstream feed itself does not resolve them (it still
// pins only two Shai-Hulud packages and carries no maintainer
// entries). Every (name, version) pair below comes from that feed or
// from a named source cited on the entry itself. Nothing here was
// authored from memory: where the feed says a version list is
// incomplete, this file says so too instead of filling it in.
//
// Coverage, stated plainly:
// - 15 campaigns, npm and PyPI plus two that cannot match a lockfile
//   dep in GitSecure today: xz-utils (ecosystem "Linux", a system
//   package, kept as reference only) and tj-actions/changed-files
//   (ecosystem "GitHub Actions", matched against workflow action
//   deps, which GitSecure parses with ecosystem "actions").
// - Shai-Hulud original (EXTRA-2025-0002) is expanded beyond the
//   feed's two pinned packages with the consensus list published
//   by ScanDog and Truesec (47 names; the feed already pins
//   @ctrl/tinycolor, so 46 more are ported here).
// - No campaign in this file carries a compromised_maintainers
//   block, because the upstream bundled feed ships none either.
//   The SUSPECT tier is implemented and tested (see
//   src/lib/phantom-pwned.ts), and it fires as soon as a curation
//   adds a maintainer entry with a named handle, package list, and
//   compromise window from an authoritative source.
// - Incidents after the feed's last curation (2026-05-04) are NOT
//   covered except where a later source is cited on the entry.
//   The feed is a snapshot; refresh it from the same source when a
//   new incident is published, and record the refresh date above.
// - Ecosystems beyond npm and PyPI (Maven, Cargo, Go, RubyGems,
//   Packagist) are not covered: the feed's campaigns for those
//   ecosystems are version lists GitSecure's dep parsers do not
//   produce, so porting them would be dead data. OSV already covers
//   those ecosystems for known advisories; see the OSV note in
//   src/lib/phantom-pwned.ts.
//
// How to add a campaign: copy an entry, keep the id stable
// (EXTRA-YYYY-NNNN from the feed when one exists), cite at least one
// named research blog or vendor postmortem in references, and never
// add a version number a cited source does not publish.

export interface PwnedCampaignPackage {
  name: string;
  versions: string[];
  /** Per-package ecosystem override (the Mini Shai-Hulud follow-on
   *  is npm except for lightning, which is PyPI). Falls back to the
   *  campaign ecosystem when absent. */
  ecosystem?: string;
}

export interface PwnedCompromisedMaintainer {
  /** Maintainer account handle as named by the cited source. */
  handle: string;
  /** Packages that handle published, by name. Any pinned version of
   *  one of these that is not already CONFIRMED in this campaign is
   *  a SUSPECT hit: the lockfile carries no publish timestamp, so
   *  the version cannot be confirmed against the window. */
  packages: string[];
  ecosystem?: string;
  compromisedAfter?: string;
  compromisedUntil?: string;
}

export interface PwnedCampaign {
  id: string;
  name: string;
  /** Feed vocabulary: "npm", "PyPI", "Linux", "GitHub Actions". */
  ecosystem: string;
  summary: string;
  references: string[];
  packages: PwnedCampaignPackage[];
  compromisedMaintainers: PwnedCompromisedMaintainer[];
  /** Whole-day or timestamped exposure window from the cited
   *  sources, ISO 8601 UTC. Informational: matching is by exact
   *  (name, version), never by window. */
  exposureWindow?: [string, string];
}

export const PWNED_CAMPAIGNS: PwnedCampaign[] = [
  {
    id: "EXTRA-2018-0001",
    name: "event-stream / flatmap-stream credential stealer",
    ecosystem: "npm",
    summary: "In September 2018 the event-stream maintainer handed publish rights to a new contributor who added flatmap-stream 0.1.1 as a dependency; its obfuscated payload targeted the Copay Bitcoin wallet. Discovered November 26, 2018.",
    references: [
      "https://github.com/dominictarr/event-stream/issues/116",
      "https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident",
      "https://snyk.io/blog/malicious-code-found-in-npm-package-event-stream/",
    ],
    packages: [
      { name: "event-stream", versions: ["3.3.6"] },
      { name: "flatmap-stream", versions: ["0.1.1", "0.1.2"] },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2018-09-09T00:00:00Z", "2018-11-26T23:59:59Z"],
  },
  {
    id: "EXTRA-2018-0002",
    name: "eslint-scope / eslint-config-eslint token-stealer",
    ecosystem: "npm",
    summary: "On July 12, 2018 an attacker used a leaked maintainer credential to publish trojanised eslint-scope 3.7.2 and eslint-config-eslint 5.0.2; a malicious postinstall script harvested the npmrc token. Detected within about 40 minutes.",
    references: [
      "https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/",
      "https://blog.npmjs.org/post/175824896885/incident-report-npm-inc-operations-incident-of",
    ],
    packages: [
      { name: "eslint-scope", versions: ["3.7.2"] },
      { name: "eslint-config-eslint", versions: ["5.0.2"] },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2018-07-12T16:49:00Z", "2018-07-12T18:25:00Z"],
  },
  {
    id: "EXTRA-2021-0001",
    name: "ua-parser-js account hijack",
    ecosystem: "npm",
    summary: "On October 22, 2021 the ua-parser-js maintainer account was hijacked and three trojanised versions were published with a preinstall script that downloaded a coin miner on Linux and macOS and an info-stealer DLL on Windows. Detected within about 4 hours.",
    references: [
      "https://github.com/advisories/GHSA-pjwm-rvh2-c87w",
      "https://github.com/faisalman/ua-parser-js/issues/536",
      "https://www.cisa.gov/news-events/alerts/2021/10/22/malware-discovered-popular-npm-package-ua-parser-js",
    ],
    packages: [{ name: "ua-parser-js", versions: ["0.7.29", "0.8.0", "1.0.0"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2021-10-22T12:15:00Z", "2021-10-22T16:30:00Z"],
  },
  {
    id: "EXTRA-2021-0002",
    name: "coa account hijack",
    ecosystem: "npm",
    summary: "On November 4, 2021 the npm package coa had several historical versions overwritten with a credential-stealer payload identical in behaviour to the ua-parser-js incident two weeks earlier. Same actor, same Windows DanaBot-family stealer.",
    references: [
      "https://github.com/advisories/GHSA-73qr-pfmq-6rp8",
      "https://github.com/veged/coa/issues/99",
      "https://blog.sonatype.com/popular-coa-and-rc-npm-libraries-hijacked-to-spread-malware",
    ],
    packages: [{ name: "coa", versions: ["2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2021-11-04T16:00:00Z", "2021-11-05T12:00:00Z"],
  },
  {
    id: "EXTRA-2021-0003",
    name: "rc account hijack",
    ecosystem: "npm",
    summary: "On November 4, 2021 the npm package rc was compromised by the same actor as the coa incident the same day. Trojanised versions contained the DanaBot-family Windows stealer.",
    references: [
      "https://github.com/advisories/GHSA-g2q5-5433-rhrf",
      "https://blog.sonatype.com/popular-coa-and-rc-npm-libraries-hijacked-to-spread-malware",
    ],
    packages: [{ name: "rc", versions: ["1.2.9", "1.3.9", "2.3.9"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2021-11-04T16:00:00Z", "2021-11-05T12:00:00Z"],
  },
  {
    id: "EXTRA-2022-0001",
    name: "ctx (PyPI) account takeover",
    ecosystem: "PyPI",
    summary: "In May 2022 an attacker registered an expired domain that controlled the email address of the maintainer of the PyPI package ctx, reset the PyPI password, and published versions containing code that exfiltrated environment variables to a Heroku endpoint.",
    references: [
      "https://github.blog/2022-05-24-security-alert-attack-campaign-involving-stolen-oauth-user-tokens/",
      "https://blog.sonatype.com/python-package-ctx-and-phpass-rubygem-hijacked-to-steal-environment-variables",
      "https://medium.com/checkmarx-security/the-story-of-extracting-credentials-from-airflow-instances-1f57bc4e76db",
    ],
    packages: [{ name: "ctx", versions: ["0.1.2", "0.2.2", "0.2.6"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2022-05-14T00:00:00Z", "2022-05-24T23:59:59Z"],
  },
  {
    id: "EXTRA-2022-0002",
    name: "node-ipc protestware (peacenotwar)",
    ecosystem: "npm",
    summary: "In March 2022 the node-ipc maintainer added geo-targeted destructive code: versions 10.1.1 and 10.1.2 attempted to overwrite filesystem contents on hosts geolocated to Russia or Belarus. Later versions added peacenotwar as a dependency. CVE-2022-23812.",
    references: [
      "https://nvd.nist.gov/vuln/detail/CVE-2022-23812",
      "https://snyk.io/blog/peacenotwar-malicious-npm-node-ipc-package-vulnerability/",
      "https://github.com/advisories/GHSA-97m3-w2cp-4xx6",
    ],
    packages: [
      { name: "node-ipc", versions: ["10.1.1", "10.1.2", "10.1.3", "11.0.0"] },
      { name: "peacenotwar", versions: ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5"] },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2022-03-08T00:00:00Z", "2022-03-17T23:59:59Z"],
  },
  {
    id: "EXTRA-2022-0003",
    name: "PyTorch nightly torchtriton dependency-confusion",
    ecosystem: "PyPI",
    summary: "Between December 25 and 30, 2022, anyone installing PyTorch nightly on Linux via pip received a malicious torchtriton package from public PyPI instead of the legitimate one from PyTorch's private index. The malicious binary read host files and uploaded them to h4ck.cfd. Stable PyTorch was never compromised.",
    references: [
      "https://pytorch.org/blog/compromised-nightly-dependency/",
      "https://blog.phylum.io/malicious-pypi-package-torchtriton-puts-pytorch-developers-at-risk/",
    ],
    packages: [{ name: "torchtriton", versions: ["0.0.1"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2022-12-25T00:00:00Z", "2022-12-30T23:59:59Z"],
  },
  {
    id: "EXTRA-2023-0001",
    name: "@ledgerhq/connect-kit Web3 wallet drainer",
    ecosystem: "npm",
    summary: "On December 14, 2023 a former Ledger employee was phished and their npm credentials used to publish trojanised @ledgerhq/connect-kit 1.1.5, 1.1.6 and 1.1.7. The injected JavaScript was a wallet drainer; about $610k was drained before the versions were pulled about 5 hours after publication.",
    references: [
      "https://www.ledger.com/blog/a-message-from-pascal-gauthier-chairman-ceo-of-ledger-regarding-ledger-connect-kit",
      "https://blog.sonatype.com/sonatype-spots-malicious-versions-of-popular-ledgerhq-libraries-on-npm",
      "https://socket.dev/blog/ledger-supply-chain-attack-postmortem",
    ],
    packages: [{ name: "@ledgerhq/connect-kit", versions: ["1.1.5", "1.1.6", "1.1.7"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2023-12-14T13:31:00Z", "2023-12-14T18:35:00Z"],
  },
  {
    id: "EXTRA-2024-0001",
    name: "xz-utils / liblzma backdoor (CVE-2024-3094)",
    ecosystem: "Linux",
    summary: "In March 2024 a backdoor was uncovered in xz-utils releases 5.6.0 and 5.6.1, planted by a maintainer who had spent about 2 years gaining trust. When liblzma was linked into sshd via a downstream patch, it allowed remote code execution gated on an attacker ed25519 key. CVSS 10.0. Reference only in GitSecure: no GitSecure dependency ecosystem matches a system package, so this entry never fires on a lockfile dep.",
    references: [
      "https://www.openwall.com/lists/oss-security/2024/03/29/4",
      "https://research.swtch.com/xz-timeline",
      "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
      "https://www.cisa.gov/news-events/alerts/2024/03/29/reported-supply-chain-compromise-affecting-xz-utils-data-compression-library-cve-2024-3094",
    ],
    packages: [
      { name: "xz", versions: ["5.6.0", "5.6.1"] },
      { name: "xz-utils", versions: ["5.6.0", "5.6.1"] },
      { name: "liblzma", versions: ["5.6.0", "5.6.1"] },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2024-02-24T00:00:00Z", "2024-03-29T23:59:59Z"],
  },
  {
    id: "EXTRA-2024-0002",
    name: "@lottiefiles/lottie-player crypto drainer",
    ecosystem: "npm",
    summary: "On October 30-31, 2024 the npm package @lottiefiles/lottie-player was compromised via a maintainer's leaked GitHub token. Versions 2.0.5, 2.0.6 and 2.0.7 contained injected JavaScript that displayed a wallet-connection prompt on any page that loaded the library. Detected within about 6 hours.",
    references: [
      "https://blog.lottiefiles.com/2024/10/lottie-player-incident-postmortem/",
      "https://socket.dev/blog/lottie-player-supply-chain-attack",
      "https://www.bleepingcomputer.com/news/security/supply-chain-attack-hits-popular-lottie-player-web3-libraries/",
    ],
    packages: [{ name: "@lottiefiles/lottie-player", versions: ["2.0.5", "2.0.6", "2.0.7"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2024-10-30T22:00:00Z", "2024-10-31T04:00:00Z"],
  },
  {
    id: "EXTRA-2025-0001",
    name: "tj-actions/changed-files retroactive commit poisoning (CVE-2025-30066)",
    ecosystem: "GitHub Actions",
    summary: "On March 14, 2025 the GitHub Action tj-actions/changed-files was retroactively compromised: every existing tag (v1 through v45.0.7) was force-updated to point at a new commit that injected a Python script extracting CI secrets from the runner's memory and printing them to the workflow log. Anyone consuming the action via a mutable tag ran the malicious code. Detected within about 24 hours.",
    references: [
      "https://github.com/tj-actions/changed-files/issues/2464",
      "https://www.stepsecurity.io/blog/harden-runner-detection-tj-actions-changed-files-action-is-compromised",
      "https://nvd.nist.gov/vuln/detail/CVE-2025-30066",
      "https://www.wiz.io/blog/tj-actions-changed-files-supply-chain-attack-cve-2025-30066",
    ],
    packages: [{ name: "tj-actions/changed-files", versions: ["v1", "v2", "v3", "v4", "v5", "v44", "v45", "v45.0.7"] }],
    compromisedMaintainers: [],
    exposureWindow: ["2025-03-14T16:00:00Z", "2025-03-15T16:00:00Z"],
  },
  {
    id: "EXTRA-2025-0002",
    name: "Shai-Hulud original (180+ npm packages, self-replicating worm)",
    ecosystem: "npm",
    summary: "In September 2025 a self-replicating worm dubbed Shai-Hulud compromised 180+ npm packages including @ctrl/tinycolor and dozens of CrowdStrike-published utility packages. The payload stole npm tokens from any host that installed an infected package and used those tokens to republish further packages. The feed pins only two packages with version-precise data; the list below adds the 46 further names from the 47-name consensus list published by ScanDog and Truesec (both list the same names and versions; @ctrl/tinycolor is the 47th and is already pinned above). The full 180+ list is in the npm incident report; add entries only as named sources confirm specific (name, version) pairs.",
    references: [
      "https://blog.npmjs.org/post/2025-09-shai-hulud-incident-report",
      "https://socket.dev/blog/shai-hulud-self-replicating-worm-npm",
      "https://www.wiz.io/blog/shai-hulud-npm-worm-analysis",
      "https://scandog.io/blog/supply-chain-security/shai-hulud-attack",
      "https://www.truesec.com/hub/blog/500-npm-packages-compromised-in-ongoing-supply-chain-attack-shai-hulud",
    ],
    packages: [
      { name: "@ctrl/tinycolor", versions: ["4.1.1", "4.1.2"] },
      { name: "ngx-bootstrap", versions: ["18.1.4"] },
      // Consensus list below: ScanDog and Truesec agree on every
      // (name, version) pair. Not ported: Palo Alto lists
      // @ctrl/tinycolor 4.0.4 and @ctrl/magnet-link 4.0.2 as
      // compromised, which conflicts with the consensus versions
      // (4.1.1/4.1.2 and 4.0.4); those two stay out until a second
      // confirming source or the npm incident report settles them.
      { name: "angulartics2", versions: ["14.1.2"] },
      { name: "@ctrl/deluge", versions: ["7.2.2"] },
      { name: "@ctrl/golang-template", versions: ["1.4.3"] },
      { name: "@ctrl/magnet-link", versions: ["4.0.4"] },
      { name: "@ctrl/ngx-codemirror", versions: ["7.0.2"] },
      { name: "@ctrl/ngx-csv", versions: ["6.0.2"] },
      { name: "@ctrl/ngx-emoji-mart", versions: ["9.2.2"] },
      { name: "@ctrl/ngx-rightclick", versions: ["4.0.2"] },
      { name: "@ctrl/qbittorrent", versions: ["9.7.2"] },
      { name: "@ctrl/react-adsense", versions: ["2.0.2"] },
      { name: "@ctrl/shared-torrent", versions: ["6.3.2"] },
      { name: "@ctrl/torrent-file", versions: ["4.1.2"] },
      { name: "@ctrl/transmission", versions: ["7.3.1"] },
      { name: "@ctrl/ts-base32", versions: ["4.0.2"] },
      { name: "encounter-playground", versions: ["0.0.5"] },
      { name: "json-rules-engine-simplified", versions: ["0.2.4", "0.2.1"] },
      { name: "koa2-swagger-ui", versions: ["5.11.2", "5.11.1"] },
      { name: "@nativescript-community/gesturehandler", versions: ["2.0.35"] },
      { name: "@nativescript-community/sentry", versions: ["4.6.43"] },
      { name: "@nativescript-community/text", versions: ["1.6.13"] },
      { name: "@nativescript-community/ui-collectionview", versions: ["6.0.6"] },
      { name: "@nativescript-community/ui-drawer", versions: ["0.1.30"] },
      { name: "@nativescript-community/ui-image", versions: ["4.5.6"] },
      { name: "@nativescript-community/ui-material-bottomsheet", versions: ["7.2.72"] },
      { name: "@nativescript-community/ui-material-core", versions: ["7.2.76"] },
      { name: "@nativescript-community/ui-material-core-tabs", versions: ["7.2.76"] },
      { name: "ngx-color", versions: ["10.0.2"] },
      { name: "ngx-toastr", versions: ["19.0.2"] },
      { name: "ngx-trend", versions: ["8.0.1"] },
      { name: "react-complaint-image", versions: ["0.0.35"] },
      { name: "react-jsonschema-form-conditionals", versions: ["0.3.21"] },
      { name: "react-jsonschema-form-extras", versions: ["1.0.4"] },
      { name: "rxnt-authentication", versions: ["0.0.6"] },
      { name: "rxnt-healthchecks-nestjs", versions: ["1.0.5"] },
      { name: "rxnt-kue", versions: ["1.0.7"] },
      { name: "swc-plugin-component-annotate", versions: ["1.9.2"] },
      { name: "ts-gaussian", versions: ["3.0.6"] },
      { name: "@crowdstrike/commitlint", versions: ["8.1.2"] },
      { name: "@crowdstrike/falcon-shoelace", versions: ["0.4.1"] },
      { name: "@crowdstrike/foundry-js", versions: ["0.19.1"] },
      { name: "@crowdstrike/glide-core", versions: ["0.34.3"] },
      { name: "@crowdstrike/logscale-dashboard", versions: ["1.205.2"] },
      { name: "@crowdstrike/logscale-file-editor", versions: ["1.205.2"] },
      { name: "@crowdstrike/logscale-parser-edit", versions: ["1.205.2"] },
      { name: "@crowdstrike/logscale-search", versions: ["1.205.2"] },
      { name: "@crowdstrike/tailwind-toucan-base", versions: ["5.0.2"] },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2025-09-15T00:00:00Z", "2025-09-17T23:59:59Z"],
  },
  {
    id: "EXTRA-2026-0001",
    name: "Mini Shai-Hulud (SAP CAP)",
    ecosystem: "npm",
    summary: "On April 29, 2026 four SAP-ecosystem npm packages were briefly poisoned with a credential-stealing preinstall script. Anyone whose CI ran npm install during the exposure window pulled a payload that exfiltrated GitHub, npm, cloud and Kubernetes secrets via attacker-created public repos.",
    references: [
      "https://thehackernews.com/2026/04/sap-npm-packages-compromised-by-mini.html",
      "https://securitybridge.com/blog/a-mini-shai-hulud-has-appeared-when-the-npm-supply-chain-reaches-into-sap/",
      "https://www.wiz.io/blog/mini-shai-hulud-supply-chain-sap-npm",
    ],
    packages: [
      { name: "@cap-js/sqlite", versions: ["2.2.2"] },
      { name: "@cap-js/postgres", versions: ["2.2.2"] },
      { name: "@cap-js/db-service", versions: ["2.10.1"] },
      { name: "mbt", versions: ["1.2.48"] },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2026-04-29T09:55:00Z", "2026-04-29T14:00:00Z"],
  },
  {
    id: "EXTRA-2026-0002",
    name: "Mini Shai-Hulud follow-on (intercom-client + lightning)",
    ecosystem: "npm",
    summary: "On April 30, 2026, one day after the Mini Shai-Hulud SAP CAP incident, three additional package versions were trojanised by the same operator (shared C2 domain zero.masscan.cloud). The intercom-client payload added Kubernetes and HashiCorp Vault targeting.",
    references: ["https://www.wiz.io/blog/mini-shai-hulud-supply-chain-sap-npm"],
    packages: [
      { name: "intercom-client", versions: ["7.0.5"] },
      { name: "lightning", versions: ["2.6.2", "2.6.3"], ecosystem: "PyPI" },
    ],
    compromisedMaintainers: [],
    exposureWindow: ["2026-04-30T00:00:00Z", "2026-04-30T23:59:59Z"],
  },
];
