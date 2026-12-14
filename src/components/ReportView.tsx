// Report view (Phase 9) - the finished (or provisional) report,
// rendered the same way whether the server produced it in one request
// or the browser assembled it chunk by chunk.
//
// "use client" so the chunk driver (ScanProgress) can swap the
// provisional HEAD report for the finished report without a page
// reload - a reload would re-run the server fast-path loop from
// scratch and throw away the resumed history progress. The server
// page renders this component too, so the first paint is identical
// either way.
//
// Phase 9: when `report.provisional` is set, the score counts HEAD
// secrets + posture only (no vulnerabilities yet) and the page says
// so in plain English next to the dial - a provisional score is never
// presented as finished.
"use client";

import { useState } from "react";
import { gradeBand, gradeWord } from "@/lib/score";
import ScoreDial, { adjustedExplainScore, adjustedVerdict, ScoreExplanation, type ScoreDetail } from "@/components/ScoreDial";
import RollAllButton from "@/components/RollAllButton";
import McpSection from "@/components/McpSection";
import { DependenciesList, FrameworksList, PostureList, SecretsList, VulnerabilitiesList } from "@/components/ReportLists";
import type { FullReport } from "@/lib/types";

function ScoreCard({ report, paused }: { report: FullReport; paused?: boolean }) {
  const band = gradeBand(report.grade);
  // Phase 12: the detail is required on a fresh report, but an older
  // cached report may not carry it - read it defensively so the hero
  // falls back to the Phase 7 wording instead of crashing.
  const detail: ScoreDetail | undefined = (report as { scoreDetail?: ScoreDetail }).scoreDetail;
  const counts = {
    secrets: report.counts.secrets,
    vulnerabilities: report.counts.vulnerabilities,
    postureIssues: report.counts.postureIssues,
    postureHigh: report.posture.filter((p) => p.severity === "high" || p.severity === "critical").length,
  };
  return (
    <div className="card">
      <div className="score-hero">
        <ScoreDial score={report.score} grade={report.grade} />
        <div className="score-copy">
          <p>
            <span className={`grade-chip ${band}`}>Grade {report.grade} - {gradeWord(report.grade)}</span>
          </p>
          <p className="muted small">
            {report.owner}/{report.repo} · branch {report.branch} · commit <code className="inline">{String(report.commit).slice(0, 7)}</code>
          </p>
          <p className="verdict">
            {adjustedVerdict(detail, counts)}
          </p>
          <p className="score-explain">{report.summary}</p>
        </div>
        {/* "Roll all into report" (Freddy, 2026-11-26): the empty
          space at the top right of the hero card, next to the dial -
          one button that downloads the whole scan as Markdown. */}
        <div className="hero-actions">
          <RollAllButton report={report} paused={paused} />
          <ShareButton report={report} />
        </div>
      </div>
      <p className="score-explain">
        {adjustedExplainScore(report.score, report.grade, detail, counts)}
      </p>
      <ScoreExplanation detail={detail} />
      <div className="stat-grid" role="list" aria-label="Scan counts">
        <div className={report.counts.secrets > 0 ? "stat stat-alert" : "stat"} role="listitem"><b>{report.counts.secrets}</b><span>possible leaked secrets{report.counts.testKeySecrets > 0 ? ` - of which ${report.counts.testKeySecrets} look${report.counts.testKeySecrets === 1 ? "s" : ""} like test keys` : ""}</span></div>
        {/* Phase 16: on a provisional report the dependency check has
          not run yet (OSV runs at assemble time), so the tile must not
          present a 0 as a checked result - it says "not checked yet",
          agreeing with the progress card below it. */}
        {report.provisional ? (
          <div className="stat" role="listitem"><b>-</b><span>dependency vulnerabilities - not checked yet</span></div>
        ) : (
          <div className="stat" role="listitem"><b>{report.counts.vulnerabilities}</b><span>dependency vulnerabilities</span></div>
        )}
        <div className="stat" role="listitem"><b>{report.counts.frameworks}</b><span>frameworks detected</span></div>
        <div className="stat" role="listitem"><b>{report.counts.dependencies}</b><span>dependencies checked</span></div>
        <div className="stat" role="listitem"><b>{report.counts.postureIssues}</b><span>posture issues</span></div>
        <div className="stat" role="listitem"><b>{report.counts.filesScanned}</b><span>files scanned</span></div>
      </div>
      <p className="small scan-meta">
        Scanned {new Date(report.scannedAt).toLocaleString()} · History checked: {report.counts.historyCommitsScanned} commit{report.counts.historyCommitsScanned === 1 ? "" : "s"}, newest first.
        {" "}· {report.scanMode === "device"
          ? "Current files scanned on your device; history checked by our server."
          : "Scanned on our server."}
      </p>
    </div>
  );
}

/** Phase 26 share: copies the report link. A device report lives
 *  only on this device, so sharing explains first that whoever
 *  opens the link gets a fresh scan on our server (the canonical
 *  report), and only copies after that notice is confirmed. */
function ShareButton({ report }: { report: FullReport }) {
  const [state, setState] = useState<"idle" | "notice" | "copied" | "failed">("idle");
  const copy = async () => {
    const url = `${window.location.origin}/${report.owner}/${report.repo}`;
    try {
      await navigator.clipboard.writeText(url);
      setState("copied");
    } catch {
      setState("failed");
    }
  };
  if (state === "notice") {
    return (
      <div className="share-notice">
        <p className="small">
          This report was made on your device and stays here. Whoever opens the link gets a fresh
          scan on our server instead, which becomes the shared report.
        </p>
        <button type="button" className="secondary" onClick={() => void copy()}>
          Copy link anyway
        </button>{" "}
        <button type="button" className="secondary" onClick={() => setState("idle")}>
          Cancel
        </button>
      </div>
    );
  }
  return (
    <div className="share-button">
      <button
        type="button"
        className="secondary"
        onClick={() => (report.scanMode === "device" ? setState("notice") : void copy())}
      >
        {state === "copied" ? "Link copied" : state === "failed" ? "Copy failed" : "Share report"}
      </button>
    </div>
  );
}

function AllowlistSection({ report }: { report: FullReport }) {
  const allowlist = report.allowlist;
  // Older cached reports have no allowlist field at all, and a repo
  // with no allowlist file has nothing to show - the section only
  // renders when the file exists, even if zero entries applied.
  if (!allowlist?.present) return null;
  return (
    <div className="card">
      <h2>Allowlist ({allowlist.file})</h2>
      <p>
        {allowlist.suppressedTotal === 0 ? (
          <>This repo declares an allowlist, but no entry suppressed a finding in this scan. The entries below are still listed, so nothing is hidden silently.</>
        ) : (
          <>This repo declares known-safe values. {allowlist.suppressedTotal} finding{allowlist.suppressedTotal === 1 ? "" : "s"} {allowlist.suppressedTotal === 1 ? "was" : "were"} suppressed by the entries below and {allowlist.suppressedTotal === 1 ? "does" : "do"} not count toward the score. Suppressed findings are listed nowhere else in this report.</>
        )}
      </p>
      {allowlist.entries.length === 0 ? (
        <p>No valid entries - every entry in the file was ignored, see the notes below.</p>
      ) : (
        <ul>
          {allowlist.entries.map((e, i) => (
            <li key={`${e.rule}-${i}`}>
              <b>{e.rule}</b> ({e.kind}
              {e.digestPrefix ? `, digest ${e.digestPrefix}...` : ""}
              {e.path ? `, path ${e.path}` : ""}
              {e.pattern ? `, pattern ${e.pattern}` : ""})
              {" - "}{e.reason}
              {" - "}{e.suppressed === 0 ? "suppressed nothing in this scan" : `suppressed ${e.suppressed} finding${e.suppressed === 1 ? "" : "s"}`}
            </li>
          ))}
        </ul>
      )}
      {allowlist.notes.length > 0 ? (
        <>
          <p><b>Notes</b></p>
          <ul>
            {allowlist.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}

export default function ReportView({ report, paused }: { report: FullReport; paused?: boolean }) {
  return (
    <div className="report-hero">
      <p className="back-link"><a href="/">← Scan another repo</a></p>
      <h1>{report.owner}/{report.repo}</h1>

      {report.provisional ? (
        <div className="card" role="status" aria-live="polite">
          {paused ? (
            <p>
              <b>Provisional score - the current files are scanned, but history and dependency checks are paused - history and dependency checks stopped here.</b>{" "}
              The score counts what the current files show so far; it will update when the scan resumes and the rest finishes. Nothing below is half-reported - the lists show exactly what has been checked so far.
            </p>
          ) : (
            <p>
              <b>Provisional score - the current files are scanned, but history and dependency checks are still running.</b>{" "}
              The score counts what the current files show so far; it will update when the rest of the scan finishes. Nothing below is half-reported - the lists show exactly what has been checked so far.
            </p>
          )}
        </div>
      ) : null}

      <ScoreCard report={report} paused={paused} />

      <div className="card">
        <h2>Leaked secrets ({report.secrets.length})</h2>
        {/* SecretsList always mounts - even with zero secrets
          (2026-11-27, Freddy: the map view needs to exist even when
          there are no test keys). The empty state (no-secrets text
          in the list view, repo-only map in the map view) lives
          inside SecretsList / Map3D. */}
        <SecretsList secrets={report.secrets} posture={report.posture} owner={report.owner} repo={report.repo} branch={report.branch} />
      </div>

      <AllowlistSection report={report} />

      <div className="card">
        <h2>Frameworks ({report.frameworks.length})</h2>
        {report.frameworks.length === 0 ? (
          <p>No frameworks were fingerprinted in this repo (Tiers 1–2: JS/TS, Python, Rust, Go, Ruby, PHP, Java/Kotlin, .NET).</p>
        ) : (
          <FrameworksList frameworks={report.frameworks} />
        )}
      </div>

      <div className="card">
        <h2>Dependencies ({report.dependencies.length})</h2>
        {report.dependencies.length === 0 ? (
          <p>No dependencies were found in this repo.</p>
        ) : (
          <DependenciesList dependencies={report.dependencies} />
        )}
      </div>

      <div className="card">
        <h2>Dependency vulnerabilities{report.provisional ? " (not checked yet)" : ` (${report.vulnerabilities.length})`}</h2>
        {report.provisional ? (
          // Phase 16: the OSV check runs at assemble time, so a
          // provisional report has no vulnerability count to show.
          // Saying "0" here while the progress card below said
          // "Dependencies not checked yet" was a contradiction -
          // the count must not render before the check completes.
          <p>Dependencies haven&apos;t been checked for known flaws yet - this section fills in when the scan finishes.</p>
        ) : report.vulnerabilities.length === 0 ? (
          <p>No known vulnerabilities were found in the dependencies checked.</p>
        ) : (
          <VulnerabilitiesList vulnerabilities={report.vulnerabilities} />
        )}
      </div>

      <div className="card">
        <h2>Security posture ({report.posture.length})</h2>
        {report.posture.length === 0 ? (
          <p>No posture issues were found in the basic MVP checks.</p>
        ) : (
          <PostureList posture={report.posture} />
        )}
      </div>

      <div className="card">
        <h2>About this scan</h2>
        <ul>
          {report.limits.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
        {report.scanMode === "device" ? (
          <p className="small">
            API: the <a href={`/api/scan/${report.owner}/${report.repo}`}>full JSON report</a> runs a
            fresh scan on our server. This on-device report itself was never sent to our server.
          </p>
        ) : (
          <p className="small">
            API: <a href={`/api/scan/${report.owner}/${report.repo}`}>full JSON report for this repo</a> - same detail as this page, no sign-in.
          </p>
        )}
      </div>

      <McpSection compact />

      <p><a className="button-link" href="/">Scan another repo</a></p>
    </div>
  );
}
