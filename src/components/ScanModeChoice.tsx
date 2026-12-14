// Phase 26: the opt-in scan-mode choice, the optional token field,
// and the mode bar that lets the visitor change their mind.
//
// The choice is presented clearly before the first scan (Freddy's
// ruling: clear when they sign up for the service; there is no
// account, so first use is the moment). Server is the default in
// the sense that nothing runs until they pick, and picking server
// is the plain path. Nothing is pre-ticked. The preference is
// remembered in localStorage and reversible from the mode bar.
//
// The token is optional, memory-only, and never sent to
// GitSecure's server (see device-token.ts). The copy below says
// exactly that, in plain language.
"use client";

import { useState } from "react";
import { clearDeviceToken, hasDeviceToken, setDeviceToken } from "@/lib/device-token";
import type { ScanModePreference } from "@/lib/resume";

export function TokenField({ onChange }: { onChange?: () => void }) {
  const [value, setValue] = useState("");
  const [saved, setSaved] = useState(hasDeviceToken());
  return (
    <div className="token-field">
      <p className="small">
        <b>Optional: a GitHub token for bigger on-device scans.</b> Without one, GitHub allows
        about 60 requests an hour from your connection, which fits small repos. A token raises
        that to 5,000 an hour. If you add one, create a fine-grained token on GitHub limited to
        public repositories with read-only access, and paste it here.
      </p>
      <p className="small">
        Where it goes: only to GitHub, sent from your browser when your device fetches the repo.
        Where it never goes: GitSecure&apos;s server never receives it, and it is never stored.
        It lives in this tab&apos;s memory only and is gone when you close the tab or remove it below.
      </p>
      {saved ? (
        <p className="small">
          A token is saved for this tab.{" "}
          <button
            type="button"
            className="secondary"
            onClick={() => {
              clearDeviceToken();
              setSaved(false);
              setValue("");
              onChange?.();
            }}
          >
            Remove token
          </button>
        </p>
      ) : (
        <p className="token-row">
          <input
            type="password"
            autoComplete="off"
            placeholder="Paste a read-only GitHub token (optional)"
            aria-label="Optional GitHub token for bigger on-device scans"
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <button
            type="button"
            className="secondary"
            disabled={value.trim().length === 0}
            onClick={() => {
              setDeviceToken(value);
              setValue("");
              setSaved(hasDeviceToken());
              onChange?.();
            }}
          >
            Save for this tab
          </button>
        </p>
      )}
    </div>
  );
}

export function ScanModeChoice({
  owner,
  repo,
  onChoose,
}: {
  owner: string;
  repo: string;
  onChoose: (mode: ScanModePreference) => void;
}) {
  const [picked, setPicked] = useState<ScanModePreference | null>(null);
  return (
    <div>
      <p className="back-link"><a href="/">← Scan another repo</a></p>
      <h1>Scan {owner}/{repo}</h1>
      <div className="card" role="group" aria-label="Choose where the scan runs">
        <h2>Where should this scan run?</h2>
        <p>
          GitSecure can scan on our server, or on your device. The checks and the report are the
          same either way. You choose once, we remember it on this device, and you can change it
          anytime. Nothing runs until you pick.
        </p>
        <div className="mode-options">
          <label className={picked === "server" ? "mode-option picked" : "mode-option"}>
            <input
              type="radio"
              name="scan-mode"
              checked={picked === "server"}
              onChange={() => setPicked("server")}
            />
            <span>
              <b>On our server</b>
              <span className="mode-option-detail">
                The usual way. Our server downloads the repo, scans the current files and the full
                history, and shows the report. Works for repos of any size.
              </span>
            </span>
          </label>
          <label className={picked === "device" ? "mode-option picked" : "mode-option"}>
            <input
              type="radio"
              name="scan-mode"
              checked={picked === "device"}
              onChange={() => setPicked("device")}
            />
            <span>
              <b>On my device</b>
              <span className="mode-option-detail">
                Your browser downloads the current files from GitHub and scans them here, using your
                connection and your GitHub request quota. What it finds stays on your device and is
                never sent to our server. History is still checked by our server, because browsers
                cannot clone a repo, and the two halves join into the same report on your device.
                Big repos may not fit your GitHub quota; if that happens we will say so and offer
                the server scan instead, never a partial report dressed as complete.
              </span>
            </span>
          </label>
        </div>
        {picked === "device" ? <TokenField /> : null}
        <p>
          <button
            type="button"
            className="button-link"
            disabled={picked === null}
            onClick={() => picked && onChoose(picked)}
          >
            Start scan
          </button>
        </p>
      </div>
    </div>
  );
}

/** The reversible mode bar shown with a report (and while scanning):
 *  current mode in plain words, one control to switch for the next
 *  scan, and the token state when device mode is active. */
export function ScanModeBar({
  mode,
  onChange,
}: {
  mode: ScanModePreference;
  onChange: (mode: ScanModePreference) => void;
}) {
  const [, setTick] = useState(0);
  return (
    <div className="card mode-bar">
      <p className="small">
        Scan mode: <b>{mode === "device" ? "on your device" : "on our server"}</b>.{" "}
        {mode === "device" ? (
          <button type="button" className="secondary" onClick={() => onChange("server")}>
            Switch to server scans
          </button>
        ) : (
          <button type="button" className="secondary" onClick={() => onChange("device")}>
            Switch to on-device scans
          </button>
        )}{" "}
        <span className="muted">Applies to the next scan. Your choice is remembered on this device.</span>
      </p>
      {mode === "device" ? <TokenField onChange={() => setTick((t) => t + 1)} /> : null}
    </div>
  );
}
