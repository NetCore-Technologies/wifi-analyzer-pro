import { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowDown, ArrowUp, Download, FileJson,
  Info, RefreshCw, Save, ScanLine, ShieldAlert, Trash2, Wifi,
} from "lucide-react";
import {
  buildWirelessScanDiffCsv,
  compareWirelessSnapshots,
  createWirelessScanSnapshot,
  normaliseStoredWirelessScanSnapshot,
} from "../lib/wirelessScanComparison.js";

const STORAGE_PREFIX = "wifi-analyzer-pro.scan-baseline.v1:";
const SIGNAL_SHIFT_OPTIONS = [6, 10, 14, 18, 24];

function displayDate(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : "Unknown";
}

function download(name, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Metric({ label, value, detail, tone = "coral" }) {
  return (
    <div className={"wa-scan-diff-metric tone-" + tone}>
      <span>{label}</span><strong>{value}</strong><small>{detail}</small>
    </div>
  );
}

function statusLabel(item) {
  if (item.type === "added") return "NEWLY OBSERVED";
  if (item.type === "not-observed") return "NOT OBSERVED";
  if (item.type === "changed") return item.securityDowngrade ? "SECURITY DOWNGRADE" : "RADIO CHANGE";
  return "SIGNAL SHIFT";
}

export default function WirelessScanDiffPanel({
  networks = [],
  source = "unavailable",
  interfaceName = "",
  capturedAt = null,
  onScan,
  storageScope = "local",
}) {
  const [baseline, setBaseline] = useState(null);
  const [baselineLabel, setBaselineLabel] = useState("Office RF baseline");
  const [signalThreshold, setSignalThreshold] = useState(10);
  const [filter, setFilter] = useState("all");
  const [comparison, setComparison] = useState(null);
  const [storageError, setStorageError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const storageKey = STORAGE_PREFIX + encodeURIComponent(storageScope || "local");

  const currentSnapshot = useMemo(() => {
    if (source !== "live" || !Number.isFinite(Number(capturedAt)) || !Array.isArray(networks)) return null;
    try {
      return createWirelessScanSnapshot({
        source,
        networks,
        interfaceName,
        capturedAt,
        label: "Current scan",
      });
    } catch {
      return null;
    }
  }, [source, networks, interfaceName, capturedAt]);

  useEffect(() => {
    let active = true;
    try {
      const stored = window.localStorage.getItem(storageKey);
      if (!stored) {
        if (active) setStorageError("");
      } else {
        const restored = normaliseStoredWirelessScanSnapshot(JSON.parse(stored));
        if (active) {
          setBaseline(restored);
          setBaselineLabel(restored.label || "RF baseline");
          setStorageError("");
        }
      }
    } catch (error) {
      if (active) setStorageError(error.message || "Could not restore the browser-local baseline.");
    }
    return () => { active = false; };
  }, [storageKey]);

  const liveReady = source === "live" && currentSnapshot !== null;
  const baselineReady = Boolean(baseline && Array.isArray(baseline.records) && baseline.records.length > 0);
  const interfaceMismatch = Boolean(
    baselineReady && liveReady && baseline.interfaceName !== interfaceName
    && (baseline.interfaceName || interfaceName)
  );

  function captureBaseline() {
    setNotice("");
    setStorageError("");
    setComparison(null);
    if (!liveReady || !currentSnapshot?.records.length) {
      setStorageError("A successful live scan with valid BSSID records is required before capturing a baseline.");
      return;
    }
    try {
      const next = { ...currentSnapshot, label: baselineLabel.trim().slice(0, 80) || "RF baseline" };
      window.localStorage.setItem(storageKey, JSON.stringify(next));
      setBaseline(next);
      setBaselineLabel(next.label);
      setNotice("Saved " + next.recordCount + " BSSID record(s) to this browser's local baseline.");
    } catch (error) {
      setStorageError(error.message || "Browser storage is unavailable. No baseline was saved.");
    }
  }

  function clearBaseline() {
    try {
      window.localStorage.removeItem(storageKey);
      setBaseline(null);
      setComparison(null);
      setNotice("The local RF baseline was cleared from this browser.");
      setStorageError("");
    } catch (error) {
      setStorageError(error.message || "Could not clear the saved baseline.");
    }
  }

  function runComparison() {
    setNotice("");
    setStorageError("");
    setBusy(true);
    try {
      if (!baselineReady) throw new Error("Capture a live baseline before comparing scans.");
      if (!liveReady) throw new Error("A fresh live scan is required. Demo and cached preview data are excluded.");
      const result = compareWirelessSnapshots(baseline, currentSnapshot, { signalShiftThresholdDb: signalThreshold });
      setComparison({ ...result, comparedAt: new Date().toISOString() });
      setNotice("Compared " + baseline.recordCount + " baseline record(s) with " + currentSnapshot.recordCount + " current record(s).");
    } catch (error) {
      setStorageError(error.message || "Unable to compare the current scan.");
    } finally {
      setBusy(false);
    }
  }

  const rows = useMemo(() => {
    if (!comparison) return [];
    const records = [
      ...comparison.added.map(item => ({ ...item, type: "added", details: item.severity === "warning" ? "New BSSID advertises open or legacy security; verify its identity." : "BSSID not present in the saved baseline." })),
      ...comparison.notObserved.map(item => ({ ...item, type: "not-observed", details: "Previously observed BSSID was not present in this scan. It may simply be out of range or missed." })),
      ...comparison.changed.map(item => ({
        ...item,
        type: "changed",
        details: item.changes.map(change => change.label + ": " + String(change.before ?? "—") + " → " + String(change.after ?? "—")).join(" · ")
          + (item.securityDowngrade ? " · Advertised security level decreased." : ""),
      })),
    ];
    if (filter === "added") return records.filter(item => item.type === "added");
    if (filter === "not-observed") return records.filter(item => item.type === "not-observed");
    if (filter === "changed") return records.filter(item => item.type === "changed");
    if (filter === "security") return records.filter(item => item.type === "changed" && item.securityDowngrade);
    if (filter === "signal") {
      return comparison.signalShifts.map(item => ({
        ...item,
        type: "signal",
        rssi_dbm: item.currentRssiDbm,
        details: "Signal " + item.direction + " by " + Math.abs(item.deltaDb) + " dB (" + item.beforeRssiDbm + " → " + item.currentRssiDbm + " dBm).",
      }));
    }
    return records;
  }, [comparison, filter]);

  return (
    <div className="wa-scan-diff-workspace">
      <section className="wa-scan-diff-hero">
        <div className="wa-scan-diff-hero-copy">
          <div className="wa-scan-diff-eyebrow"><ScanLine size={14}/> RF CHANGE INTELLIGENCE · SNAPSHOT COMPARISON</div>
          <h2>See what changed in your wireless environment.</h2>
          <p>Capture a known-good live scan, then compare future observations to find newly seen BSSIDs, missing scan records, radio configuration changes and significant signal movement.</p>
          <div className="wa-scan-diff-meta">
            <span className={"wa-scan-diff-source " + (liveReady ? "live" : "preview")}><i/>{liveReady ? "LIVE SCAN AVAILABLE" : "LIVE SCAN REQUIRED"}</span>
            <span><Wifi size={12}/>{interfaceName || "No interface reported"}</span>
            <span><Activity size={12}/>{currentSnapshot ? currentSnapshot.recordCount + " valid BSSIDs" : "No current snapshot"}</span>
          </div>
        </div>
        <div className="wa-scan-diff-visual" aria-hidden="true">
          <div className="wa-scan-diff-orbit orbit-one"/><div className="wa-scan-diff-orbit orbit-two"/><div className="wa-scan-diff-orbit orbit-three"/>
          <div className="wa-scan-diff-orbit-core"><ScanLine size={24}/></div>
          <i className="node-one"/><i className="node-two"/><i className="node-three"/>
        </div>
      </section>

      <section className="wa-scan-diff-controls">
        <div className="wa-scan-diff-baseline">
          <div className="wa-scan-diff-baseline-icon"><Save size={17}/></div>
          <div className="wa-scan-diff-baseline-copy">
            <span>LOCAL BASELINE</span>
            <strong>{baselineReady ? baseline.label : "No baseline saved yet"}</strong>
            <small>{baselineReady ? displayDate(baseline.capturedAt) + " · " + baseline.recordCount + " BSSID records" : "Your baseline is stored only in this browser and account."}</small>
          </div>
          <span className={"wa-scan-diff-baseline-dot " + (baselineReady ? "saved" : "")}/>
        </div>
        <div className="wa-scan-diff-control-fields">
          <label><span>Baseline label</span><input value={baselineLabel} maxLength={80} onChange={event => setBaselineLabel(event.target.value)} placeholder="e.g. Office opening baseline"/></label>
          <label><span>Signal change threshold</span><select value={signalThreshold} onChange={event => setSignalThreshold(Number(event.target.value))}>{SIGNAL_SHIFT_OPTIONS.map(value => <option key={value} value={value}>{value} dB or more</option>)}</select></label>
        </div>
        <div className="wa-scan-diff-actions">
          <button type="button" className="primary" onClick={captureBaseline} disabled={!liveReady}><Save size={14}/> Save current as baseline</button>
          <button type="button" onClick={runComparison} disabled={!baselineReady || !liveReady || interfaceMismatch || busy}><ScanLine size={14}/>{busy ? "Comparing…" : "Compare current scan"}</button>
          <button type="button" onClick={onScan} disabled={!onScan} className="quiet"><RefreshCw size={13}/> Refresh scan</button>
          <button type="button" onClick={clearBaseline} disabled={!baselineReady} className="danger-quiet"><Trash2 size={13}/> Clear baseline</button>
        </div>
        {interfaceMismatch ? <div className="wa-scan-diff-warning"><AlertTriangle size={14}/><span>The saved baseline used <strong>{baseline.interfaceName}</strong>, while the current scan uses <strong>{interfaceName}</strong>. Capture a new baseline for this interface before comparing.</span></div> : null}
        {!liveReady ? <div className="wa-scan-diff-warning"><Info size={14}/><span>Demo and cached observations are excluded. Connect the local scanner and complete a fresh live scan before saving or comparing.</span></div> : null}
        {storageError ? <div className="wa-scan-diff-message error" role="alert">{storageError}</div> : null}
        {notice ? <div className="wa-scan-diff-message success" role="status">{notice}</div> : null}
        <div className="wa-scan-diff-privacy"><ShieldAlert size={13}/> Baseline records are stored in browser local storage for this signed-in username; they are not uploaded to the analyzer or shared with teammates.</div>
      </section>

      {baselineReady ? <section className="wa-scan-diff-snapshots">
        <div><span>BASELINE SNAPSHOT</span><strong>{baseline.recordCount} BSSIDs</strong><small>{displayDate(baseline.capturedAt)}{baseline.interfaceName ? " · " + baseline.interfaceName : ""}</small></div>
        <div className="wa-scan-diff-swap"><ScanLine size={16}/></div>
        <div><span>CURRENT SNAPSHOT</span><strong>{liveReady ? currentSnapshot.recordCount + " BSSIDs" : "Waiting for live scan"}</strong><small>{liveReady ? displayDate(currentSnapshot.capturedAt) + (currentSnapshot.interfaceName ? " · " + currentSnapshot.interfaceName : "") : "No live measurements available"}</small></div>
      </section> : null}

      {comparison ? <>
        <div className="wa-scan-diff-metrics">
          <Metric label="New BSSIDs" value={comparison.summary.added} detail="Not present in baseline" tone="coral"/>
          <Metric label="Not observed" value={comparison.summary.notObserved} detail="Previously seen; absent now" tone="violet"/>
          <Metric label="Radio changes" value={comparison.summary.changed} detail="SSID, band, channel, width or security" tone="amber"/>
          <Metric label="Signal shifts" value={comparison.summary.signalShifts} detail={signalThreshold + " dB threshold"} tone="mint"/>
          <Metric label="Security decreases" value={comparison.summary.securityDowngrades} detail="Advertised security rank" tone={comparison.summary.securityDowngrades ? "danger" : "mint"}/>
        </div>
        <section className="wa-scan-diff-results">
          <div className="wa-scan-diff-results-heading">
            <div><span>COMPARISON RESULTS</span><h3>Wireless changes</h3><p>Compared {displayDate(comparison.baseline.capturedAt)} with {displayDate(comparison.current.capturedAt)}</p></div>
            <div className="wa-scan-diff-export-actions">
              <button type="button" onClick={() => download("wifi-scan-comparison.json", JSON.stringify(comparison, null, 2), "application/json")}><FileJson size={13}/> JSON</button>
              <button type="button" onClick={() => download("wifi-scan-comparison.csv", buildWirelessScanDiffCsv(comparison), "text/csv;charset=utf-8")}><Download size={13}/> CSV</button>
            </div>
          </div>
          <div className="wa-scan-diff-filters">
            {[
              ["all", "All changes"], ["added", "New"], ["not-observed", "Not observed"],
              ["changed", "Radio changes"], ["signal", "Signal shifts"], ["security", "Security decreases"],
            ].map(([value, label]) => <button type="button" key={value} aria-pressed={filter === value} onClick={() => setFilter(value)}>{label}</button>)}
          </div>
          <div className="wa-scan-diff-table-wrap">
            <table className="wa-scan-diff-table">
              <thead><tr><th>Change</th><th>Access point</th><th>Band / channel</th><th>Signal</th><th>Details</th></tr></thead>
              <tbody>
                {rows.map((item, index) => {
                  const critical = item.securityDowngrade;
                  return <tr key={item.bssid + "-" + item.type + "-" + index}>
                    <td><span className={"wa-scan-diff-status " + (critical ? "critical" : item.type)}>{statusLabel(item)}</span></td>
                    <td><div className="wa-scan-diff-ap"><strong>{item.ssid || "Hidden network"}</strong><small>{item.bssid}</small></div></td>
                    <td>{item.band || "—"}{item.channel == null ? "" : " · Ch " + item.channel}</td>
                    <td>{item.rssi_dbm == null ? "—" : item.rssi_dbm + " dBm"}{item.deltaDb != null ? <small className={"wa-scan-diff-delta " + (item.deltaDb > 0 ? "stronger" : "weaker")}>{item.deltaDb > 0 ? <ArrowUp size={11}/> : <ArrowDown size={11}/>} {Math.abs(item.deltaDb)} dB</small> : item.signalDeltaDb != null && Math.abs(item.signalDeltaDb) >= signalThreshold ? <small className={"wa-scan-diff-delta " + (item.signalDeltaDb > 0 ? "stronger" : "weaker")}>{item.signalDeltaDb > 0 ? <ArrowUp size={11}/> : <ArrowDown size={11}/>} {Math.abs(item.signalDeltaDb)} dB</small> : null}</td>
                    <td className="details">{item.details || "No additional change details."}</td>
                  </tr>;
                })}
                {rows.length === 0 ? <tr><td colSpan="5" className="empty">{comparison.summary.added + comparison.summary.notObserved + comparison.summary.changed + comparison.summary.signalShifts === 0 ? "No material differences found between these snapshots." : "No records match this filter."}</td></tr> : null}
              </tbody>
            </table>
          </div>
          <div className="wa-scan-diff-note"><Info size={13}/>{comparison.note}</div>
        </section>
      </> : <section className="wa-scan-diff-empty">
        <div><ScanLine size={22}/></div>
        <strong>Build your first RF comparison</strong>
        <span>Run a live scan, save the current results as a baseline, then compare a later scan. Baselines survive page reloads in this browser.</span>
      </section>}
    </div>
  );
}
