import { useMemo } from "react";
import {
  Activity, AlertTriangle, CheckCircle2, CircleHelp, Download,
  FileJson, Info, RefreshCw, Shield, ShieldAlert, Signal,
  Wifi, XCircle, Zap,
} from "lucide-react";
import { buildWirelessAssuranceCsv, buildWirelessAssuranceReport } from "../lib/wirelessAssurance.js";

const STATUS = {
  pass: { label: "PASS", colour: "#56d6ae", Icon: CheckCircle2 },
  warning: { label: "REVIEW", colour: "#f2c36b", Icon: AlertTriangle },
  critical: { label: "CRITICAL", colour: "#ff7185", Icon: XCircle },
  insufficient: { label: "NO EVIDENCE", colour: "#a8b6ca", Icon: CircleHelp },
};

function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function EvidenceCard({ label, value, detail, Icon, tone = "coral" }) {
  return (
    <div className={"wa-assurance-evidence tone-" + tone}>
      <div className="wa-assurance-evidence-head"><span>{label}</span><i><Icon size={15}/></i></div>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function CheckCard({ check }) {
  const status = STATUS[check.status] || STATUS.insufficient;
  const Icon = status.Icon;
  return (
    <article className={"wa-assurance-check status-" + check.status}>
      <div className="wa-assurance-check-head">
        <span className="wa-assurance-check-icon"><Icon size={15}/></span>
        <div><h3>{check.title}</h3><small>{check.id.replaceAll("_", " ")}</small></div>
        <span className="wa-assurance-status">{status.label}</span>
      </div>
      <p>{check.detail}</p>
      <div className="wa-assurance-recommendation"><strong>Operator guidance</strong><span>{check.recommendation}</span></div>
    </article>
  );
}

export default function WirelessAssurancePanel({ networks = [], diagnostics = null, isLive = false, onScan, lastUpdated = null }) {
  const report = useMemo(() => buildWirelessAssuranceReport({
    networks,
    diagnostics,
    isLive,
  }), [networks, diagnostics, isLive]);

  const summary = report.summary;
  const evidence = report.evidence;
  const scanTime = lastUpdated ? new Date(lastUpdated).toLocaleString() : "Not available";

  return (
    <div className="wa-assurance-workspace">
      <section className="wa-assurance-hero">
        <div className="wa-assurance-hero-copy">
          <div className="wa-assurance-eyebrow"><Shield size={13}/> WIRELESS ASSURANCE · EVIDENCE-BASED</div>
          <h2>Know what your scan can prove.</h2>
          <p>Review advertised security, measured RF quality, channel reuse and host diagnostics. Every result includes its evidence and practical next step.</p>
          <div className="wa-assurance-hero-meta">
            <span className={"wa-assurance-source " + (isLive ? "live" : "preview")}><i/>{isLive ? "LIVE SCAN EVIDENCE" : "LIVE SCAN REQUIRED"}</span>
            <span>Last scan: {scanTime}</span>
          </div>
        </div>
        <div className="wa-assurance-hero-visual" aria-hidden="true">
          <div className="wa-assurance-radar-ring ring-a"/><div className="wa-assurance-radar-ring ring-b"/><div className="wa-assurance-radar-ring ring-c"/>
          <div className="wa-assurance-radar-sweep"/><div className="wa-assurance-radar-core"><Shield size={26}/></div>
          <span className="radar-node node-one"/><span className="radar-node node-two"/><span className="radar-node node-three"/>
        </div>
        <div className="wa-assurance-hero-actions">
          <button type="button" className="wa-assurance-scan" onClick={onScan}><RefreshCw size={14}/> {isLive ? "Refresh evidence" : "Run live scan"}</button>
          <button type="button" className="wa-assurance-export" disabled={!isLive} onClick={() => downloadFile("wifi-wireless-assurance.json", JSON.stringify(report, null, 2), "application/json")}><FileJson size={14}/> JSON</button>
          <button type="button" className="wa-assurance-export" disabled={!isLive} onClick={() => downloadFile("wifi-wireless-assurance.csv", buildWirelessAssuranceCsv(report), "text/csv;charset=utf-8")}><Download size={14}/> CSV</button>
        </div>
      </section>

      {!isLive ? <div className="wa-assurance-no-live" role="status"><Info size={16}/><div><strong>Audit is waiting for live measurements</strong><span>Demo observations are intentionally excluded. Connect the local analyzer and run a scan to populate the checks below.</span></div></div> : null}

      <div className="wa-assurance-summary">
        <EvidenceCard label="Passed checks" value={isLive ? summary.passed : "—"} detail="No threshold breach identified" Icon={CheckCircle2} tone="mint"/>
        <EvidenceCard label="Needs review" value={isLive ? summary.warnings : "—"} detail="Operator verification recommended" Icon={AlertTriangle} tone="amber"/>
        <EvidenceCard label="Critical findings" value={isLive ? summary.critical : "—"} detail="Prioritise before change" Icon={ShieldAlert} tone="coral"/>
        <EvidenceCard label="Evidence gaps" value={isLive ? summary.insufficient : "—"} detail="Not enough measured data" Icon={CircleHelp} tone="violet"/>
      </div>

      <div className="wa-assurance-evidence-strip">
        <div><span>ACCESS POINTS</span><strong>{isLive ? evidence.accessPoints : "—"}</strong></div>
        <div><span>RSSI MEASURED</span><strong>{isLive ? evidence.measuredRssi : "—"}<small>{isLive && evidence.accessPoints ? " / " + evidence.accessPoints : ""}</small></strong></div>
        <div><span>SNR MEASURED</span><strong>{isLive ? evidence.measuredSnr : "—"}</strong></div>
        <div><span>SECURITY KNOWN</span><strong>{isLive ? evidence.knownSecurity : "—"}<small>{isLive ? " / " + evidence.accessPoints : ""}</small></strong></div>
        <div><span>CHANNEL METADATA</span><strong>{isLive ? evidence.channelMetadata : "—"}</strong></div>
        <div><span>DIAGNOSTICS</span><strong>{isLive ? (evidence.latency ? "LATENCY" : "") + (evidence.latency && evidence.packetLoss ? " + " : "") + (evidence.packetLoss ? "LOSS" : "") || "MISSING" : "—"}</strong></div>
      </div>

      <div className="wa-assurance-section-heading">
        <div><span>ASSESSMENT RESULTS</span><h2>Control checks</h2><p>{isLive ? "Each check is derived from the latest live scan and diagnostic response." : "Checks will be evaluated when real observations are available."}</p></div>
        <span className="wa-assurance-check-count">{isLive ? summary.total + " CHECKS" : "NOT RUN"}</span>
      </div>
      <div className="wa-assurance-check-grid">
        {report.checks.map(check => <CheckCard key={check.id} check={check}/>)}
      </div>

      <section className="wa-assurance-band-panel">
        <div className="wa-assurance-section-heading">
          <div><span>RADIO INVENTORY</span><h2>Band distribution</h2><p>Access point counts and mean RSSI use observed records only.</p></div>
          <span className="wa-assurance-check-count">{isLive ? evidence.accessPoints + " BSS" : "NO DATA"}</span>
        </div>
        <div className="wa-assurance-band-grid">
          {report.bands.map(item => {
            const colour = item.band === "2.4GHz" ? "#ff8359" : item.band === "5GHz" ? "#56d6ae" : "#a78bfa";
            return <div className="wa-assurance-band-card" key={item.band}>
              <div><span className="wa-assurance-band-dot" style={{ background: colour }}/><strong>{item.band}</strong><b>{isLive ? item.accessPoints : "—"}</b></div>
              <div className="wa-assurance-band-track"><i style={{ width: isLive && evidence.accessPoints ? (item.accessPoints / evidence.accessPoints * 100) + "%" : "0%", background: colour }}/></div>
              <small>{isLive ? item.measuredRssi + " measured RSSI · mean " + (item.meanRssiDbm == null ? "—" : item.meanRssiDbm + " dBm") : "Waiting for live observations"}</small>
            </div>;
          })}
        </div>
      </section>

      <div className="wa-assurance-footnote"><Shield size={13}/><span>No composite health score is generated. Open-network findings use advertised scan metadata; channel reuse counts visible BSS records, not airtime; scanner flags are not proof of a rogue AP; SNR requires an actual noise-floor measurement.</span></div>
    </div>
  );
}
