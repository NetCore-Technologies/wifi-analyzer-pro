import { useState, useEffect, useRef, useCallback } from "react";
import {
  AreaChart, Area, BarChart, Bar, LineChart, Line,
  XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from "recharts";
import {
  Wifi, Activity, Globe, Zap, Monitor, Radio, Layers,
  Smartphone, BarChart2, Download, Bell, Bot, Map, Wrench, Code, Users, ClipboardList,
  RefreshCw, Shield, AlertTriangle, CheckCircle, XCircle, Info,
  Lock, Server, LayoutDashboard, ArrowDown, ArrowUp,
  Cpu, HardDrive, Thermometer, Database, Signal, Search,
  Settings, Gauge, Network, Eye, Rss, ScanLine, ChevronRight,
  Moon, Sun, Menu, X, Terminal, Package, Antenna, FileSearch, CreditCard,
  ChevronDown, LogOut, BellRing, Building2, PanelLeftClose
} from "lucide-react";
import { apiFetch } from "./lib/api.js";
import { createLiveStream } from "./lib/liveStream.js";
import { getScanSource } from "./lib/observationProvenance.js";
import FeatureWorkbench from "./components/FeatureWorkbench.jsx";
import PluginManagerPanel from "./components/PluginManagerPanel.jsx";
import FleetOverviewPanel from "./components/FleetOverviewPanel.jsx";
import RouterAgentConsole from "./components/RouterAgentConsole.jsx";
import PcapAnalyzer from "./components/PcapAnalyzer.jsx";
import TeamAccessPanel from "./components/TeamAccessPanel.jsx";
import SecurityAuditPanel from "./components/SecurityAuditPanel.jsx";
import AccountSecurityPanel from "./components/AccountSecurityPanel.jsx";
import WebhookDeliveryPanel from "./components/WebhookDeliveryPanel.jsx";
import BillingPanel from "./components/BillingPanel.jsx";
import { PhyTelemetryPanel, InterfaceTelemetryPanel } from "./components/LiveRadioPanels.jsx";
import TelemetryHistoryPanel from "./components/wifi/TelemetryHistoryPanel.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import { calculateInterfaceRates } from "./lib/telemetryMath.js";
import { appendLiveSignalSample, appendSpeedTestSample } from "./lib/measurementHistory.js";
import { selectObservationRows } from "./lib/observationRows.js";
import { useAuth } from "./auth/AuthContext.jsx";
import SiteAlertRulesPanel from "./components/SiteAlertRulesPanel.jsx";
import InteractiveFloorplanMapper from "./components/InteractiveFloorplanMapper.jsx";
import ChannelRecommendPanel from "./components/wifi/ChannelRecommendPanel.jsx";
import WirelessAssurancePanel from "./components/WirelessAssurancePanel.jsx";
import RogueAPPanel from "./components/wifi/RogueAPPanel.jsx";
import BandSteeringPanel from "./components/wifi/BandSteeringPanel.jsx";
import ClientExperienceWorkspace from "./components/ClientExperienceWorkspace.jsx";
import WirelessScanDiffPanel from "./components/WirelessScanDiffPanel.jsx";

const API_BASE = `${window.location.protocol}//${window.location.hostname}:199`;

const C = {
  bg: "#090c15", card: "#111624", card2: "#182235",
  border: "#29374d", borderHov: "#435775",
  cyan: "#ff8359", cyanFaint: "rgba(255,131,89,0.11)", cyanMid: "rgba(255,131,89,0.23)",
  purple: "#a78bfa", purpleFaint: "rgba(167,139,250,0.12)",
  green: "#56d6ae", greenFaint: "rgba(86,214,174,0.1)",
  yellow: "#f2c36b", yellowFaint: "rgba(242,195,107,0.1)",
  red: "#ff7185", redFaint: "rgba(255,113,133,0.1)",
  blue: "#79a9ff",
  text: "#f1f5fb", textSec: "#a8b6ca", muted: "#71829a",
};

const ANIM = `
  @keyframes fadeSlideIn {
    from { opacity: 0; transform: translateY(12px); }
    to   { opacity: 1; transform: translateY(0); }
  }
  @keyframes pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.35; }
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }
  @keyframes radarSweep {
    from { transform: rotate(0deg); }
    to   { transform: rotate(360deg); }
  }
  @keyframes ripple {
    0%   { transform: scale(0.8); opacity: 0.9; }
    100% { transform: scale(2.4); opacity: 0; }
  }
  @keyframes glow {
    0%, 100% { box-shadow: 0 0 6px rgba(255,131,89,0.4); }
    50%       { box-shadow: 0 0 18px rgba(255,131,89,0.8); }
  }
  @keyframes scanLine {
    0%   { transform: translateY(0); opacity: 0.9; }
    100% { transform: translateY(60px); opacity: 0; }
  }
  @keyframes slideInRight {
    from { opacity: 0; transform: translateX(24px); }
    to   { opacity: 1; transform: translateX(0); }
  }
  @keyframes countUp {
    from { opacity: 0; transform: scale(0.85); }
    to   { opacity: 1; transform: scale(1); }
  }
  @keyframes borderPulse {
    0%, 100% { border-color: rgba(255,131,89,0.3); }
    50%       { border-color: rgba(255,131,89,0.8); }
  }
  .anim-fade { animation: fadeSlideIn 0.35s ease both; }
  .anim-fade-d1 { animation: fadeSlideIn 0.35s 0.04s ease both; }
  .anim-fade-d2 { animation: fadeSlideIn 0.35s 0.08s ease both; }
  .anim-fade-d3 { animation: fadeSlideIn 0.35s 0.12s ease both; }
  .anim-fade-d4 { animation: fadeSlideIn 0.35s 0.16s ease both; }
  .anim-fade-d5 { animation: fadeSlideIn 0.35s 0.20s ease both; }
  .anim-slide-r { animation: slideInRight 0.3s ease both; }
  .hover-card:hover {
    border-color: ${C.borderHov} !important;
    transform: translateY(-1px);
    transition: all 0.18s;
  }
  .nav-btn:hover { background: rgba(255,131,89,0.06) !important; }
  .nav-btn.active { background: rgba(255,131,89,0.12) !important; border-left-color: ${C.cyan} !important; color: ${C.cyan} !important; }
`;

const NETWORKS = [
  { ssid:"ManitNet-AX3600", bssid:"A4:11:62:AA:BB:CC", rssi:-42, snr:45, ch:36, band:"5GHz",  sec:"WPA3", vendor:"Xiaomi",    wifi:"6",  rogue:false, clients:8, width:"80MHz" },
  { ssid:"ManitNet-6GHz",   bssid:"A4:11:62:AA:BB:DD", rssi:-45, snr:42, ch:37, band:"6GHz",  sec:"WPA3", vendor:"Xiaomi",    wifi:"6E", rogue:false, clients:2, width:"160MHz"},
  { ssid:"Optus_5G_Home",   bssid:"BC:EE:7B:11:22:33", rssi:-58, snr:28, ch:6,  band:"2.4GHz",sec:"WPA2", vendor:"Huawei",    wifi:"5",  rogue:false, clients:3, width:"20MHz" },
  { ssid:"ASUS_AX88U",      bssid:"E0:3F:49:CC:DD:EE", rssi:-65, snr:22, ch:100,band:"5GHz",  sec:"WPA3", vendor:"ASUS",      wifi:"6E", rogue:false, clients:5, width:"160MHz"},
  { ssid:"(hidden network)",bssid:"DE:AD:BE:EF:00:01",  rssi:-71, snr:14, ch:1,  band:"2.4GHz",sec:"Open", vendor:"Unknown",   wifi:"4",  rogue:true,  clients:0, width:"20MHz" },
  { ssid:"TPG-Home-WiFi",   bssid:"FC:EC:DA:44:55:66",  rssi:-74, snr:11, ch:11, band:"2.4GHz",sec:"WPA2", vendor:"TP-Link",   wifi:"5",  rogue:false, clients:2, width:"20MHz" },
  { ssid:"Neighbour_NBN",   bssid:"AA:BB:CC:77:88:99",  rssi:-79, snr:8,  ch:48, band:"5GHz",  sec:"WPA2", vendor:"Netgear",   wifi:"5",  rogue:false, clients:4, width:"40MHz" },
];

const DEVICES = [
  { name:"ThinkPad X1 C5",   mac:"A8:93:4A:11:22:33", ip:"192.168.1.10",  vendor:"Lenovo",       type:"Laptop",   rssi:-42, online:true,  bw:45.2, gw:false },
  { name:"Xiaomi AX10000",    mac:"A4:11:62:DD:EE:FF", ip:"192.168.1.1",   vendor:"Xiaomi",       type:"Router",   rssi:-18, online:true,  bw:0.4,  gw:true  },
  { name:"Pi 4B — AdGuard",   mac:"DC:A6:32:77:88:99", ip:"172.19.137.189",vendor:"Raspberry Pi", type:"Server",   rssi:-38, online:true,  bw:3.8,  gw:false },
  { name:"Galaxy Watch 6",    mac:"B4:EF:1C:44:55:66", ip:"192.168.1.11",  vendor:"Samsung",      type:"Wearable", rssi:-51, online:true,  bw:1.2,  gw:false },
  { name:"ESP32-S3 Cam",      mac:"CC:50:E3:AA:BB:CC", ip:"192.168.1.20",  vendor:"Espressif",    type:"IoT",      rssi:-67, online:true,  bw:0.8,  gw:false },
  { name:"Unknown Device",    mac:"DE:AD:BE:EF:CA:FE", ip:"192.168.1.99",  vendor:"???",          type:"Unknown",  rssi:-81, online:false, bw:0,    gw:false },
];

function toUiNetwork(network) {
  const rssi = network?.rssi == null ? null : Number(network.rssi);
  const snr = network?.snr == null ? null : Number(network.snr);
  const width = network?.width_mhz ?? network?.width ?? null;
  return {
    ...network,
    ssid: typeof network?.ssid === "string" ? network.ssid : "",
    bssid: typeof network?.bssid === "string" ? network.bssid : "",
    band: network?.band || "Unknown",
    ch: network?.channel ?? network?.ch ?? null,
    sec: network?.security ?? network?.sec ?? "Unknown",
    width: width == null ? "—" : (typeof width === "number" ? `${width}MHz` : String(width)),
    wifi: network?.wifi_generation ?? network?.wifi ?? "Unknown",
    clients: network?.clients ?? "—",
    vendor: network?.vendor || "Unknown",
    rssi: Number.isFinite(rssi) ? rssi : null,
    snr: Number.isFinite(snr) ? snr : null,
    rogue: network?.rogue === true,
  };
}

function toUiDevice(device) {
  return {
    ...device,
    name: device?.hostname || device?.name || device?.ip || "Unknown host",
    ip: device?.ip || "—",
    mac: device?.mac || "—",
    vendor: device?.vendor || "Unknown vendor",
    type: device?.type || "Unknown",
    online: typeof device?.online === "boolean" ? device.online : null,
    bw: device?.bw == null ? null : Number(device.bw),
    rssi: device?.rssi == null ? null : Number(device.rssi),
    gw: typeof device?.gw === "boolean" ? device.gw : false,
  };
}

const s = {
  flex: {display:"flex"},
  col:  {display:"flex",flexDirection:"column"},
  row:  {display:"flex",alignItems:"center"},
  bet:  {display:"flex",alignItems:"center",justifyContent:"space-between"},
  cen:  {display:"flex",alignItems:"center",justifyContent:"center"},
  card: {background:C.card,border:`1px solid ${C.border}`,borderRadius:10,padding:"14px 16px",transition:"all 0.18s"},
  mono: {fontFamily:"'Courier New',Courier,monospace",fontSize:12},
  badge:(col)=>({background:col+"22",color:col,fontSize:10,fontWeight:700,padding:"2px 7px",borderRadius:4,letterSpacing:0.5,whiteSpace:"nowrap"}),
};

function AnimatedBars({ rssi }) {
  const pct = Math.max(0,Math.min(100,((rssi+100)/70)*100));
  const col = rssi>-55?C.green:rssi>-70?C.yellow:C.red;
  return (
    <div style={{...s.row,gap:6}}>
      <div style={{width:56,height:5,background:C.border,borderRadius:3,overflow:"hidden"}}>
        <div style={{width:`${pct}%`,height:"100%",background:col,borderRadius:3,transition:"width 0.6s cubic-bezier(.4,0,.2,1)"}}/>
      </div>
      <span style={{...s.mono,color:col,minWidth:34,fontSize:11}}>{rssi}</span>
    </div>
  );
}

function PulseDot({ col = C.green, size = 7 }) {
  return (
    <div style={{position:"relative",width:size,height:size,flexShrink:0}}>
      <div style={{position:"absolute",inset:0,borderRadius:"50%",background:col,animation:"pulse 1.4s ease-in-out infinite"}}/>
    </div>
  );
}

function Stat({ label, value, sub, col = C.cyan, Icon, delay = 0 }) {
  return (
    <div className={`hover-card anim-fade-d${delay}`}
      style={{...s.card,...s.col,gap:6}}>
      <div style={{...s.bet}}>
        <span style={{fontSize:10,color:C.muted,letterSpacing:0.8,fontWeight:600}}>{label.toUpperCase()}</span>
        {Icon && <Icon size={13} color={col} />}
      </div>
      <span style={{fontSize:22,fontWeight:700,color:col,letterSpacing:-0.5,animation:"countUp 0.4s ease both"}}>{value}</span>
      {sub && <span style={{fontSize:11,color:C.textSec}}>{sub}</span>}
    </div>
  );
}

function SHdr({ title, sub, right }) {
  return (
    <div style={{...s.bet,marginBottom:12}}>
      <div>
        <div style={{fontSize:14,fontWeight:600,color:C.text}}>{title}</div>
        {sub && <div style={{fontSize:11,color:C.muted,marginTop:1}}>{sub}</div>}
      </div>
      {right}
    </div>
  );
}

function Tag({ text, col }) {
  return <span style={s.badge(col)}>{text}</span>;
}

function RadarWidget({ scanning }) {
  return (
    <div style={{position:"relative",width:48,height:48,flexShrink:0}}>
      <svg width="48" height="48" viewBox="0 0 48 48" style={{position:"absolute",inset:0}}>
        <circle cx="24" cy="24" r="21" fill="none" stroke={C.cyanMid} strokeWidth="1"/>
        <circle cx="24" cy="24" r="14" fill="none" stroke={C.cyanMid} strokeWidth="0.7"/>
        <circle cx="24" cy="24" r="7"  fill="none" stroke={C.cyanMid} strokeWidth="0.5"/>
        <line x1="3" y1="24" x2="45" y2="24" stroke={C.border} strokeWidth="0.5"/>
        <line x1="24" y1="3" x2="24" y2="45" stroke={C.border} strokeWidth="0.5"/>
      </svg>
      {scanning && (
        <svg width="48" height="48" viewBox="0 0 48 48"
          style={{position:"absolute",inset:0,transformOrigin:"24px 24px",animation:"radarSweep 1.6s linear infinite"}}>
          <defs>
            <linearGradient id="sweepGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor={C.cyan} stopOpacity="0"/>
              <stop offset="100%" stopColor={C.cyan} stopOpacity="0.55"/>
            </linearGradient>
          </defs>
          <path d="M24,24 L24,3 A21,21,0,0,1,44,24 Z" fill="url(#sweepGrad)"/>
          <line x1="24" y1="24" x2="24" y2="3" stroke={C.cyan} strokeWidth="1.2"/>
        </svg>
      )}
      <div style={{position:"absolute",inset:0,...s.cen}}>
        <div style={{width:5,height:5,borderRadius:"50%",background:C.cyan,animation:"pulse 1s ease-in-out infinite"}}/>
      </div>
    </div>
  );
}

function Toast({ toasts, dismiss }) {
  return (
    <div style={{position:"fixed",top:16,right:16,zIndex:999,...s.col,gap:8}}>
      {toasts.map(t => (
        <div key={t.id} className="anim-slide-r"
          style={{...s.row,gap:10,padding:"10px 14px",background:C.card2,
            border:`1px solid ${t.col}44`,borderRadius:8,boxShadow:`0 4px 20px rgba(0,0,0,0.4)`,
            minWidth:260,maxWidth:340}}>
          <t.Icon size={13} color={t.col} style={{flexShrink:0}}/>
          <span style={{fontSize:12,color:C.text,flex:1}}>{t.msg}</span>
          <button onClick={()=>dismiss(t.id)} style={{background:"none",border:"none",color:C.muted,cursor:"pointer",padding:0}}>
            <X size={12}/>
          </button>
        </div>
      ))}
    </div>
  );
}

function DashboardPanel({ networks: netsProp, devices: devsProp, diag, alertsProp = [], isLive = false, onNavigate, onScan, lastUpdated }) {
  const [activeBand, setActiveBand] = useState("all");
  const devs = Array.isArray(devsProp) ? devsProp : [];
  const liveNets = Array.isArray(netsProp) ? netsProp : [];
  const onlineCount = devs.filter(device => device.online === true).length;
  const offlineCount = devs.filter(device => device.online === false).length;
  const knownDeviceCount = onlineCount + offlineCount;
  const measured = liveNets.filter(network => network.rssi != null && Number.isFinite(Number(network.rssi)));
  const meanRssi = measured.length ? Math.round(measured.reduce((sum, network) => sum + Number(network.rssi), 0) / measured.length) : null;
  const strongest = measured.length ? [...measured].sort((a, b) => Number(b.rssi) - Number(a.rssi))[0] : null;
  const weakest = measured.length ? [...measured].sort((a, b) => Number(a.rssi) - Number(b.rssi))[0] : null;
  const bandOrder = ["2.4GHz", "5GHz", "6GHz"];
  const bandColours = { "2.4GHz": C.cyan, "5GHz": C.green, "6GHz": C.purple, Unknown: C.muted };
  const bandData = bandOrder.map(band => {
    const records = liveNets.filter(network => network.band === band);
    const valid = records.filter(network => network.rssi != null && Number.isFinite(Number(network.rssi)));
    return {
      band,
      short: band.replace("GHz", ""),
      count: records.length,
      measured: valid.length,
      mean: valid.length ? Math.round(valid.reduce((sum, network) => sum + Number(network.rssi), 0) / valid.length) : null,
      colour: bandColours[band],
    };
  });
  const knownBands = bandOrder.reduce((sum, band) => sum + bandData.find(item => item.band === band).count, 0);
  const securityData = [
    { label: "WPA3", count: liveNets.filter(network => /wpa3/i.test(String(network.security || network.sec || ""))).length, colour: C.green },
    { label: "WPA2", count: liveNets.filter(network => /wpa2/i.test(String(network.security || network.sec || ""))).length, colour: C.cyan },
    { label: "Open / other", count: liveNets.filter(network => !/wpa[23]/i.test(String(network.security || network.sec || ""))).length, colour: C.yellow },
  ];
  const shownNetworks = liveNets
    .filter(network => activeBand === "all" || network.band === activeBand)
    .sort((a, b) => {
      const left = a.rssi == null ? -Infinity : Number(a.rssi);
      const right = b.rssi == null ? -Infinity : Number(b.rssi);
      return right - left;
    })
    .slice(0, 8);
  const flowHeight = Math.max(270, shownNetworks.length * 43 + 30);
  const latency = diag?.latency_ms == null ? null : Number(diag.latency_ms);
  const loss = diag?.packet_loss_pct == null ? null : Number(diag.packet_loss_pct);
  const validLatency = Number.isFinite(latency) && latency >= 0 ? latency : null;
  const validLoss = Number.isFinite(loss) && loss >= 0 ? loss : null;
  const formatDbm = value => value == null ? "—" : `${value} dBm`;
  const updateLabel = lastUpdated ? new Date(lastUpdated).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "Awaiting first scan";
  const navigate = target => onNavigate?.(target);

  return (
    <div className="wa-observability-dashboard">
      <div className="wa-dashboard-toolbar">
        <div className="wa-dashboard-context">
          <span className="wa-context-icon"><Wifi size={15}/></span>
          <div><strong>Wireless environment</strong><span>{isLive ? "Live adapter observations" : "Preview environment · no live scan connected"}</span></div>
          <span className={"wa-dashboard-source "+(isLive ? "is-live" : "is-demo")}><i/>{isLive ? "LIVE SCAN" : "DEMO PREVIEW"}</span>
        </div>
        <div className="wa-dashboard-toolbar-actions">
          <span className="wa-dashboard-updated"><Activity size={12}/>{updateLabel}</span>
          <button type="button" className="wa-dashboard-quiet-action" onClick={() => navigate("wireless")}><Layers size={13}/> All networks</button>
          <button type="button" className="wa-dashboard-primary-action" onClick={onScan}><RefreshCw size={13}/> Run scan</button>
        </div>
      </div>

      <div className="wa-observe-kpis">
        <div className="wa-observe-kpi kpi-coral">
          <div className="wa-kpi-heading"><span>OBSERVED ACCESS POINTS</span><span className="wa-kpi-icon"><Wifi size={15}/></span></div>
          <strong>{isLive ? liveNets.length : "—"}</strong>
          <div className="wa-kpi-foot"><span>{isLive ? `${measured.length} with measured signal` : "Connect a live scanner"}</span><span className="wa-kpi-symbol">↗</span></div>
          <div className="wa-kpi-spark spark-coral"><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/></div>
        </div>
        <div className="wa-observe-kpi kpi-mint">
          <div className="wa-kpi-heading"><span>AVERAGE SIGNAL</span><span className="wa-kpi-icon"><Signal size={15}/></span></div>
          <strong>{formatDbm(isLive ? meanRssi : null)}</strong>
          <div className="wa-kpi-foot"><span>{strongest ? `Best: ${strongest.ssid || strongest.bssid || "Access point"}` : "No RSSI samples yet"}</span><span className="wa-kpi-symbol">⌁</span></div>
          <div className="wa-kpi-spark spark-mint"><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/></div>
        </div>
        <div className="wa-observe-kpi kpi-violet">
          <div className="wa-kpi-heading"><span>CONNECTED DEVICES</span><span className="wa-kpi-icon"><Smartphone size={15}/></span></div>
          <strong>{isLive ? onlineCount : "—"}</strong>
          <div className="wa-kpi-foot"><span>{isLive ? `${offlineCount} offline · ${devs.length - knownDeviceCount} unknown` : "Device discovery unavailable"}</span><span className="wa-kpi-symbol">⌁</span></div>
          <div className="wa-kpi-spark spark-violet"><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/></div>
        </div>
        <div className="wa-observe-kpi kpi-amber">
          <div className="wa-kpi-heading"><span>GATEWAY LATENCY</span><span className="wa-kpi-icon"><Zap size={15}/></span></div>
          <strong>{validLatency == null ? "—" : `${validLatency.toFixed(0)}<small>ms</small>`}</strong>
          <div className="wa-kpi-foot"><span>{validLoss == null ? "Packet loss not reported" : `${validLoss}% measured packet loss`}</span><span className="wa-kpi-symbol">⌁</span></div>
          <div className="wa-kpi-spark spark-amber"><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/></div>
        </div>
      </div>

      <div className="wa-observe-grid">
        <section className="wa-observe-main-column">
          <div className="wa-surface wa-flow-panel">
            <div className="wa-surface-header">
              <div className="wa-surface-title">
                <span className="wa-surface-icon coral"><Network size={15}/></span>
                <div><h2>RF landscape</h2><p>Observed bands and nearby access points · grouped by scan metadata</p></div>
              </div>
              <div className="wa-surface-tools">
                <span className="wa-mini-live"><i/> {isLive ? "LIVE" : "PREVIEW"}</span>
                <button type="button" className="wa-surface-action" onClick={() => navigate("viz")}>Explore RF <ChevronRight size={13}/></button>
              </div>
            </div>
            <div className="wa-flow-legend">
              {bandOrder.map(band => <span key={band}><i style={{ background: bandColours[band] }}/>{band}<b>{isLive ? bandData.find(item => item.band === band).count : "—"}</b></span>)}
              <div className="wa-flow-filter">
                {["all", ...bandOrder].map(band => <button type="button" key={band} aria-pressed={activeBand === band} onClick={() => setActiveBand(band)}>{band === "all" ? "All bands" : band.replace("GHz", "")}</button>)}
              </div>
            </div>
            {isLive && shownNetworks.length > 0 ? <div className="wa-flow-map" style={{ minHeight: flowHeight }}>
              <div className="wa-flow-column-labels"><span>RADIO BAND</span><span>OBSERVED ACCESS POINT</span><span>SIGNAL</span></div>
              <svg className="wa-flow-lines" viewBox={`0 0 820 ${flowHeight}`} preserveAspectRatio="none" aria-hidden="true">
                <defs>
                  <linearGradient id="waFlowCoral" x1="0" x2="1"><stop offset="0%" stopColor={C.cyan} stopOpacity=".16"/><stop offset="100%" stopColor={C.cyan} stopOpacity=".66"/></linearGradient>
                  <linearGradient id="waFlowMint" x1="0" x2="1"><stop offset="0%" stopColor={C.green} stopOpacity=".13"/><stop offset="100%" stopColor={C.green} stopOpacity=".66"/></linearGradient>
                  <linearGradient id="waFlowViolet" x1="0" x2="1"><stop offset="0%" stopColor={C.purple} stopOpacity=".15"/><stop offset="100%" stopColor={C.purple} stopOpacity=".66"/></linearGradient>
                </defs>
                {shownNetworks.map((network,index)=>{
                  const y=45+index*43;
                  const gradient=network.band==="2.4GHz"?"url(#waFlowCoral)":network.band==="5GHz"?"url(#waFlowMint)":network.band==="6GHz"?"url(#waFlowViolet)":"#71829a";
                  return <g key={network.bssid || network.ssid || index}>
                    <path d={`M 95 ${y} C 205 ${y}, 228 ${y}, 324 ${y} S 425 ${y}, 542 ${y}`} stroke={gradient} strokeWidth="12" fill="none" strokeLinecap="round" opacity=".22"/>
                    <path className="wa-flow-ribbon" d={`M 95 ${y} C 205 ${y}, 228 ${y}, 324 ${y} S 425 ${y}, 542 ${y}`} stroke={gradient} strokeWidth="2" fill="none" strokeLinecap="round"/>
                  </g>;
                })}
              </svg>
              <div className="wa-flow-rows">
                {shownNetworks.map((network,index)=>{
                  const colour=bandColours[network.band] || C.muted;
                  const rssi=network.rssi == null ? null : Number(network.rssi);
                  const strength=rssi == null ? 0 : Math.max(0,Math.min(100,(rssi+100)/70*100));
                  return <div className="wa-flow-row" key={network.bssid || network.ssid || index}>
                    <div className="wa-flow-band"><span style={{ background: colour }}/>{network.band || "Unknown"}</div>
                    <div className="wa-flow-ap">
                      <span className="wa-flow-ap-icon" style={{ borderColor: colour+"55", color: colour }}><Wifi size={14}/></span>
                      <span className="wa-flow-ap-copy"><strong>{network.ssid || "Hidden network"}</strong><small>{network.bssid || "BSSID not reported"} · Ch {network.ch ?? "—"} · {network.width || "Width n/r"}</small></span>
                      {network.rogue === true && <span className="wa-flow-flag">REVIEW</span>}
                    </div>
                    <div className="wa-flow-signal">
                      <div className="wa-flow-signal-track"><i style={{ width: `${strength}%`, background: colour }}/></div>
                      <strong style={{ color: colour }}>{rssi == null ? "—" : `${rssi} dBm`}</strong>
                    </div>
                  </div>;
                })}
              </div>
            </div> : <div className="wa-flow-empty">
              <div className="wa-flow-empty-orbit"><Wifi size={23}/></div>
              <strong>{isLive ? "No access points in this band" : "Waiting for live RF observations"}</strong>
              <span>{isLive ? "Choose another band or run a fresh scan to inspect nearby BSS records." : "The dashboard will map actual access points, their reported bands and measured RSSI after a live scan."}</span>
              {!isLive && <button type="button" onClick={onScan}><RefreshCw size={13}/> Run live scan</button>}
            </div>}
            <div className="wa-flow-disclaimer"><Info size={12}/> Links group BSS records by reported band; they do not represent packet routes, propagation paths or coverage predictions.</div>
          </div>

          <div className="wa-observe-bottom-grid">
            <section className="wa-surface wa-mini-chart-card">
              <div className="wa-surface-header compact">
                <div className="wa-surface-title"><span className="wa-surface-icon mint"><Radio size={14}/></span><div><h2>Radio distribution</h2><p>Observed BSS records by band</p></div></div>
                <button type="button" className="wa-surface-action icon-only" onClick={() => navigate("wireless")} aria-label="Open wireless details"><ChevronRight size={14}/></button>
              </div>
              {isLive && knownBands > 0 ? <div className="wa-band-bars">
                {bandData.map(item=><div key={item.band} className="wa-band-bar-row">
                  <span>{item.band}</span><div><i style={{ width: `${item.count/knownBands*100}%`, background: item.colour }}/></div><strong>{item.count}</strong>
                </div>)}
                <div className="wa-band-total">{knownBands} band-classified BSS records <span>· not airtime utilisation</span></div>
              </div> : <div className="wa-mini-empty">Live band observations will appear here after scanning.</div>}
            </section>
            <section className="wa-surface wa-mini-chart-card">
              <div className="wa-surface-header compact">
                <div className="wa-surface-title"><span className="wa-surface-icon violet"><Activity size={14}/></span><div><h2>Signal readings</h2><p>RSSI from the latest scan</p></div></div>
                <button type="button" className="wa-surface-action icon-only" onClick={() => navigate("signal")} aria-label="Open signal history"><ChevronRight size={14}/></button>
              </div>
              {isLive && measured.length > 0 ? <div className="wa-rssi-summary">
                <div><span>STRONGEST</span><strong>{formatDbm(strongest ? Number(strongest.rssi) : null)}</strong><small>{strongest?.ssid || strongest?.bssid || "—"}</small></div>
                <div><span>WEAKEST</span><strong>{formatDbm(weakest ? Number(weakest.rssi) : null)}</strong><small>{weakest?.ssid || weakest?.bssid || "—"}</small></div>
                <div><span>MEASURED</span><strong>{measured.length}<small> / {liveNets.length}</small></strong><small>Access points with RSSI</small></div>
              </div> : <div className="wa-mini-empty">No measured RSSI values are available yet.</div>}
            </section>
            <section className="wa-surface wa-mini-chart-card">
              <div className="wa-surface-header compact">
                <div className="wa-surface-title"><span className="wa-surface-icon amber"><Gauge size={14}/></span><div><h2>Connectivity</h2><p>Latest host diagnostic</p></div></div>
                <button type="button" className="wa-surface-action icon-only" onClick={() => navigate("diagnostics")} aria-label="Open diagnostics"><ChevronRight size={14}/></button>
              </div>
              <div className="wa-connectivity-stats">
                <div><span>LATENCY</span><strong>{validLatency == null ? "—" : `${validLatency.toFixed(1)}<small> ms</small>`}</strong></div>
                <div><span>PACKET LOSS</span><strong>{validLoss == null ? "—" : `${validLoss.toFixed(1)}<small>%</small>`}</strong></div>
              </div>
              <div className="wa-connectivity-note">{diag ? "Values reported by the latest diagnostics response." : "Run a diagnostic to collect latency and packet-loss measurements."}</div>
            </section>
          </div>
        </section>

        <aside className="wa-observe-side-column">
          <section className="wa-surface wa-events-panel">
            <div className="wa-surface-header">
              <div className="wa-surface-title"><span className="wa-surface-icon coral"><Bell size={14}/></span><div><h2>Event stream</h2><p>Current scan observations</p></div></div>
              <span className="wa-event-count">{alertsProp.length}</span>
            </div>
            <div className="wa-event-list">
              {alertsProp.slice(0,5).map((alert,index)=>{
                const tone=alert.type==="danger"?"danger":alert.type==="warning"?"warning":"info";
                const Icon=tone==="danger"?AlertTriangle:tone==="warning"?AlertTriangle:Info;
                return <div className="wa-event-item" key={String(alert.time)+"-"+index}>
                  <span className={"wa-event-icon "+tone}><Icon size={13}/></span>
                  <div><strong>{alert.msg}</strong><small>{alert.time || "Latest scan"}</small></div>
                </div>;
              })}
              {alertsProp.length===0 && <div className="wa-event-empty"><span><CheckCircle size={17}/></span><strong>No current scan hints</strong><small>Persistent monitoring and incident history are available in the Alerts workspace.</small></div>}
            </div>
            <button type="button" className="wa-panel-footer-link" onClick={() => navigate("alerts")}>Open alert centre <ChevronRight size={13}/></button>
          </section>

          <section className="wa-surface wa-health-panel">
            <div className="wa-surface-header">
              <div className="wa-surface-title"><span className="wa-surface-icon mint"><Shield size={14}/></span><div><h2>Security mix</h2><p>Observed advertised security modes</p></div></div>
              <button type="button" className="wa-surface-action icon-only" onClick={() => navigate("wireless")} aria-label="Review observed networks"><ChevronRight size={14}/></button>
            </div>
            {isLive && liveNets.length > 0 ? <div className="wa-security-breakdown">
              {securityData.map(item=><div className="wa-security-row" key={item.label}>
                <div><span>{item.label}</span><strong>{item.count}</strong></div>
                <div className="wa-security-track"><i style={{ width: `${item.count/liveNets.length*100}%`, background: item.colour }}/></div>
              </div>)}
              <small>Classified from scan security fields; unknown modes are grouped under Open / other.</small>
            </div> : <div className="wa-mini-empty">Security mix appears when live BSS metadata is available.</div>}
          </section>

          <section className="wa-surface wa-devices-panel">
            <div className="wa-surface-header">
              <div className="wa-surface-title"><span className="wa-surface-icon violet"><Smartphone size={14}/></span><div><h2>Device availability</h2><p>LAN discovery status</p></div></div>
              <button type="button" className="wa-surface-action icon-only" onClick={() => navigate("devices")} aria-label="Open device inventory"><ChevronRight size={14}/></button>
            </div>
            {isLive ? <div className="wa-device-availability">
              <div className="wa-device-total"><strong>{devs.length}</strong><span>reported devices</span></div>
              <div className="wa-device-stacks"><i style={{ width: devs.length ? `${onlineCount/devs.length*100}%` : "0%" }}/><i style={{ width: devs.length ? `${offlineCount/devs.length*100}%` : "0%" }}/></div>
              <div className="wa-device-legend"><span><i className="online"/>Online <b>{onlineCount}</b></span><span><i className="offline"/>Offline <b>{offlineCount}</b></span><span><i className="unknown"/>Unknown <b>{devs.length-knownDeviceCount}</b></span></div>
            </div> : <div className="wa-mini-empty">Live device inventory is not connected.</div>}
          </section>

          <section className="wa-surface wa-band-health-panel">
            <div className="wa-surface-header compact">
              <div className="wa-surface-title"><span className="wa-surface-icon amber"><Radio size={14}/></span><div><h2>Radio bands</h2><p>Current observations</p></div></div>
            </div>
            <div className="wa-band-health-list">
              {bandData.map(item=><div className="wa-band-health-row" key={item.band}>
                <span className="wa-band-health-dot" style={{ background: item.colour }}/><span>{item.band}</span><strong>{isLive ? item.count : "—"}</strong>
              </div>)}
            </div>
          </section>
        </aside>
      </div>
      <div className="wa-dashboard-footer">
        <span><Shield size={12}/> Measurements stay on this analyzer unless an external integration is configured.</span>
        <span>Signal Pulse · Local-first network observability</span>
      </div>
    </div>
  );
}


function WirelessPanel({ networks: netsProp, isLive = false }) {
  const [filter,setFilter]=useState("");
  const [sort,setSort]=useState("rssi");
  const NETS = Array.isArray(netsProp) ? netsProp : NETWORKS;
  const nets=[...NETS]
    .filter(n=>(n.ssid||"").toLowerCase().includes(filter.toLowerCase())||(n.bssid||"").toLowerCase().includes(filter.toLowerCase()))
    .sort((a,b)=>sort==="rssi"?(Number(b.rssi??-Infinity)-Number(a.rssi??-Infinity)):sort==="snr"?(Number(b.snr??-Infinity)-Number(a.snr??-Infinity)):Number(a.ch??0)-Number(b.ch??0));
  const observedChannels=[...new Set(NETS.filter(n=>n.band&&Number(n.ch)>0).map(n=>`${n.band}:${Number(n.ch)}`))]
    .map(value=>{const [band,channel]=value.split(":");return {band,channel:Number(channel),count:NETS.filter(n=>n.band===band&&Number(n.ch)===Number(channel)).length};})
    .sort((a,b)=>a.count-b.count||a.band.localeCompare(b.band)||a.channel-b.channel);
  const leastObserved=observedChannels[0]||null;
  const measuredRssi=NETS.filter(n=>n.rssi!=null&&Number.isFinite(Number(n.rssi)));
  return (
    <div style={{...s.col,gap:14}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
        <Stat label="BSS records" value={NETS.length} sub={`${NETS.filter(n=>n.band==="2.4GHz").length}×2.4 · ${NETS.filter(n=>n.band==="5GHz").length}×5 · ${NETS.filter(n=>n.band==="6GHz").length}×6 GHz`} col={C.cyan} Icon={Wifi} delay={1}/>
        <Stat label="Scanner flags" value={NETS.filter(n=>n.rogue===true).length} sub="Candidate metadata only; verify BSSIDs manually" col={C.yellow} Icon={Shield} delay={2}/>
        <Stat label="Least observed" value={leastObserved?`Ch ${leastObserved.channel} · ${leastObserved.band}`:"—"} sub={leastObserved?`${leastObserved.count} BSS observations; not airtime utilisation`:"No channel observations"} col={C.green} Icon={ScanLine} delay={3}/>
        <Stat label="Strongest" value={measuredRssi.length?`${Math.max(...measuredRssi.map(n=>Number(n.rssi)))} dBm`:"—"} sub={measuredRssi.length?([...measuredRssi].sort((a,b)=>Number(b.rssi)-Number(a.rssi))[0]?.ssid||"Observed BSS"):"No signal measurement"} col={C.purple} Icon={Rss} delay={4}/>
      </div>
      <div className="anim-fade-d2" style={s.card}>
        <div style={{...s.bet,marginBottom:12}}>
          <SHdr title={isLive?"Observed Wi-Fi scan":"Wi-Fi scan demo preview"} sub={isLive?`${nets.length} observed BSS records · local scanner`:`${nets.length} illustrative records · not live RF observations`}/>
          <div style={{...s.row,gap:8}}>
            <div style={{...s.row,gap:6,background:C.card2,border:`1px solid ${C.border}`,borderRadius:7,padding:"5px 10px"}}>
              <Search size={12} color={C.muted}/>
              <input value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter..."
                style={{background:"none",border:"none",outline:"none",color:C.text,fontSize:12,width:100}}/>
            </div>
            <select value={sort} onChange={e=>setSort(e.target.value)}
              style={{background:C.card2,border:`1px solid ${C.border}`,borderRadius:7,padding:"5px 8px",color:C.textSec,fontSize:12}}>
              <option value="rssi">Sort: Signal</option>
              <option value="snr">Sort: SNR</option>
              <option value="ch">Sort: Channel</option>
            </select>
          </div>
        </div>
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse",fontSize:12}}>
            <thead>
              <tr style={{borderBottom:`1px solid ${C.border}`}}>
                {["SSID","BSSID","Band","Ch / Width","Security","Wi-Fi","RSSI","SNR","Clients","Vendor","Flags"].map(h=>(
                  <th key={h} style={{textAlign:"left",padding:"6px 10px",color:C.muted,fontWeight:600,whiteSpace:"nowrap",fontSize:10,letterSpacing:0.5}}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {nets.map((n,i)=>(
                <tr key={i} className="hover-card"
                  style={{borderBottom:`1px solid ${C.border}22`,background:n.rogue?C.red+"08":"transparent",
                    animation:`fadeSlideIn 0.3s ${i*0.04}s ease both`}}>
                  <td style={{padding:"9px 10px",color:C.text,fontWeight:600}}>
                    <div style={{...s.row,gap:6}}>
                      {n.rogue&&<AlertTriangle size={10} color={C.red}/>}
                      {n.ssid}
                    </div>
                  </td>
                  <td style={{padding:"9px 10px",...s.mono,color:C.muted}}>{n.bssid}</td>
                  <td style={{padding:"9px 10px"}}><Tag text={n.band} col={n.band==="6GHz"?C.purple:n.band==="5GHz"?C.cyan:C.yellow}/></td>
                  <td style={{padding:"9px 10px",...s.mono,color:C.textSec}}>{n.ch} / {n.width}</td>
                  <td style={{padding:"9px 10px"}}><Tag text={n.sec} col={n.sec==="WPA3"?C.green:n.sec==="WPA2"?C.cyan:C.red}/></td>
                  <td style={{padding:"9px 10px"}}><Tag text={`Wi-Fi ${n.wifi}`} col={n.wifi==="6E"||n.wifi==="7"?C.purple:n.wifi==="6"?C.cyan:C.muted}/></td>
                  <td style={{padding:"9px 10px"}}>{n.rssi==null?<span style={{color:C.muted}}>—</span>:<AnimatedBars rssi={n.rssi}/>}</td>
                  <td style={{padding:"9px 10px",...s.mono,color:n.snr==null?C.muted:n.snr>30?C.green:n.snr>20?C.yellow:C.red}}>{n.snr==null?"—":`${n.snr} dB`}</td>
                  <td style={{padding:"9px 10px",color:C.textSec}}>{n.clients}</td>
                  <td style={{padding:"9px 10px",color:C.textSec}}>{n.vendor}</td>
                  <td style={{padding:"9px 10px"}}>
                    <div style={{...s.row,gap:4}}>
                      {n.rogue  && <Tag text="ROGUE" col={C.red}/>}
                      {n.sec==="Open" && <Tag text="OPEN" col={C.red}/>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div style={{...s.card,fontSize:11,color:C.muted}}>SSID similarity alone does not establish an Evil Twin. The observations above show nearby BSS records; they do not measure channel airtime utilisation or prove which channel is best. Verify BSSIDs and consult adapter/controller telemetry before taking action.</div>
    </div>
  );
}

function SignalPanel({ rssiData = [] }) {
  const samples = Array.isArray(rssiData) ? rssiData : [];
  const snrSamples = samples.filter(sample => sample?.snr != null && Number.isFinite(Number(sample.snr)));
  const latest = samples.at(-1) || null;
  const latestRssi = latest?.rssi == null ? null : Number(latest.rssi);
  const latestSnr = latest?.snr ?? null;
  return (
    <div style={{ ...s.col, gap: 14 }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 10 }}>
        <Stat label="Latest mean RSSI" value={latestRssi == null ? "—" : `${latestRssi} dBm`} sub={latest ? "Measured in latest live scan" : "No live scan samples"} col={C.green} Icon={Signal} delay={1}/>
        <Stat label="Latest mean SNR" value={latestSnr == null ? "—" : `${Number(latestSnr)} dB`} sub={latestSnr == null ? "Noise floor not reported" : "Measured RSSI minus noise"} col={C.cyan} Icon={Activity} delay={2}/>
        <Stat label="Scan samples" value={samples.length} sub="Successful live scans · current session" col={C.purple} Icon={Radio} delay={3}/>
        <Stat label="BSS readings" value={latest?.bssCount ?? 0} sub="Valid RSSI values in latest scan" col={C.yellow} Icon={Wifi} delay={4}/>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <div className="hover-card anim-fade-d2" style={s.card}>
          <SHdr title="Measured RSSI over time" sub={samples.length ? `${samples.length} live scan summaries · latest 60 retained in memory` : "No successful live scan measurements yet"}/>
          {samples.length >= 2 ? (
            <ResponsiveContainer width="100%" height={190}>
              <AreaChart data={samples} margin={{ top: 4, right: 4, bottom: 0, left: -16 }}>
                <defs><linearGradient id="gRssiLive" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor={C.cyan} stopOpacity={0.4}/><stop offset="95%" stopColor={C.cyan} stopOpacity={0}/></linearGradient></defs>
                <CartesianGrid strokeDasharray="3 3" stroke={C.border} vertical={false}/>
                <XAxis dataKey="label" tick={{ fontSize: 9, fill: C.muted }} minTickGap={24}/>
                <YAxis domain={[-127,0]} tick={{ fontSize: 9, fill: C.muted }}/>
                <Tooltip contentStyle={{ background: C.card2, border: `1px solid ${C.border}`, borderRadius: 6, fontSize: 11 }} formatter={value => [Number(value).toFixed(1) + " dBm", "Mean RSSI"]}/>
                <Area type="monotone" dataKey="rssi" stroke={C.cyan} strokeWidth={2} fill="url(#gRssiLive)" dot={false}/>
              </AreaChart>
            </ResponsiveContainer>
          ) : <div style={{ height: 190, ...s.cen, color: C.muted, fontSize: 12, textAlign: "center", padding: 16 }}>{samples.length === 1 ? "One live scan is available. A time trend requires another successful scan." : "Historical signal data is collected after successful live scans. No synthetic trend is generated."}</div>}
        </div>
        <div className="hover-card anim-fade-d3" style={s.card}>
          <SHdr title="Measured SNR over time" sub={snrSamples.length ? `${snrSamples.length} scans with a reported noise floor` : "SNR requires measured RSSI and noise-floor values"}/>
          {snrSamples.length >= 2 ? (
            <ResponsiveContainer width="100%" height={190}>
              <AreaChart data={snrSamples} margin={{ top: 4, right: 4, bottom: 0, left: -16 }}>
                <defs><linearGradient id="gSnrLive" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor={C.purple} stopOpacity={0.4}/><stop offset="95%" stopColor={C.purple} stopOpacity={0}/></linearGradient></defs>
                <CartesianGrid strokeDasharray="3 3" stroke={C.border} vertical={false}/>
                <XAxis dataKey="label" tick={{ fontSize: 9, fill: C.muted }} minTickGap={24}/>
                <YAxis domain={[-20,150]} tick={{ fontSize: 9, fill: C.muted }}/>
                <Tooltip contentStyle={{ background: C.card2, border: `1px solid ${C.border}`, borderRadius: 6, fontSize: 11 }} formatter={value => [Number(value).toFixed(1) + " dB", "Mean SNR"]}/>
                <Area type="monotone" dataKey="snr" stroke={C.purple} strokeWidth={2} fill="url(#gSnrLive)" dot={false}/>
              </AreaChart>
            </ResponsiveContainer>
          ) : <div style={{ height: 190, ...s.cen, color: C.muted, fontSize: 12, textAlign: "center", padding: 16 }}>{snrSamples.length === 1 ? "One measured SNR sample is available. A trend requires another scan with noise-floor telemetry." : "No noise-floor measurements are available. SNR is left unknown rather than estimated."}</div>}
        </div>
      </div>
      <div className="anim-fade-d4" style={{ ...s.card, ...s.col, gap: 7 }}>
        <div style={{ ...s.row, gap: 8 }}><Info size={13} color={C.cyan}/><span style={{ fontSize: 12, color: C.text }}>Measured history only</span></div>
        <span style={{ fontSize: 11, color: C.textSec, lineHeight: 1.5 }}>This panel aggregates valid RSSI and explicitly reported SNR from successful live scans only. It retains up to 60 scan summaries in this app session. No propagation, stability or future-signal predictions are generated.</span>
        <span style={{ fontSize: 11, color: C.muted }}>Roaming and band-steering state are not assessed here. Controller policy and client association evidence are required.</span>
      </div>
    </div>
  );
}

function SpeedPanel({ speedData = [], lastTest = null, onTestComplete }) {
  const [running,setRunning]=useState(false);
  const [pct,setPct]=useState(0);
  const [phase,setPhase]=useState("idle");
  const [testError,setTestError]=useState("");
  const history=Array.isArray(speedData)?speedData:[];
  const run=async()=>{
    if(running)return;
    setRunning(true);setPct(0);setPhase("testing");setTestError("");
    try{
      const response=await apiFetch(`${API_BASE}/api/speedtest`,{signal:AbortSignal.timeout(60000)});
      if(!response.ok)throw new Error(`Speed test returned HTTP ${response.status}`);
      const result=await response.json();
      if(result.error)throw new Error(result.error);
      const download=Number(result.download), upload=Number(result.upload), ping=Number(result.ping);
      if(![download,upload,ping].every(value=>Number.isFinite(value)&&value>=0))throw new Error("Speed test returned invalid measurements");
      setPct(100);setPhase("done");
      onTestComplete?.({download,upload,ping});
    }catch(error){
      setPhase("error");setTestError(error.message||"Speed test failed");
    }finally{setRunning(false);}
  };
  const downloadValue=running?"…":lastTest?.download==null?"—":`${lastTest.download} Mbps`;
  return (
    <div style={{...s.col,gap:14}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
        <Stat label="Download" value={lastTest?.download==null?"—":`${lastTest.download} Mbps`} sub="Latest completed test" col={C.cyan} Icon={ArrowDown} delay={1}/>
        <Stat label="Upload" value={lastTest?.upload==null?"—":`${lastTest.upload} Mbps`} sub="Latest completed test" col={C.purple} Icon={ArrowUp} delay={2}/>
        <Stat label="Ping" value={lastTest?.ping==null?"—":`${lastTest.ping} ms`} sub="Single reachability timing" col={C.green} Icon={Activity} delay={3}/>
        <Stat label="Bufferbloat" value="Not measured" sub="No loaded-latency test is run" col={C.muted} Icon={Gauge} delay={4}/>
      </div>
      <div style={{display:"grid",gridTemplateColumns:"1fr 1.5fr",gap:10}}>
        <div className="hover-card anim-fade-d2" style={{...s.card,...s.cen,flexDirection:"column",gap:18}}>
          <div style={{position:"relative",width:170,height:170}}>
            <svg width="170" height="170" viewBox="0 0 170 170">
              <circle cx="85" cy="85" r="76" fill="none" stroke={C.border} strokeWidth="8"/>
              <circle cx="85" cy="85" r="76" fill="none" stroke={C.cyan} strokeWidth="8" strokeDasharray={`${2*Math.PI*76*(running?pct/100:lastTest?.download!=null?1:0)} ${2*Math.PI*76}`} strokeLinecap="round" transform="rotate(-90 85 85)" style={{transition:"stroke-dasharray 0.06s linear,stroke 0.3s"}}/>
              {running&&[0.3,0.6].map((distance,index)=><circle key={index} cx="85" cy="85" r="76" fill="none" stroke={C.cyan} strokeWidth="6" opacity="0.15" style={{animation:`ripple 1.4s ${index*0.5}s ease-out infinite`}}/>)}
            </svg>
            <div style={{position:"absolute",inset:0,...s.cen,flexDirection:"column"}}>
              <span style={{fontSize:30,fontWeight:700,color:C.cyan}}>{downloadValue}</span>
              <span style={{fontSize:11,color:C.muted}}>Latest download</span>
              <span style={{fontSize:10,color:C.textSec,marginTop:3,letterSpacing:0.5}}>{running?"TEST RUNNING":phase==="error"?"FAILED":lastTest?"LAST TEST COMPLETE":"READY"}</span>
            </div>
          </div>
          {testError&&<div role="alert" style={{...s.card,border:`1px solid ${C.red}55`,color:C.red,fontSize:12}}>{testError}</div>}
          <div style={{fontSize:10,color:C.muted,textAlign:"center"}}>Running a test contacts Cloudflare and transfers test data over the internet.</div>
          <button onClick={run} disabled={running} style={{padding:"10px 28px",background:running?C.border:C.cyan,color:running?C.muted:"#000",border:"none",borderRadius:8,fontWeight:700,cursor:running?"not-allowed":"pointer",fontSize:13,transition:"all 0.2s",animation:running?"glow 1s ease-in-out infinite":"none"}}>{running?"Testing...":phase==="error"?"Retry Speed Test":"▶ Run Speed Test"}</button>
        </div>
        <div className="hover-card anim-fade-d3" style={s.card}>
          <SHdr title="Completed speed-test history" sub={history.length?`${history.length} completed tests · current app session`:"No completed speed tests recorded in this session"}/>
          {history.length>=2 ? (
            <ResponsiveContainer width="100%" height={190}>
              <LineChart data={history} margin={{top:4,right:4,bottom:0,left:-16}}>
                <CartesianGrid strokeDasharray="3 3" stroke={C.border} vertical={false}/>
                <XAxis dataKey="label" tick={{fontSize:9,fill:C.muted}} minTickGap={24}/>
                <YAxis domain={[0,"auto"]} tick={{fontSize:9,fill:C.muted}}/>
                <Tooltip contentStyle={{background:C.card2,border:`1px solid ${C.border}`,borderRadius:6,fontSize:11}} formatter={(value,name)=>[`${Number(value).toFixed(1)} Mbps`,name==="dl"?"Download":"Upload"]}/>
                <Line type="monotone" dataKey="dl" stroke={C.cyan} strokeWidth={2} dot={{r:2}}/>
                <Line type="monotone" dataKey="ul" stroke={C.purple} strokeWidth={2} dot={{r:2}}/>
              </LineChart>
            </ResponsiveContainer>
          ) : <div style={{height:190,...s.cen,color:C.muted,fontSize:12,textAlign:"center",padding:16}}>{history.length===1?"One completed measurement is available. Run another test to compare results.":"No speed-test history is generated. This chart contains only completed test results."}</div>}
          <div style={{...s.row,gap:16,marginTop:8}}>
            {[["Download",C.cyan],["Upload",C.purple]].map(([label,color])=><div key={label} style={{...s.row,gap:5}}><div style={{width:12,height:2,background:color,borderRadius:1}}/><span style={{fontSize:11,color:C.textSec}}>{label}</span></div>)}
          </div>
        </div>
      </div>
    </div>
  );
}

function DevicesPanel({ devices: devsProp, isLive = false }) {
  const DEVS = Array.isArray(devsProp) ? devsProp : DEVICES;
  const onlineCount=DEVS.filter(device=>device.online===true).length;
  const offlineCount=DEVS.filter(device=>device.online===false).length;
  const unknownStatusCount=DEVS.length-onlineCount-offlineCount;
  const ICONS={Router:Server,Laptop:Monitor,Server:Database,Wearable:Eye,IoT:Rss,Unknown:AlertTriangle};
  const COLS ={Router:C.cyan,Laptop:C.blue,Server:C.purple,Wearable:C.green,IoT:C.yellow,Unknown:C.red};
  return (
    <div style={{...s.col,gap:14}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
        <Stat label={isLive?"Observed Neighbours":DEVS.length?"Demo Devices":"Devices"} value={DEVS.length} sub={isLive?"ARP neighbour-table records · Wi-Fi association is not verified":DEVS.length?"Illustrative sample records · not live inventory":"No live neighbour records available"} col={C.cyan} Icon={Smartphone} delay={1}/>
        <Stat label={isLive?"Gateway":"Demo Gateway"} value={isLive?"—":"—"} sub={isLive?"Gateway role is not inferred from the ARP neighbour table": "No gateway observed from this host"} col={C.purple} Icon={Activity} delay={2}/>
        <Stat label={isLive?"Vendors Found":"Demo Vendors"} value={[...new Set(DEVS.map(d=>d.vendor).filter(Boolean))].length} sub={isLive?"Unique manufacturers in live inventory":"Illustrative fixture labels"} col={C.green} Icon={CheckCircle} delay={3}/>
        <Stat label={isLive?"Unknown Vendors":"Unknown Demo Vendors"} value={DEVS.filter(d=>!d.vendor||d.vendor==="???").length} sub={isLive?"Manufacturer lookup unresolved":"Illustrative fixture classification"} col={C.red} Icon={AlertTriangle} delay={4}/>
      </div>
      {!isLive && DEVS.length > 0 && (
        <div role="note" style={{...s.card,border:`1px solid ${C.purple}44`,background:C.purpleFaint,...s.col,gap:5}}>
          <span style={{fontSize:11,fontWeight:700,color:C.purple}}>DEMO DEVICE FIXTURES · NOT LIVE NEIGHBOUR DATA</span>
          <span style={{fontSize:11,color:C.textSec}}>The sample IP addresses, MAC addresses, vendors, signal and online/offline states below are illustrative. No host neighbour table was collected.</span>
        </div>
      )}
      {isLive && DEVS.length === 0 && (
        <div role="status" style={{...s.card,...s.cen,color:C.muted,fontSize:12,minHeight:90,textAlign:"center"}}>
          No ARP neighbour records were returned by the host. This does not establish that the Wi-Fi network has no associated clients.
        </div>
      )}
      {!isLive && DEVS.length === 0 && (
        <div style={{...s.card,...s.cen,color:C.muted,fontSize:12,minHeight:90}}>No live device inventory is available. Connect a supported scanner/router agent or enable demo data to view examples.</div>
      )}
      <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:10}}>
        {DEVS.map((d,i)=>{
          const Icon=ICONS[d.type]||Smartphone;
          const col=COLS[d.type]||C.muted;
          return (
            <div key={i} className={`hover-card anim-fade-d${Math.min(i+1,5)}`}
              style={{...s.card,border:`1px solid ${d.type==="Unknown"?C.red+"44":C.border}`,
                background:d.type==="Unknown"?C.redFaint:C.card}}>
              <div style={{...s.bet,marginBottom:10}}>
                <div style={{...s.row,gap:9}}>
                  <div style={{...s.cen,width:36,height:36,borderRadius:8,background:col+"20"}}>
                    <Icon size={16} color={col}/>
                  </div>
                  <div>
                    <div style={{fontSize:13,fontWeight:600,color:C.text}}>{d.name}</div>
                    <div style={{fontSize:10,color:C.muted}}>{d.vendor}</div>
                  </div>
                </div>
                <div style={{...s.row,gap:5}}>
                  <PulseDot col={d.online===true?C.green:d.online===false?C.red:C.muted}/>
                  <span style={{fontSize:10,color:d.online===true?C.green:d.online===false?C.red:C.muted,fontWeight:600}}>{d.online===true?"Online":d.online===false?"Offline":"Status unknown"}</span>
                </div>
              </div>
              <div style={{...s.col,gap:5,padding:"8px 0",borderTop:`1px solid ${C.border}`}}>
                {[[ "IP",d.ip,true ],[ "MAC",d.mac,true ],[ "Bandwidth",d.bw==null?"—":d.bw+" Mbps",false ]].map(([k,v,mono])=>(
                  <div key={k} style={s.bet}>
                    <span style={{fontSize:10,color:C.muted}}>{k}</span>
                    <span style={{fontSize:11,...(mono?s.mono:{}),color:k==="Bandwidth"?C.cyan:C.textSec}}>{v}</span>
                  </div>
                ))}
                <div style={s.bet}>
                  <span style={{fontSize:10,color:C.muted}}>Signal</span>
                  {d.rssi==null?<span style={{fontSize:10,color:C.muted}}>—</span>:<AnimatedBars rssi={d.rssi}/>}
                </div>
                {d.gw&&<Tag text="GATEWAY" col={C.cyan}/>}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function buildObservedAlerts(networks, diagnostics) {
  const alerts = [];
  for (const network of Array.isArray(networks) ? networks : []) {
    const label = network.ssid || network.bssid || "Unnamed access point";
    const security = String(network.sec ?? network.security ?? "").toLowerCase();
    if (network.rogue === true) alerts.push({ type: "warning", msg: `Scanner flagged ${label} as a candidate anomaly; verify its BSSID manually.`, time: "Current scan" });
    if (security === "open") alerts.push({ type: "warning", msg: `Open network observed: ${label}. Confirm that this is expected before connecting.`, time: "Current scan" });
    if (network.rssi != null && Number.isFinite(Number(network.rssi)) && Number(network.rssi) <= -80) alerts.push({ type: "info", msg: `Weak measured signal for ${label}: ${Number(network.rssi)} dBm.`, time: "Current scan" });
  }
  const loss = Number(diagnostics?.packet_loss_pct);
  const latency = Number(diagnostics?.latency_ms);
  if (diagnostics && Number.isFinite(loss) && loss >= 5) alerts.push({ type: "warning", msg: `Measured packet loss is ${loss}%.`, time: "Latest diagnostic" });
  if (diagnostics && Number.isFinite(latency) && latency >= 100) alerts.push({ type: "warning", msg: `Measured latency is ${latency} ms.`, time: "Latest diagnostic" });
  return alerts.slice(0, 50);
}
function AlertsPanel({ alerts = [] }) {
  const [filter,setFilter]=useState("all");
  const COLS={danger:C.red,warning:C.yellow,success:C.green,info:C.cyan};
  const ICONS={danger:XCircle,warning:AlertTriangle,success:CheckCircle,info:Info};
  const filtered=filter==="all"?alerts:alerts.filter(a=>a.type===filter);
  return (
    <div style={{...s.col,gap:14}}>
      <SiteAlertRulesPanel />
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
        <Stat label="Critical" value={alerts.filter(a=>a.type==="danger").length} sub="Verified critical conditions" col={C.red} Icon={XCircle} delay={1}/>
        <Stat label="Warnings" value={alerts.filter(a=>a.type==="warning").length} sub="From current measurements" col={C.yellow} Icon={AlertTriangle} delay={2}/>
        <Stat label="Info" value={alerts.filter(a=>a.type==="info").length} sub="Advisories" col={C.cyan} Icon={Info} delay={3}/>
        <Stat label="Policies" value="Managed above" sub="Persistent site-scoped rules" col={C.green} Icon={CheckCircle} delay={4}/>
      </div>
      <div className="anim-fade-d2" style={s.card}>
        <div style={{...s.bet,marginBottom:12}}>
          <SHdr title="Latest scan hints" sub="Current observations · not historical incidents"/>
          <div style={{...s.row,gap:5,flexWrap:"wrap"}}>
            {["all","danger","warning","info","success"].map(f=>(
              <button key={f} onClick={()=>setFilter(f)}
                style={{padding:"4px 10px",borderRadius:6,border:`1px solid ${filter===f?(COLS[f]||C.cyan):C.border}`,
                  background:filter===f?(COLS[f]?COLS[f]+"22":C.cyanFaint):"transparent",
                  color:filter===f?(COLS[f]||C.cyan):C.muted,fontSize:10,cursor:"pointer",
                  fontWeight:600,letterSpacing:0.4,textTransform:"capitalize",transition:"all 0.15s"}}>
                {f}
              </button>
            ))}
          </div>
        </div>
        <div style={{...s.col,gap:8}}>
          {filtered.length===0&&<div style={{padding:"16px 10px",color:C.muted,fontSize:12}}>No local alert hints were detected in the latest available measurements. Persistent policy incidents are shown above.</div>}
          {filtered.map((a,i)=>{
            const c=COLS[a.type]; const I=ICONS[a.type];
            return (
              <div key={i} style={{...s.row,gap:12,padding:"11px 14px",
                background:c+"10",border:`1px solid ${c}22`,borderRadius:8,
                borderLeft:`3px solid ${c}`,animation:`fadeSlideIn 0.3s ${i*0.06}s ease both`}}>
                <I size={14} color={c} style={{flexShrink:0}}/>
                <span style={{flex:1,fontSize:12,color:C.text}}>{a.msg}</span>
                <span style={{fontSize:10,color:C.muted,flexShrink:0}}>{a.time}</span>
              </div>
            );
          })}
        </div>
      </div>
      <div style={{...s.card,fontSize:12,color:C.muted}}>These local scan hints are transient. Site policy incidents are persisted and acknowledged above; external delivery is not configured.</div>
    </div>
  );
}

function SystemPanel({ sysInfo }) {
  const cpu = sysInfo?.cpu_pct ?? null;
  const ram = sysInfo?.ram_pct ?? null;
  const temp = sysInfo?.cpu_temp ?? null;
  const disk = sysInfo?.disk_pct ?? null;
  const gauges=[
    {label:"CPU", val:cpu, col:C.cyan, unit:"%", detail:"Host processor utilisation"},
    {label:"RAM", val:ram, col:C.purple, unit:"%", detail:sysInfo?`${sysInfo.ram_used_gb??"—"} GB / ${sysInfo.ram_total_gb??"—"} GB`:"Unavailable"},
    {label:"Temp", val:temp, col:C.yellow, unit:"°C", detail:temp==null?"Temperature sensor unavailable":"Host-reported CPU temperature"},
    {label:"Disk", val:disk, col:C.green, unit:"%", detail:sysInfo?`${sysInfo.disk_used_gb??"—"} GB / ${sysInfo.disk_total_gb??"—"} GB`:"Unavailable"},
  ];
  return (
    <div style={{...s.col,gap:14}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
        {gauges.map((g,i)=>(
          <div key={i} className={`hover-card anim-fade-d${i+1}`} style={s.card}>
            <div style={{...s.bet,marginBottom:10}}>
              <span style={{fontSize:10,color:C.muted,letterSpacing:0.8,fontWeight:600}}>{g.label.toUpperCase()}</span>
              <span style={{fontSize:20,fontWeight:700,color:g.col}}>{g.val==null?"—":g.val}<span style={{fontSize:11,fontWeight:400}}>{g.val==null?"":g.unit}</span></span>
            </div>
            <div style={{height:5,background:C.border,borderRadius:3,overflow:"hidden"}}>
              <div style={{width:`${g.val==null?0:g.val}%`,height:"100%",background:g.col,borderRadius:3,transition:"width 1.2s cubic-bezier(.4,0,.2,1)"}}/>
            </div>
            <div style={{fontSize:10,color:C.muted,marginTop:5}}>{g.detail}</div>
          </div>
        ))}
      </div>
      <div className="anim-fade-d2" style={s.card}>
        <SHdr title="System Info" sub={sysInfo?`${sysInfo.os||"—"} · ${sysInfo.hostname||"—"}`:"Waiting for local host information"}/>
        <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:14}}>
          {[
            ["OS", sysInfo?.os||"Unavailable"],
            ["CPU", sysInfo?.cpu_model||"Unavailable"],
            ["Memory", sysInfo?.ram_total_gb==null?"Unavailable":`${sysInfo.ram_total_gb} GB`],
            ["Disk", sysInfo?.disk_total_gb==null?"Unavailable":`${sysInfo.disk_total_gb} GB`],
            ["Uptime", sysInfo?.uptime||"Unavailable"],
            ["WiFi Adapter", sysInfo?.wifi_adapter||"Unavailable"],
          ].map(([k,v])=>(
            <div key={k}>
              <div style={{fontSize:10,color:C.muted,fontWeight:600,letterSpacing:0.5}}>{k.toUpperCase()}</div>
              <div style={{fontSize:12,color:C.textSec,marginTop:3,...s.mono}}>{v}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function AiPanel({ networks: netsProp, devices: devsProp, diag, sysInfo, isLive = false }) {
  const nets = isLive ? (netsProp || []) : [];
  const devs = isLive ? (devsProp || []) : [];
  const measuredNets = nets.filter(n=>n.rssi!=null&&Number.isFinite(Number(n.rssi)));
  const best = measuredNets.length ? [...measuredNets].sort((a,b)=>Number(b.rssi)-Number(a.rssi))[0] : null;
  const rogues = nets.filter(n=>n.rogue===true);
  const loss = diag?.packet_loss_pct==null ? null : Number(diag.packet_loss_pct);
  const latency = diag?.latency_ms==null ? null : Number(diag.latency_ms);
  const hasDiagnosticMeasurements = loss!=null || latency!=null;
  const score = hasDiagnosticMeasurements ? Math.max(0, 100 - rogues.length*20 - (loss!=null&&loss>5?15:loss!=null&&loss>0?5:0) - (latency!=null&&latency>100?10:0)) : null;
  const liveInsights = isLive ? [
    rogues.length>0 && {Icon:Shield, col:C.yellow, title:"Scanner anomaly flag", body:`${rogues[0].ssid||"Unnamed network"} at ${rogues[0].bssid||"unknown BSSID"} was flagged by scan metadata. This is not proof of an Evil Twin; verify the BSSID against a trusted inventory.`},
    loss!=null && loss>5 && {Icon:Activity, col:C.yellow, title:"High Packet Loss", body:`${loss}% packet loss reported by the latest diagnostic. Possible causes include interference, distance, congestion or upstream loss.`},
    best && best.rssi > -50 && {Icon:Wifi, col:C.green, title:"Strong observed signal", body:`${best.ssid||best.bssid||"A nearby BSS"} measured ${best.rssi} dBm on ${best.band} in this scan. Throughput is not measured by RSSI alone.`},
    latency != null && latency > 100 && {Icon:Globe, col:C.yellow, title:"High Latency", body:`The latest diagnostic measured ${latency} ms latency. Check the route and repeat the test under comparable load.`},
    best && {Icon:ScanLine, col:C.cyan, title:"Strongest observed access point", body:`${best.ssid||best.bssid||"A nearby BSS"} is the strongest measured observation at ${best.rssi} dBm on ${best.band}. This scan alone cannot recommend a new channel.`},
    devs.filter(d=>!d.vendor||d.vendor==="???"||d.vendor==="Unknown vendor").length>0 && {Icon:Info, col:C.muted, title:"Vendor lookup unavailable", body:`${devs.filter(d=>!d.vendor||d.vendor==="???"||d.vendor==="Unknown vendor").length} neighbour record(s) have no resolved vendor. An unknown OUI is not evidence of a malicious device.`},
  ].filter(Boolean).slice(0,4) : [];
  const tips = liveInsights.length ? liveInsights : [
    {Icon:Info, col:C.cyan, title:"Awaiting live observations", body:"Connect the Wi-Fi Analyzer Pro local service to generate recommendations from measured scans and diagnostics. Demo samples are not security findings."},
  ];
  const summaryScore = isLive && hasDiagnosticMeasurements ? score : null;
  return (
    <div style={{...s.col,gap:14}}>
      <div className="anim-fade" style={{...s.card,background:C.purpleFaint,border:`1px solid ${C.purple}33`,animation:"borderPulse 3s ease-in-out infinite"}}>
        <div style={{...s.row,gap:10,marginBottom:10}}>
          <Bot size={18} color={C.purple}/>
          <span style={{fontSize:14,fontWeight:700,color:C.text}}>Network Health Summary · rules-based</span>
          <Tag text="v1.0.5 NEW" col={C.purple}/>
        </div>
        <p style={{fontSize:13,color:C.textSec,lineHeight:1.75,margin:0}}>
          Your network is <span style={{color:summaryScore==null?C.cyan:summaryScore>75?C.green:summaryScore>50?C.yellow:C.red,fontWeight:600}}>{summaryScore==null?"awaiting live observations":summaryScore>75?"generally healthy":summaryScore>50?"moderate":"needs attention"}</span>
          {rogues.length>0&&<span> with <span style={{color:C.red,fontWeight:600}}>{rogues.length} critical alert{rogues.length>1?"s":""}</span> requiring immediate action.</span>}
          {best&&<span> {best.ssid} ({best.band}) shows signal at {best.rssi} dBm{best.sec==="WPA3"?" with WPA3 — solid":best.sec==="WPA2"?" with WPA2":" (open — insecure)"}.</span>}
          {(latency!=null||loss!=null)&&<span> {latency!=null?`Measured latency: ${latency} ms.`:""} {loss!=null?`Measured packet loss: ${loss}%.`:""}</span>}
          {!isLive&&<span> Connect the backend for live AI analysis.</span>}
          {summaryScore==null?" A diagnostic score is unavailable until latency or packet loss is measured.":<> Diagnostic heuristic: <span style={{color:C.cyan,fontWeight:700}}>{summaryScore}/100</span> (not a security assessment).</>}
        </p>
      </div>
      <div style={{display:"grid",gridTemplateColumns:"repeat(2,1fr)",gap:10}}>
        {tips.map((t,i)=>(
          <div key={i} className={`hover-card anim-fade-d${i+1}`}
            style={{...s.card,borderLeft:`3px solid ${t.col}`}}>
            <div style={{...s.row,gap:8,marginBottom:8}}>
              <t.Icon size={14} color={t.col}/>
              <span style={{fontSize:13,fontWeight:600,color:C.text}}>{t.title}</span>
            </div>
            <p style={{fontSize:12,color:C.textSec,lineHeight:1.65,margin:0}}>{t.body}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

const NAV=[
  {g:"ANALYSIS", items:[
    {id:"dashboard",label:"Dashboard",     Icon:LayoutDashboard},
    {id:"wireless", label:"Wireless",      Icon:Wifi},
    {id:"scanCompare",label:"Scan Comparison",Icon:ScanLine},
    {id:"signal",   label:"Signal",        Icon:Activity},
    {id:"phy",      label:"PHY Info",      Icon:Radio},
    {id:"interface",label:"Interfaces",    Icon:Layers},
  ]},
  {g:"NETWORK", items:[
    {id:"diagnostics",label:"Diagnostics", Icon:Globe},
    {id:"speed",      label:"Speed Test",  Icon:Zap},
    {id:"devices",    label:"Devices",     Icon:Smartphone},
    {id:"clientExperience",label:"Client Experience",Icon:Activity},
    {id:"pcap",       label:"Packet Capture", Icon:FileSearch},
  ]},
  {g:"SYSTEM", items:[
    {id:"system",label:"System",           Icon:Monitor},
    {id:"router",label:"Router Support",   Icon:Server},
    {id:"agents",label:"Router Agents",    Icon:Shield},
    {id:"trustedAps",label:"Trusted AP Baseline",Icon:Shield},
    {id:"webhookDelivery",label:"Webhook Delivery",Icon:Network},
    {id:"billing",label:"Plans & Licensing",Icon:CreditCard},
    {id:"teamAccess",label:"Team Access",   Icon:Users},
    {id:"accountSecurity",label:"Account Security",Icon:Lock},
    {id:"securityAudit",label:"Security Audit",Icon:ClipboardList},
  ]},
  {g:"INSIGHTS", items:[
    {id:"history",label:"Telemetry History",Icon:Database},
    {id:"viz",    label:"Visualisation",   Icon:BarChart2},
    {id:"export", label:"Export",          Icon:Download},
    {id:"alerts", label:"Alerts",          Icon:Bell},
    {id:"assurance",label:"Wireless Assurance",Icon:Shield},
  ]},
  {g:"SMART", items:[
    {id:"ai",    label:"AI Features",      Icon:Bot},
    {id:"remote",label:"Remote",           Icon:Map},
  ]},
  {g:"ADVANCED", items:[
    {id:"advanced",label:"Advanced",       Icon:Wrench},
    {id:"api",     label:"API",            Icon:Code},
    {id:"featureTools", label:"Feature Workbench", Icon:Package},
    {id:"fleet", label:"Fleet Overview", Icon:Package},
    {id:"plugins", label:"Plugin Manager", Icon:Package},
  ]},
];

const PREFERENCE_KEY = "wifi-analyzer-pro.preferences";
const REFRESH_INTERVALS = [5, 10, 15, 30, 60];
const DEFAULT_PREFERENCES = {
  refreshIntervalSeconds: 10,
  compactSidebar: false,
  hideDemoData: false,
  reducedMotion: false,
};

function loadPreferences() {
  try {
    const stored = JSON.parse(window.localStorage.getItem(PREFERENCE_KEY) || "{}");
    return {
      refreshIntervalSeconds: REFRESH_INTERVALS.includes(stored.refreshIntervalSeconds)
        ? stored.refreshIntervalSeconds : DEFAULT_PREFERENCES.refreshIntervalSeconds,
      compactSidebar: stored.compactSidebar === true,
      hideDemoData: stored.hideDemoData === true,
      reducedMotion: stored.reducedMotion === true,
    };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

function SettingsOverlay({ preferences, onChange, onClose }) {
  const labelStyle = { fontSize: 12, color: C.text, fontWeight: 600 };
  const hintStyle = { fontSize: 10, color: C.muted, marginTop: 3 };
  const controlStyle = {
    background: C.bg, color: C.text, border: `1px solid ${C.border}`,
    borderRadius: 7, padding: "7px 9px", fontSize: 12,
  };
  return (
    <div role="presentation" onMouseDown={event => {
      if (event.target === event.currentTarget) onClose();
    }} style={{
      position: "fixed", inset: 0, zIndex: 1000, background: "rgba(2,6,14,.78)",
      display: "flex", alignItems: "center", justifyContent: "center", padding: 18,
      backdropFilter: "blur(5px)",
    }}>
      <section role="dialog" aria-modal="true" aria-labelledby="settings-title"
        style={{
          width: "min(480px, 100%)", maxHeight: "min(680px, 90vh)", overflowY: "auto",
          background: C.card, border: `1px solid ${C.borderHov}`, borderRadius: 14,
          boxShadow: "0 24px 80px rgba(0,0,0,.5)", padding: 20,
        }}>
        <div style={{ ...s.bet, marginBottom: 5 }}>
          <div style={{ ...s.row, gap: 10 }}>
            <div style={{
              width: 34, height: 34, borderRadius: 9, background: C.cyanFaint,
              display: "grid", placeItems: "center", border: `1px solid ${C.cyan}33`,
            }}><Settings size={16} color={C.cyan}/></div>
            <div>
              <div id="settings-title" style={{ fontSize: 15, fontWeight: 750, color: C.text }}>Signal Pulse settings</div>
              <div style={{ fontSize: 10, color: C.muted }}>Local dashboard behaviour and accessibility</div>
            </div>
          </div>
          <button type="button" onClick={onClose} aria-label="Close settings"
            style={{ ...controlStyle, width: 32, height: 32, padding: 0, cursor: "pointer" }}>
            <X size={14}/>
          </button>
        </div>

        <div style={{ display: "grid", gap: 1, marginTop: 18 }}>
          <div style={{ ...s.bet, padding: "12px 0", borderBottom: `1px solid ${C.border}` }}>
            <div>
              <div style={labelStyle}>Automatic refresh</div>
              <div style={hintStyle}>Refresh local observations in the background</div>
            </div>
            <select aria-label="Automatic refresh interval"
              value={preferences.refreshIntervalSeconds}
              onChange={event => onChange({ refreshIntervalSeconds: Number(event.target.value) })}
              style={controlStyle}>
              {REFRESH_INTERVALS.map(seconds => <option key={seconds} value={seconds}>{seconds} seconds</option>)}
            </select>
          </div>

          <label style={{ ...s.bet, padding: "12px 0", borderBottom: `1px solid ${C.border}`, cursor: "pointer" }}>
            <span>
              <span style={labelStyle}>Compact sidebar</span>
              <span style={{ ...hintStyle, display: "block" }}>Keep navigation collapsed between sessions</span>
            </span>
            <input type="checkbox" checked={preferences.compactSidebar}
              onChange={event => onChange({ compactSidebar: event.target.checked })}
              aria-label="Compact sidebar" style={{ width: 16, height: 16, accentColor: C.cyan }}/>
          </label>

          <label style={{ ...s.bet, padding: "12px 0", borderBottom: `1px solid ${C.border}`, cursor: "pointer" }}>
            <span>
              <span style={labelStyle}>Hide demo observations</span>
              <span style={{ ...hintStyle, display: "block" }}>Do not show example networks or devices when live data is unavailable</span>
            </span>
            <input type="checkbox" checked={preferences.hideDemoData}
              onChange={event => onChange({ hideDemoData: event.target.checked })}
              aria-label="Hide demo observations" style={{ width: 16, height: 16, accentColor: C.cyan }}/>
          </label>

          <label style={{ ...s.bet, padding: "12px 0", cursor: "pointer" }}>
            <span>
              <span style={labelStyle}>Reduce motion</span>
              <span style={{ ...hintStyle, display: "block" }}>Reduce animated transitions and visual effects</span>
            </span>
            <input type="checkbox" checked={preferences.reducedMotion}
              onChange={event => onChange({ reducedMotion: event.target.checked })}
              aria-label="Reduce motion" style={{ width: 16, height: 16, accentColor: C.cyan }}/>
          </label>
        </div>

        <div style={{
          marginTop: 14, padding: 11, borderRadius: 8, background: C.card2,
          border: `1px solid ${C.border}`, fontSize: 10, lineHeight: 1.6, color: C.textSec,
        }}>
          <Shield size={12} color={C.green} style={{ verticalAlign: "middle", marginRight: 6 }}/>
          Preferences are stored in this browser only. Network observations remain on the local analyzer unless you configure an external integration.
        </div>
      </section>
    </div>
  );
}

export default function App() {
  const { logout, identity } = useAuth();
  const [tab,setTab]=useState("dashboard");
  const [scanning,setScanning]=useState(false);
  const [preferences,setPreferences]=useState(loadPreferences);
  const [settingsOpen,setSettingsOpen]=useState(false);
  const [navQuery,setNavQuery]=useState("");
  const [commandOpen,setCommandOpen]=useState(false);
  const [notificationsOpen,setNotificationsOpen]=useState(false);
  const [profileOpen,setProfileOpen]=useState(false);
  const collapsed=preferences.compactSidebar;
  const [toasts,setToasts]=useState([]);
  const [rssiData,setRssiData]=useState([]);
  const [speedData,setSpeedData]=useState([]);
  const [lastSpeedTest,setLastSpeedTest]=useState(null);
  const [liveMode,setLiveMode]=useState(false);
  const [liveNets,setLiveNets]=useState(null);
  const [liveDevs,setLiveDevs]=useState(null);
  const [liveSystem,setLiveSystem]=useState(null);
  const [liveDiag,setLiveDiag]=useState(null);
  const [livePhy,setLivePhy]=useState(null);
  const [liveLink,setLiveLink]=useState(null);
  const [linkRates,setLinkRates]=useState(null);
  const linkSampleRef=useRef(null);
  const [checking,setChecking]=useState(true);
  const [liveError,setLiveError]=useState("");
  const [lastUpdated,setLastUpdated]=useState(null);
  const [lastScanAt,setLastScanAt]=useState(null);
  const [liveStreamStatus,setLiveStreamStatus]=useState("idle");

  useEffect(()=>{
    const handleKeyboardShortcuts=event=>{
      if((event.metaKey||event.ctrlKey)&&event.key.toLowerCase()==="k"){
        event.preventDefault();
        setCommandOpen(true);
      }else if(event.key==="Escape"){
        setCommandOpen(false);
      }
    };
    window.addEventListener("keydown",handleKeyboardShortcuts);
    return()=>window.removeEventListener("keydown",handleKeyboardShortcuts);
  },[]);

  useEffect(()=>{
    try {
      window.localStorage.setItem(PREFERENCE_KEY, JSON.stringify(preferences));
    } catch {
      // Keep the active session usable when browser storage is unavailable.
    }
  },[preferences]);

  useEffect(()=>{
    const billingState = new URLSearchParams(window.location.search).get("billing");
    if (["success", "cancel", "return"].includes(billingState)) {
      setTab("billing");
      window.history.replaceState(null, "", window.location.pathname + window.location.hash);
    }
  }, []);

  useEffect(()=>{
    let disposed=false;
    const refreshLiveData=async()=>{
      try{
        const hasResponse=await apiFetch(`${API_BASE}/api/has_wifi`,{signal:AbortSignal.timeout(4000)});
        if(!hasResponse.ok)throw new Error(`Wi-Fi probe returned HTTP ${hasResponse.status}`);
        const availability=await hasResponse.json();
        if(!availability.has_wifi){
          if(!disposed){
            setLiveMode(false);
            setLiveNets(null);
            setLiveDevs(null);
            setLiveSystem(null);
            setLiveDiag(null);
            setLivePhy(null);
            setLiveLink(null);
            setLinkRates(null);
            linkSampleRef.current=null;
            setLiveError("");
            setLastUpdated(null);
            setLastScanAt(null);
          }
          return;
        }
        const responses=await Promise.all([
          apiFetch(`${API_BASE}/api/scan`,{signal:AbortSignal.timeout(15000)}),
          apiFetch(`${API_BASE}/api/devices`,{signal:AbortSignal.timeout(10000)}),
          apiFetch(`${API_BASE}/api/system`,{signal:AbortSignal.timeout(5000)}),
          apiFetch(`${API_BASE}/api/diagnostics`,{signal:AbortSignal.timeout(18000)}),
          apiFetch(`${API_BASE}/api/phy`,{signal:AbortSignal.timeout(8000)}),
          apiFetch(`${API_BASE}/api/link`,{signal:AbortSignal.timeout(8000)}),
        ]);
        if(responses.some(response=>!response.ok))throw new Error("One or more local API requests failed");
        const [scanData,deviceData,systemData,diagnosticData,phyData,linkData]=await Promise.all(responses.map(response=>response.json()));
        if(disposed)return;
        const scanSource=getScanSource(scanData);
        if(scanSource==="unknown")throw new Error("The scan endpoint did not identify its observation source");
        setLiveMode(scanSource==="live");
        if(Array.isArray(scanData.networks)){
          setLiveNets(scanData.networks);
          const scanTimestamp=Number(scanData.timestamp);
          const sampledAt=Number.isFinite(scanTimestamp)&&scanTimestamp>0?scanTimestamp*1000:Date.now();
          setRssiData(history=>appendLiveSignalSample(history,scanData.networks,{source:scanSource,timestamp:sampledAt}));
        }
        if(scanSource==="live"){
          setLiveDevs(Array.isArray(deviceData.devices)?deviceData.devices:[]);
        }else{
          // Device API results from the host are not part of a demo scan.
          setLiveDevs(null);
        }
        setLiveSystem({
          ...systemData,
          wifi_interface:scanData.interface||availability.interfaces?.[0]||null,
        });
        setLiveDiag(diagnosticData);
        setLivePhy(phyData);
        setLiveLink(linkData);
        const sampledAt=Date.now();
        const rxBytes=linkData?.rx_bytes;
        const txBytes=linkData?.tx_bytes;
        const currentSample={sampledAt,rxBytes,txBytes};
        setLinkRates(calculateInterfaceRates(linkSampleRef.current,currentSample));
        linkSampleRef.current=(
          typeof rxBytes==="number"&&Number.isFinite(rxBytes)&&rxBytes>=0
          && typeof txBytes==="number"&&Number.isFinite(txBytes)&&txBytes>=0
        )?currentSample:null;
        setLiveError("");
        setLastUpdated(Date.now());
      }catch(error){
        if(!disposed){
          setLiveMode(false);
          setLiveNets(null);
          setLiveDevs(null);
          setLiveSystem(null);
          setLiveDiag(null);
          setLivePhy(null);
          setLiveLink(null);
          setLinkRates(null);
          linkSampleRef.current=null;
          setLiveError(error instanceof Error ? error.message : "The local API could not be reached");
          setLastUpdated(null);
        }
      }finally{
        if(!disposed)setChecking(false);
      }
    };
    refreshLiveData();
    const intervalId=setInterval(refreshLiveData,preferences.refreshIntervalSeconds*1000);
    return()=>{disposed=true;clearInterval(intervalId);};
  },[preferences.refreshIntervalSeconds]);

  useEffect(()=>{
    if(!liveMode){
      setLiveStreamStatus("idle");
      return;
    }
    let disposed=false;
    const stream=createLiveStream({
      onStatus:status=>{
        if(!disposed)setLiveStreamStatus(status.status);
      },
      onEvent:event=>{
        if(disposed)return;
        const eventTime=Date.parse(event.occurred_at);
        if(Number.isFinite(eventTime))setLastUpdated(eventTime);
        if(event.site_id==="local" && event.type==="diagnostics.updated"){
          setLiveDiag(previous=>({...previous,...event.data}));
        }
        window.dispatchEvent(new CustomEvent("wifi-analyzer:live-event",{detail:event}));
      },
      onError:()=>{},
    });
    return()=>{
      disposed=true;
      stream.close();
    };
  },[liveMode]);

  const observationSource=liveMode?"live":"demo";
  const networks=selectObservationRows({
    source:observationSource,
    rows:liveNets,
    demoRows:NETWORKS,
    hideDemoData:preferences.hideDemoData,
  }).map(toUiNetwork);
  const devices=selectObservationRows({
    source:observationSource,
    rows:liveDevs,
    demoRows:DEVICES,
    hideDemoData:preferences.hideDemoData,
  }).map(toUiDevice);
  const observedAlerts=liveMode?buildObservedAlerts(networks,liveDiag):[];

  const addToast=(msg,type="info")=>{
    const id=Date.now();
    const COLS={danger:C.red,warning:C.yellow,success:C.green,info:C.cyan};
    const ICONS={danger:XCircle,warning:AlertTriangle,success:CheckCircle,info:Info};
    setToasts(t=>[...t,{id,msg,col:COLS[type],Icon:ICONS[type]}]);
    setTimeout(()=>setToasts(t=>t.filter(x=>x.id!==id)),3800);
  };

  const dismissToast=id=>setToasts(t=>t.filter(x=>x.id!==id));

  const scan=async()=>{
    if(scanning)return;
    setScanning(true);
    try{
      const [response,deviceResponse]=await Promise.all([
        apiFetch(`${API_BASE}/api/scan`,{signal:AbortSignal.timeout(18000)}),
        apiFetch(`${API_BASE}/api/devices`,{signal:AbortSignal.timeout(10000)}).catch(()=>null),
      ]);
      if(!response.ok)throw new Error(`HTTP ${response.status}`);
      const data=await response.json();
      if(!Array.isArray(data.networks))throw new Error("The scan endpoint returned an invalid response");
      const scanSource=getScanSource(data);
      if(scanSource==="unknown")throw new Error("The scan endpoint did not identify its observation source");
      setLiveNets(data.networks);
      setLiveMode(scanSource==="live");
      if(scanSource==="live" && deviceResponse?.ok){
        try{
          const deviceData=await deviceResponse.json();
          setLiveDevs(Array.isArray(deviceData.devices)?deviceData.devices:[]);
        }catch{
          setLiveDevs([]);
        }
      }else{
        setLiveDevs(null);
      }
      const scanTimestamp=Number(data.timestamp);
      const sampledAt=Number.isFinite(scanTimestamp)&&scanTimestamp>0?scanTimestamp*1000:Date.now();
      setRssiData(history=>appendLiveSignalSample(history,data.networks,{source:scanSource,timestamp:sampledAt}));
      setLiveError("");
      setLastUpdated(Date.now());
      addToast(`${scanSource==="demo"?"Demo":"Live"} scan complete — ${data.networks.length} network(s) found`,scanSource==="demo"?"info":"success");
    }catch(error){
      addToast(`Scan failed: ${error.message||"local backend unavailable"}`,"warning");
    }finally{
      setScanning(false);
    }
  };

  const recordSpeedTest=measurement=>{
    const completedAt=Date.now();
    setLastSpeedTest({...measurement,completedAt});
    setSpeedData(history=>appendSpeedTestSample(history,measurement,completedAt));
  };

  const switchTab=id=>{
    setTab(id);
    setNotificationsOpen(false);
    setProfileOpen(false);
  };

  const panels={
    featureTools: <FeatureWorkbench/>,
    fleet:        <FleetOverviewPanel/>,
    plugins:      <PluginManagerPanel/>,
    pcap:         <PcapAnalyzer/>,
    agents:       <RouterAgentConsole/>,
    teamAccess:   <TeamAccessPanel/>,
    securityAudit:<SecurityAuditPanel/>,
    accountSecurity:<AccountSecurityPanel/>,
    webhookDelivery:<WebhookDeliveryPanel/>,
    billing:      <BillingPanel/>,
    dashboard:   <DashboardPanel networks={networks} devices={devices} diag={liveDiag} alertsProp={observedAlerts} isLive={liveMode} onNavigate={switchTab} onScan={scan} lastUpdated={lastUpdated}/>,\n    scanCompare: <WirelessScanDiffPanel networks={liveMode && !liveError ? networks : []} source={liveMode && !liveError ? "live" : "unavailable"} interfaceName={liveSystem?.wifi_interface || ""} capturedAt={lastScanAt} onScan={scan} storageScope={identity?.username || "local"}/>,

    wireless:    <div className="wa-wireless-workspace"><WirelessPanel networks={networks} isLive={liveMode}/><section className="wa-band-steering-surface"><div className="wa-band-steering-heading"><div><span>RADIO PRESENCE</span><h2>Same-SSID multi-band analysis</h2><p>See where a visible SSID is advertised across 2.4, 5 and 6 GHz.</p></div><span className="wa-band-steering-pill">OBSERVATION ONLY</span></div><BandSteeringPanel networks={liveMode && !liveError ? networks : []}/></section></div>,
    signal:      <SignalPanel rssiData={rssiData}/>,
    speed:       <SpeedPanel speedData={speedData} lastTest={lastSpeedTest} onTestComplete={recordSpeedTest}/>,
    devices:     <DevicesPanel devices={devices} isLive={liveMode}/>,
    history:     <TelemetryHistoryPanel/>,
    alerts:      <AlertsPanel alerts={observedAlerts}/>,
    assurance:   <WirelessAssurancePanel networks={networks} diagnostics={liveDiag} isLive={liveMode && !liveError} onScan={scan} lastUpdated={lastUpdated}/>,
    trustedAps:  <div className="wa-trusted-ap-workspace"><div className="wa-trusted-ap-intro"><div><span>WIRELESS SECURITY CONTROL</span><h2>Trusted access point baseline</h2><p>Maintain an audited, site-scoped BSSID allowlist and review same-SSID radios that do not match the approved baseline.</p></div><span><Shield size={18}/> SITE-SCOPED</span></div><RogueAPPanel networks={liveMode && !liveError ? networks : []}/></div>,
    clientExperience:<ClientExperienceWorkspace/>,
    system:      <SystemPanel sysInfo={liveSystem}/>,
    ai:          <AiPanel networks={networks} devices={devices} diag={liveDiag} sysInfo={liveSystem} isLive={liveMode}/>,
    phy:         <PhyTelemetryPanel data={livePhy} interfaceName={liveSystem?.wifi_interface}/>,
    interface:   <InterfaceTelemetryPanel data={liveLink} rates={linkRates} interfaceName={liveSystem?.wifi_interface}/>,
    diagnostics: <FeatureWorkbench title="Network diagnostics" categoryTerms={["Diagnostics","Discovery","Parsers","Data quality","Utilities","Network operations","Alerts","Scan data"]}/>,
    router:      <FeatureWorkbench title="Router and site operations" categoryTerms={["Router integrations","Router operations","Site inventory","Client operations","Client QoS"]}/>,
    viz:         <div className="space-y-5"><InteractiveFloorplanMapper/><ChannelRecommendPanel networks={networks} source={liveMode && !liveError ? "live" : "unavailable"}/><FeatureWorkbench title="RF visualisation and planning" categoryTerms={["RF analysis","RF planning","RF assurance","PHY analysis","Roaming"]}/></div>,
    export:      <FeatureWorkbench title="Reports and exports" categoryTerms={["Reports","History","Scan history"]}/>,
    remote:      <FeatureWorkbench title="Remote sites and integrations" categoryTerms={["Site inventory","Router integrations","Integrations","Network operations"]}/>,
    advanced:    <FeatureWorkbench title="Advanced security and assurance" categoryTerms={["Security","RF assurance","RF change management","Packet analysis","Privacy"]}/>,
    api:         <FeatureWorkbench title="API and integration tools" categoryTerms={["Integrations","Router integrations","System"]}/>,
  };

  const allItems=NAV.flatMap(g=>g.items);
  const current=allItems.find(n=>n.id===tab);
  const activeGroup=accessibleNavGroups.find(group=>group.items.some(item=>item.id===tab));
  const displayName=identity?.username || identity?.name || "Network operator";
  const displayRole=(identity?.role || "member").replaceAll("_"," ");
  const initials=displayName.split(/[.\s_-]+/).filter(Boolean).slice(0,2).map(part=>part[0]).join("").toUpperCase() || "WA";
  const workspaceName=liveSystem?.hostname || "Local workspace";
  const pageDescriptions={
    dashboard:"A live operational picture of nearby wireless networks, connected devices and network health.",
    wireless:"Discover nearby access points and inspect channel, security, signal and radio metadata.",
    scanCompare:"Capture a local RF baseline and compare later live scans for BSSID, channel, security and signal changes.",
    signal:"Review measured RF signal quality over time, using real scan observations only.",
    phy:"Inspect physical-layer capabilities and radio telemetry reported by your adapter.",
    interface:"Monitor link counters and measured traffic rates for the active network interface.",
    diagnostics:"Run network diagnostics and investigate connectivity, latency and packet-loss conditions.",
    speed:"Measure current download, upload and response performance from this host.",
    devices:"Review discovered LAN devices and their current reachability and inventory details.",
    pcap:"Inspect packet captures and investigate protocol-level network behaviour.",
    system:"Review host resources, runtime details and local analyzer service information.",
    router:"Connect and manage supported routers and network site operations.",
    agents:"Operate enrolled router agents and review their reported health and telemetry.",
    webhookDelivery:"Track outbound alert notifications and delivery attempts.",
    billing:"Review the active plan, licence status and available subscription options.",
    teamAccess:"Manage local workspace accounts, roles and site-level access permissions.",
    accountSecurity:"Protect your account with multi-factor authentication and session controls.",
    securityAudit:"Review security events and workspace access activity.",
    history:"Explore retained telemetry and measured network history.",
    assurance:"Run an explainable wireless audit from live scan measurements, advertised security and connectivity diagnostics.",
    trustedAps:"Manage approved site access points and investigate BSSIDs that are not in the trusted baseline.",
    clientExperience:"Evaluate client experience SLOs, compare reporting windows and analyse explicit roaming event transactions.",
    viz:"Map RF coverage, compare channel conditions and plan wireless improvements.",
    export:"Prepare reports and export available network observations.",
    alerts:"Review current network alerts and configure persistent monitoring policies.",
    ai:"Explore rules-based network insights derived from the current observations.",
    remote:"Connect remote sites and supported network integrations.",
    advanced:"Use advanced analysis, security and assurance tooling.",
    api:"Explore API endpoints and integration workflows.",
    featureTools:"Browse the available diagnostic and operational tool workbench.",
    fleet:"Review discovered sites, infrastructure and enrolled fleet devices.",
    plugins:"Configure integrations and extend the analyzer with supported plugins."
  };
  const pageDescription=pageDescriptions[tab] || "Operate your wireless environment from one secure, locally managed workspace.";
  const accessibleNavGroups=NAV.map(group=>({
    ...group,
    items:group.items.filter(item=>
      (!["teamAccess","securityAudit","billing"].includes(item.id) || ["owner","admin"].includes(identity?.role))
      && (item.id!=="webhookDelivery" || ["owner","admin","network_admin","analyst"].includes(identity?.role))
    ),
  })).filter(group=>group.items.length>0);
  const visibleNavGroups=accessibleNavGroups.map(group=>({
    ...group,
    items:group.items.filter(item=>
      !navQuery.trim() || `${item.label} ${group.g}`.toLowerCase().includes(navQuery.trim().toLowerCase())
    ),
  })).filter(group=>group.items.length>0);
  const primaryNav=[
    {id:"dashboard",label:"Overview",Icon:LayoutDashboard},
    {id:"wireless",label:"Wireless",Icon:Wifi},
    {id:"clientExperience",label:"Experience",Icon:Activity},
    {id:"devices",label:"Clients",Icon:Smartphone},
    {id:"viz",label:"RF analytics",Icon:BarChart2},
    {id:"fleet",label:"Sites & fleet",Icon:Map},
    {id:"assurance",label:"Assurance",Icon:Shield},
  ];
  const commandItems=[
    ...accessibleNavGroups.flatMap(group=>group.items.map(item=>({...item,group:group.g}))),
    {id:"settings",label:"Settings",Icon:Settings,group:"System"},
    {id:"signout",label:"Sign out",Icon:Lock,group:"Account"},
  ];
  const handleCommandNavigation=id=>{
    if(id==="settings"){
      setSettingsOpen(true);
      return;
    }
    if(id==="signout"){
      logout();
      return;
    }
    switchTab(id);
  };

  return (
    <div className="wa-shell" style={{display:"flex",height:"100vh",background:C.bg,color:C.text,fontFamily:"system-ui,-apple-system,sans-serif",overflow:"hidden"}}>
      <style>{ANIM}{preferences.reducedMotion?`
        *,*::before,*::after {
          animation-duration: 0.001ms !important;
          animation-iteration-count: 1 !important;
          transition-duration: 0.001ms !important;
          scroll-behavior: auto !important;
        }
      `:""}</style>
      <Toast toasts={toasts} dismiss={dismissToast}/>
      <CommandPalette
        open={commandOpen}
        items={commandItems}
        onClose={()=>setCommandOpen(false)}
        onNavigate={handleCommandNavigation}
      />
      {settingsOpen&&<SettingsOverlay preferences={preferences}
        onChange={updates=>setPreferences(current=>({...current,...updates}))}
        onClose={()=>setSettingsOpen(false)}/>}

      <aside className="wa-sidebar" data-collapsed={collapsed} style={{width:collapsed?72:264,flexShrink:0,display:"flex",flexDirection:"column",overflow:"hidden"}}>
        <div className="wa-brandbar">
          <div className="wa-brand-mark">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke={C.cyan} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M3 8.5a14 14 0 0 1 18 0M6.4 11.8a8.8 8.8 0 0 1 11.2 0"/>
              <path d="M2.8 17h4.1l2-4 3.1 7 2.5-5h6.7"/>
            </svg>
          </div>
          {!collapsed&&<div className="wa-brand-copy"><div>WiFi Analyzer <span>Pro</span></div><small>SIGNAL PULSE · NETWORK OS</small></div>}
          {!collapsed&&<span className="wa-brand-version">1.0.7</span>}
        </div>
        <div className="wa-sidebar-workspace">
          <div className="wa-workspace-avatar"><Building2 size={16}/></div>
          {!collapsed&&<div className="wa-workspace-copy">
            <span className="wa-workspace-label">CURRENT WORKSPACE</span>
            <strong title={workspaceName}>{workspaceName}</strong>
            <small><span className="wa-private-dot"/> Private deployment</small>
          </div>}
          {!collapsed&&<ChevronDown size={14} className="wa-workspace-chevron"/>}
        </div>
        {!collapsed&&<div className="wa-nav-search">
          <Search size={14} aria-hidden="true"/>
          <input type="search" value={navQuery} onChange={event=>setNavQuery(event.target.value)} placeholder="Search your workspace…" aria-label="Search navigation"/>
          <kbd>/</kbd>
        </div>}
        <div className="wa-nav-caption">{!collapsed&&"WORKSPACE"}</div>
        <div className="wa-nav-list" style={{flex:1,overflowY:"auto"}}>
          {visibleNavGroups.map(group=>(
            <div key={group.g} className="wa-nav-group">
              {!collapsed&&<div className="wa-nav-group-label">{group.g}</div>}
              {group.items.map(item=>{
                const active=tab===item.id;
                return (
                  <button key={item.id} className={"nav-btn wa-nav-item"+(active?" active":"")}
                    aria-current={active?"page":undefined} onClick={()=>switchTab(item.id)} title={collapsed?item.label:undefined}>
                    <item.Icon size={16} strokeWidth={active?2.2:1.8} style={{flexShrink:0}}/>
                    {!collapsed&&<span>{item.label}</span>}
                    {!collapsed&&active&&<span className="wa-nav-active-dot"/>}
                  </button>
                );
              })}
            </div>
          ))}
          {!collapsed&&navQuery.trim()&&visibleNavGroups.length===0&&(
            <div className="wa-nav-empty" role="status"><Search size={15}/><span>No pages match “{navQuery.trim()}”.</span><button type="button" onClick={()=>setNavQuery("")}>Clear search</button></div>
          )}
        </div>
        <div className="wa-sidebar-bottom">
          {!collapsed&&<div className="wa-service-card">
            <div className="wa-service-card-icon"><Activity size={14}/></div>
            <div className="wa-service-card-copy"><strong>Analyzer service</strong><span>{checking?"Checking local service":liveMode?"Live telemetry active":liveError?"Service unavailable":"Preview mode"}</span></div>
            <span className={"wa-service-indicator "+(liveMode?"is-live":liveError?"is-offline":"is-demo")}/>
          </div>}
          <div className="wa-sidebar-account">
            <div className="wa-account-avatar">{initials}</div>
            {!collapsed&&<div className="wa-account-copy"><strong>{displayName}</strong><span>{displayRole}</span></div>}
            {!collapsed&&<button type="button" className="wa-account-menu" onClick={()=>setProfileOpen(value=>!value)} aria-label="Open account menu"><ChevronDown size={14}/></button>}
          </div>
          <div className="wa-sidebar-footer">
            <button type="button" onClick={()=>setPreferences(current=>({...current,compactSidebar:!current.compactSidebar}))} aria-label={collapsed?"Expand sidebar":"Collapse sidebar"} title={collapsed?"Expand sidebar":"Collapse sidebar"}>
              {collapsed?<Menu size={15}/>:<PanelLeftClose size={15}/>}
              {!collapsed&&<span>Collapse sidebar</span>}
              {!collapsed&&<kbd>⌘ B</kbd>}
            </button>
          </div>
        </div>
      </aside>

      <div className="wa-workspace" style={{flex:1,display:"flex",flexDirection:"column",overflow:"hidden"}}>
        <header className="wa-topbar">
          <div className="wa-topbar-context">
            <div className="wa-topbar-radar"><RadarWidget scanning={scanning}/></div>
            <div className="wa-topbar-breadcrumb"><span>WORKSPACE</span><ChevronRight size={12}/><strong>{activeGroup?.g || "OVERVIEW"}</strong></div>
            <div className="wa-topbar-divider"/>
            <span className="wa-topbar-current">{current?.label || "Dashboard"}</span>
          </div>
          <nav className="wa-global-nav" aria-label="Primary workspace navigation">
            {primaryNav.map(item=><button type="button" key={item.id} className={`wa-global-nav-item ${tab===item.id?"active":""}`} onClick={()=>switchTab(item.id)}>
              <item.Icon size={13}/><span>{item.label}</span>
            </button>)}
          </nav>
          <div className="wa-topbar-actions">
            <div className={"wa-live-pill "+(liveMode?"is-live":liveError?"is-offline":"is-demo")} title={liveError || undefined}>
              <span/>{checking?"CONNECTING":liveMode?"LIVE OBSERVATIONS":liveError?"SERVICE OFFLINE":"DEMO PREVIEW"}
            </div>
            <div className="wa-topbar-interface" title="Current Wi-Fi interface"><Signal size={13}/><span>{liveSystem?.wifi_interface||"No interface"}</span></div>
            <button type="button" className="wa-command-trigger" onClick={()=>setCommandOpen(true)} aria-label="Search all pages" title="Search all pages (Ctrl+K)">
              <Search size={14}/><span>Search anything</span><kbd>Ctrl K</kbd>
            </button>
            <div className="wa-topbar-action-wrap">
              <button type="button" className={"wa-icon-button "+(notificationsOpen?"is-open":"")} onClick={()=>{setNotificationsOpen(value=>!value);setProfileOpen(false);}} aria-label={"Notifications, "+observedAlerts.length+" current alerts"} title="Latest observations">
                <Bell size={16}/>{observedAlerts.length>0&&<span className="wa-notification-count">{observedAlerts.length>9?"9+":observedAlerts.length}</span>}
              </button>
              {notificationsOpen&&<div className="wa-popover wa-notification-popover">
                <div className="wa-popover-heading"><div><strong>Latest observations</strong><span>Current live scan hints</span></div><button type="button" onClick={()=>setNotificationsOpen(false)} aria-label="Close notifications"><X size={14}/></button></div>
                {observedAlerts.length===0?<div className="wa-notification-empty"><div className="wa-empty-icon"><BellRing size={18}/></div><strong>You’re all caught up</strong><span>No current scan hints are available. Persistent policy incidents are managed in Alerts.</span></div>:<div className="wa-notification-list">
                  {observedAlerts.slice(0,5).map((alert,index)=>{
                    const tone=alert.type==="danger"?"danger":alert.type==="warning"?"warning":"info";
                    return <div className="wa-notification-item" key={String(alert.time)+"-"+index}>
                      <span className={"wa-notification-icon "+tone}>{alert.type==="danger"||alert.type==="warning"?<AlertTriangle size={14}/>:<Info size={14}/>}</span>
                      <span><strong>{alert.msg}</strong><small>{alert.time}</small></span>
                    </div>;
                  })}
                </div>}
                <button type="button" className="wa-popover-link" onClick={()=>switchTab("alerts")}>Open alert centre <ChevronRight size={13}/></button>
              </div>}
            </div>
            <button className="wa-scan-button" onClick={scan} disabled={scanning} type="button">
              <RefreshCw size={13} style={{animation:scanning?"spin 0.7s linear infinite":"none"}}/><span>{scanning?"Scanning…":"Run scan"}</span>
            </button>
            <div className="wa-topbar-action-wrap">
              <button type="button" className={"wa-profile-trigger "+(profileOpen?"is-open":"")} onClick={()=>{setProfileOpen(value=>!value);setNotificationsOpen(false);}} aria-expanded={profileOpen}>
                <span className="wa-profile-avatar">{initials}</span><span className="wa-profile-copy"><strong>{displayName}</strong><small>{displayRole}</small></span><ChevronDown size={13}/>
              </button>
              {profileOpen&&<div className="wa-popover wa-profile-popover">
                <div className="wa-profile-popover-head"><span className="wa-profile-avatar large">{initials}</span><div><strong>{displayName}</strong><small>{displayRole} · local account</small></div></div>
                <div className="wa-profile-menu">
                  <button type="button" onClick={()=>{setProfileOpen(false);setSettingsOpen(true);}}><Settings size={15}/> Workspace preferences</button>
                  <button type="button" onClick={()=>switchTab("accountSecurity")}><Shield size={15}/> Account security</button>
                  {["owner","admin"].includes(identity?.role)&&<button type="button" onClick={()=>switchTab("teamAccess")}><Users size={15}/> Manage team</button>}
                  <button type="button" onClick={()=>{setProfileOpen(false);logout();}} className="is-danger"><LogOut size={15}/> Sign out</button>
                </div>
                <div className="wa-profile-foot"><Lock size={12}/> Protected local session</div>
              </div>}
            </div>
          </div>
        </header>

        <main className="wa-main">
          <div className="wa-page-heading" data-page={tab}>
            <div className="wa-page-heading-meta">
              <span className="wa-page-eyebrow">{activeGroup?.g || "WORKSPACE"} <span/> SIGNAL PULSE</span>
              {lastUpdated&&<span className="wa-page-updated">Last synced {new Date(lastUpdated).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}</span>}
            </div>
            <div className="wa-page-heading-row">
              <div><h1>{current?.label || "Dashboard"}</h1><p>{pageDescription}</p></div>
              <div className="wa-page-heading-status"><span className={"wa-page-status-dot "+(liveMode?"is-live":liveError?"is-offline":"is-demo")}/>{liveMode?"Live data":liveError?"Backend unavailable":"Local preview"}</div>
            </div>
          </div>
          <div key={tab} className="wa-page-content">
            {panels[tab] || <section role="alert" style={{ ...s.card, maxWidth: 560, margin: "12vh auto", padding: 24 }}>
              <div style={{ ...s.row, gap: 9, color: C.red, fontWeight: 700, marginBottom: 8 }}><AlertTriangle size={16}/> Workspace route error</div>
              <p style={{ color: C.textSec, fontSize: 12, lineHeight: 1.65 }}>The navigation entry “{String(tab)}” is not registered. Reload the application; if the problem persists, report this broken route.</p>
            </section>}
          </div>
        </main>
      </div>
    </div>
  );
}
