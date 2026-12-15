import { useState } from "react";
import { Activity, ArrowLeftRight, ChartNoAxesCombined, RadioTower, ShieldCheck } from "lucide-react";
import ClientExperienceSloPanel from "./ClientExperienceSloPanel.jsx";
import ClientExperienceSloWindowComparator from "./ClientExperienceSloWindowComparator.jsx";
import ClientRoamTransactionAnalyzer from "./ClientRoamTransactionAnalyzer.jsx";

const VIEWS = [
  { id: "slo", label: "SLO evaluator", Icon: ShieldCheck, description: "Assess client observations against explicit RF and service thresholds." },
  { id: "compare", label: "Window comparison", Icon: ChartNoAxesCombined, description: "Compare baseline and follow-up samples to identify regressions." },
  { id: "roam", label: "Roam transactions", Icon: ArrowLeftRight, description: "Correlate explicit roam start, completion and failure events." },
];

export default function ClientExperienceWorkspace() {
  const [view, setView] = useState("slo");
  const active = VIEWS.find(item => item.id === view) || VIEWS[0];
  const ActiveIcon = active.Icon;

  return (
    <div className="wa-client-experience">
      <section className="wa-client-experience-hero">
        <div className="wa-client-experience-hero-icon"><Activity size={20}/></div>
        <div className="wa-client-experience-hero-copy">
          <span>CLIENT EXPERIENCE INTELLIGENCE</span>
          <h2>Measure the experience, not just the radio.</h2>
          <p>Bring controller, agent or client-side exports together to evaluate service thresholds, compare reporting windows and trace roam transactions.</p>
        </div>
        <div className="wa-client-experience-hero-meta"><RadioTower size={14}/> CONTROLLER / CLIENT EVIDENCE</div>
      </section>

      <div className="wa-client-experience-disclaimer">
        <ShieldCheck size={15}/>
        <span>These workflows use imported, timestamped observations and event exports. They do not pretend to infer client association, airtime or roaming from nearby beacon scans.</span>
      </div>

      <div className="wa-client-experience-tabs" role="tablist" aria-label="Client experience tools">
        {VIEWS.map(item => {
          const Icon = item.Icon;
          return <button type="button" role="tab" aria-selected={view === item.id} className={view === item.id ? "active" : ""} key={item.id} onClick={() => setView(item.id)}>
            <Icon size={15}/><span>{item.label}</span>
          </button>;
        })}
      </div>

      <div className="wa-client-experience-current">
        <div><span>SELECTED WORKFLOW</span><strong><ActiveIcon size={15}/>{active.label}</strong><p>{active.description}</p></div>
      </div>

      <div className="wa-client-experience-panel" key={view}>
        {view === "slo" ? <ClientExperienceSloPanel/> : null}
        {view === "compare" ? <ClientExperienceSloWindowComparator/> : null}
        {view === "roam" ? <ClientRoamTransactionAnalyzer/> : null}
      </div>
    </div>
  );
}
