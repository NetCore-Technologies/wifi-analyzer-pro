import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Activity, CheckCircle2, Radio, RefreshCw, ShieldAlert } from 'lucide-react';
import { recommendChannels } from '../../lib/channelRecommendation.js';

function BandResult({ result }) {
  if (result.status !== 'ranked') {
    return (
      <section className="glass rounded-xl p-4 space-y-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
          <Radio className="w-4 h-4 text-primary" /> {result.band}
        </div>
        <p className="text-xs text-muted-foreground">{result.basis}</p>
      </section>
    );
  }
  const best = result.candidates[0];
  const maximum = Math.max(0.001, ...result.candidates.map(item => item.weighted_score));
  return (
    <section className="glass rounded-xl p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
          <Radio className="w-4 h-4 text-primary" /> {result.band}
        </div>
        <span className="text-[11px] text-muted-foreground">{result.observation_count} measured BSS records</span>
      </div>
      <div className="rounded-xl border border-primary/30 bg-primary/5 p-4">
        <div className="text-[11px] uppercase tracking-wide text-muted-foreground">Lowest measured overlap · 20 MHz</div>
        <div className="flex items-end justify-between gap-3 mt-1">
          <div className="text-4xl font-bold font-mono text-primary">Ch {best.channel}</div>
          <div className="text-right text-xs text-muted-foreground">
            <div>{best.co_channel_count} co-channel</div>
            <div>{best.adjacent_channel_count} adjacent overlaps</div>
          </div>
        </div>
      </div>
      <div className="space-y-2">
        <div className="text-[11px] font-semibold text-muted-foreground uppercase tracking-wide">Candidate ranking</div>
        {result.candidates.slice(0, 8).map(candidate => (
          <div key={candidate.channel} className="flex items-center gap-3">
            <span className="w-9 text-right font-mono text-xs text-foreground">{candidate.channel}</span>
            <div className="h-2 rounded-full bg-primary/10 flex-1 overflow-hidden">
              <div className="h-full rounded-full bg-primary" style={{ width: Math.max(2, candidate.weighted_score / maximum * 100) + '%' }} />
            </div>
            <span className="w-14 text-right text-[11px] font-mono text-muted-foreground">{candidate.weighted_score.toFixed(2)}</span>
          </div>
        ))}
      </div>
      <div className="text-[11px] text-muted-foreground">
        Width data: {best.observed_width_count} reported · {best.assumed_width_count} assumed at 20 MHz
      </div>
    </section>
  );
}

export default function ChannelRecommendPanel({ networks = [], source = "unavailable" }) {
  const [analysis, setAnalysis] = useState(null);
  const [analysedAt, setAnalysedAt] = useState('');
  const [busy, setBusy] = useState(false);

  React.useEffect(() => {
    if (source !== 'live') {
      setAnalysis(null);
      setAnalysedAt('');
    }
  }, [source]);

  function runAnalysis() {
    if (source !== 'live' || !networks.length) return;
    setBusy(true);
    try {
      setAnalysis(recommendChannels(networks));
      setAnalysedAt(new Date().toLocaleString());
    } finally {
      setBusy(false);
    }
  }

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-4">
      <section className="glass rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="rounded-lg border border-primary/20 bg-primary/10 p-2">
              <Activity className="w-5 h-5 text-primary" />
            </div>
            <div>
              <div className="text-sm font-semibold text-foreground">Automated channel analysis</div>
              <p className="mt-1 text-xs text-muted-foreground">
                Score candidate 20 MHz channels against the current scan using spectral overlap and measured signal strength.
              </p>
            </div>
          </div>
          <button type="button" onClick={runAnalysis} disabled={busy || source !== "live" || !networks.length}
            className="inline-flex items-center gap-2 rounded-lg border border-primary/30 bg-primary/10 px-4 py-2 text-xs font-semibold text-primary disabled:opacity-40">
            {busy ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
            Best Channel
          </button>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-[11px] text-muted-foreground">
          <div className="rounded-lg bg-secondary/30 p-2">2.4 GHz: channels 1, 6, 11</div>
          <div className="rounded-lg bg-secondary/30 p-2">5 GHz: common 20 MHz candidates</div>
          <div className="rounded-lg bg-secondary/30 p-2">6 GHz: 20 MHz primary channels</div>
        </div>
        {source !== 'live' && <p className="text-xs text-amber-300">Live scan data is unavailable. Demo and stale cached observations are deliberately not accepted for channel recommendations. Reconnect the local adapter and refresh the scan.</p>}
        {source === 'live' && !networks.length && <p className="text-xs text-amber-300">No live scan records are available. Run a scan before requesting a recommendation.</p>}
        {analysedAt && <p className="text-[11px] text-muted-foreground">Analysis completed {analysedAt} · {networks.length} scan records supplied</p>}
      </section>
      {analysis && (
        <>
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
            {analysis.map(result => <BandResult key={result.band} result={result} />)}
          </div>
          <div className="rounded-xl border border-amber-400/20 bg-amber-400/5 p-3 flex gap-2 text-xs text-amber-100">
            <ShieldAlert className="w-4 h-4 flex-shrink-0 mt-0.5" />
            <div>
              This is a scan-time interference ranking, not measured airtime utilisation. Candidate width is 20 MHz; missing neighbour width is assumed to be 20 MHz. Regulatory domains, DFS availability, router capabilities, transmit power and hidden networks are not inferred. Verify the selected channel is permitted and supported by your router before applying it. The tool does not change router settings.
            </div>
          </div>
        </>
      )}
    </motion.div>
  );
}
