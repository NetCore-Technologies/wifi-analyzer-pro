export const WIRELESS_AUDIT_THRESHOLDS = Object.freeze({
  weakRssiDbm: -75,
  lowSnrDb: 20,
  channelReuseWarningCount: 4,
  channelReuseCriticalCount: 8,
  latencyWarningMs: 150,
  latencyCriticalMs: 300,
  packetLossWarningPct: 5,
  packetLossCriticalPct: 10,
});

function finiteNumber(value, minimum = -Infinity, maximum = Infinity) {
  if (value === null || value === undefined || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= minimum && number <= maximum ? number : null;
}

function securityValue(network) {
  const value = network?.security ?? network?.sec;
  return typeof value === "string" ? value.trim() : "";
}

function securityClass(network) {
  const value = securityValue(network);
  if (!value || /^(unknown|n\/a|not reported|—|-)$/i.test(value)) return "unknown";
  if (/^(open|none|disabled|unencrypted|no encryption)$/i.test(value)) return "open";
  if (/\bwep\b|\btkip\b|^wpa(?:\s|$|-1)/i.test(value)) return "legacy";
  if (/wpa[23]|\bowe\b|\bsae\b|802\.1x|\beap\b/i.test(value)) return "secured";
  return "unknown";
}

function signalValue(network) {
  return finiteNumber(network?.rssi, -127, 0);
}

function snrValue(network) {
  return finiteNumber(network?.snr, -20, 150);
}

function channelValue(network) {
  const channel = finiteNumber(network?.channel ?? network?.ch, 1, 233);
  return channel !== null && Number.isInteger(channel) ? channel : null;
}

function diagnosticValue(diagnostics, key, minimum, maximum) {
  return finiteNumber(diagnostics?.[key], minimum, maximum);
}

function makeCheck(id, title, status, detail, recommendation, evidence = {}) {
  return { id, title, status, detail, recommendation, evidence };
}

function unavailableReport() {
  const check = makeCheck(
    "live_scan_required",
    "Live scan required",
    "insufficient",
    "Wireless assurance evaluates only observations from a successful live scan. Demo and cached preview rows are not treated as evidence.",
    "Connect the local scanner and run a fresh scan before assessing the wireless environment.",
  );
  return {
    version: 1,
    source: "unavailable",
    generatedAt: null,
    checks: [check],
    summary: { passed: 0, warnings: 0, critical: 0, insufficient: 1, total: 1 },
    evidence: {
      accessPoints: 0,
      measuredRssi: 0,
      measuredSnr: 0,
      knownSecurity: 0,
      channelMetadata: 0,
      latency: false,
      packetLoss: false,
    },
    bands: [],
  };
}

/**
 * Build an explainable audit from a single live Wi-Fi scan and the latest
 * diagnostic response. It intentionally does not infer airtime, RF coverage,
 * AP ownership, client association, or a universal health score.
 */
export function buildWirelessAssuranceReport({
  networks = [],
  diagnostics = null,
  isLive = false,
  generatedAt = new Date().toISOString(),
} = {}) {
  if (isLive !== true || !Array.isArray(networks)) return unavailableReport();

  const rows = networks.filter(network => network && typeof network === "object" && !Array.isArray(network));
  const rssiRows = rows.map(network => ({ network, value: signalValue(network) })).filter(item => item.value !== null);
  const snrRows = rows.map(network => ({ network, value: snrValue(network) })).filter(item => item.value !== null);
  const channelRows = rows.map(network => ({
    band: typeof network.band === "string" && network.band.trim() ? network.band.trim() : "Unknown",
    channel: channelValue(network),
  })).filter(item => item.channel !== null);
  const security = rows.map(securityClass);
  const openCount = security.filter(value => value === "open").length;
  const legacyCount = security.filter(value => value === "legacy").length;
  const securedCount = security.filter(value => value === "secured").length;
  const unknownSecurityCount = security.filter(value => value === "unknown").length;
  const weakSignalCount = rssiRows.filter(item => item.value <= WIRELESS_AUDIT_THRESHOLDS.weakRssiDbm).length;
  const lowSnrCount = snrRows.filter(item => item.value < WIRELESS_AUDIT_THRESHOLDS.lowSnrDb).length;
  const scannerFlagCount = rows.filter(network => network.rogue === true).length;

  const channelGroups = new Map();
  for (const item of channelRows) {
    const key = item.band + ":" + item.channel;
    channelGroups.set(key, (channelGroups.get(key) || 0) + 1);
  }
  const reusedChannels = [...channelGroups.entries()]
    .filter(([, count]) => count >= WIRELESS_AUDIT_THRESHOLDS.channelReuseWarningCount)
    .map(([key, count]) => {
      const separator = key.lastIndexOf(":");
      return { band: key.slice(0, separator), channel: Number(key.slice(separator + 1)), count };
    })
    .sort((left, right) => right.count - left.count || left.band.localeCompare(right.band) || left.channel - right.channel);
  const maxReuse = reusedChannels[0]?.count || 0;

  const latency = diagnosticValue(diagnostics, "latency_ms", 0, 600000);
  const packetLoss = diagnosticValue(diagnostics, "packet_loss_pct", 0, 100);

  const checks = [];

  if (!rows.length) {
    checks.push(makeCheck(
      "scan_observations",
      "Access point observations",
      "insufficient",
      "The live scan returned no access point records to assess.",
      "Check adapter state, scan permissions and supported Wi-Fi utilities, then scan again.",
      { accessPoints: 0 },
    ));
  } else {
    checks.push(makeCheck(
      "scan_observations",
      "Access point observations",
      "pass",
      rows.length + " access point record(s) were returned by the live scanner.",
      "No action required. Repeat scans under comparable conditions when investigating intermittent issues.",
      { accessPoints: rows.length },
    ));
  }

  const securityStatus = legacyCount > 0 ? "critical" : openCount > 0 ? "warning"
    : securedCount > 0 ? "pass" : "insufficient";
  const securityParts = [];
  if (openCount) securityParts.push(openCount + " open");
  if (legacyCount) securityParts.push(legacyCount + " legacy WEP/WPA/TKIP");
  if (securedCount) securityParts.push(securedCount + " recognised secured");
  if (unknownSecurityCount) securityParts.push(unknownSecurityCount + " unknown security mode");
  checks.push(makeCheck(
    "advertised_security",
    "Advertised wireless security",
    securityStatus,
    rows.length
      ? securityParts.join(" · ") + ". This is based on the security mode advertised in scan records, not a cryptographic verification of the AP."
      : "No security metadata is available without access point observations.",
    legacyCount > 0
      ? "Prioritise migration away from WEP, legacy WPA and TKIP. Validate the AP configuration before changing production networks."
      : openCount > 0
        ? "Review whether open networks are intentional guest services. Use an appropriate protected guest design where authentication or privacy is required."
        : unknownSecurityCount > 0
          ? "Confirm security modes in the controller or AP configuration; unknown scan metadata is not proof that a network is open."
          : "Keep WPA2-AES or WPA3 configured according to client and infrastructure compatibility.",
    { open: openCount, legacy: legacyCount, secured: securedCount, unknown: unknownSecurityCount },
  ));

  const signalStatus = rssiRows.length === 0 ? "insufficient" : weakSignalCount > 0 ? "warning" : "pass";
  checks.push(makeCheck(
    "weak_signal",
    "Weak observed signal",
    signalStatus,
    rssiRows.length
      ? weakSignalCount + " of " + rssiRows.length + " access point(s) with measured RSSI were at or below " + WIRELESS_AUDIT_THRESHOLDS.weakRssiDbm + " dBm."
      : "The scan did not provide valid RSSI measurements.",
    weakSignalCount > 0
      ? "Investigate the affected SSIDs and locations with a floorplan survey. A single scan cannot establish indoor coverage or client experience."
      : "No weak access point RSSI was identified in the measured scan. Client-side signal can differ from AP beacon RSSI.",
    { measured: rssiRows.length, weak: weakSignalCount, thresholdDbm: WIRELESS_AUDIT_THRESHOLDS.weakRssiDbm },
  ));

  const snrStatus = snrRows.length === 0 ? "insufficient" : lowSnrCount > 0 ? "warning" : "pass";
  checks.push(makeCheck(
    "signal_to_noise",
    "Signal-to-noise ratio",
    snrStatus,
    snrRows.length
      ? lowSnrCount + " of " + snrRows.length + " access point(s) with measured SNR were below " + WIRELESS_AUDIT_THRESHOLDS.lowSnrDb + " dB."
      : "No usable SNR values were reported. SNR is not estimated from RSSI alone.",
    lowSnrCount > 0
      ? "Repeat measurements with noise-floor telemetry and inspect local interference sources before changing channel plans."
      : "Use an adapter or controller that reports a measured noise floor to increase SNR evidence coverage.",
    { measured: snrRows.length, belowThreshold: lowSnrCount, thresholdDb: WIRELESS_AUDIT_THRESHOLDS.lowSnrDb },
  ));

  const reuseStatus = channelRows.length === 0 ? "insufficient"
    : maxReuse >= WIRELESS_AUDIT_THRESHOLDS.channelReuseCriticalCount ? "critical"
      : reusedChannels.length ? "warning" : "pass";
  checks.push(makeCheck(
    "channel_reuse",
    "Observed channel reuse",
    reuseStatus,
    channelRows.length
      ? reusedChannels.length
        ? reusedChannels.map(item => item.band + " channel " + item.channel + ": " + item.count + " BSS records").join(" · ") + ". This counts visible BSS records only; airtime utilisation and interference are not measured."
        : "No band/channel group reached " + WIRELESS_AUDIT_THRESHOLDS.channelReuseWarningCount + " visible BSS records in this scan."
      : "Channel metadata was not reported for the observed access points.",
    reusedChannels.length
      ? "Review channel recommendations alongside channel width, DFS constraints, AP placement and controller airtime telemetry. Do not change channels based on BSS counts alone."
      : "Collect a fresh scan with channel metadata. Use AP/controller telemetry to understand airtime contention.",
    { measuredRecords: channelRows.length, reusedChannels },
  ));

  const scannerStatus = scannerFlagCount > 0 ? "warning" : rows.length ? "pass" : "insufficient";
  checks.push(makeCheck(
    "scanner_flags",
    "Scanner anomaly flags",
    scannerStatus,
    scannerFlagCount
      ? scannerFlagCount + " record(s) carry an anomaly flag from scanner metadata. A flag is a review lead, not proof of a rogue AP or Evil Twin."
      : rows.length ? "The scanner did not flag any observed access point records." : "No scanner records are available.",
    scannerFlagCount
      ? "Compare flagged BSSIDs with an approved AP inventory and controller records before escalating."
      : "Maintain a trusted AP inventory and compare it against future scan observations.",
    { flaggedRecords: scannerFlagCount },
  ));

  const latencyStatus = latency === null ? "insufficient"
    : latency >= WIRELESS_AUDIT_THRESHOLDS.latencyCriticalMs ? "critical"
      : latency >= WIRELESS_AUDIT_THRESHOLDS.latencyWarningMs ? "warning" : "pass";
  checks.push(makeCheck(
    "gateway_latency",
    "Diagnostic latency",
    latencyStatus,
    latency === null ? "No valid latency measurement was reported by the latest diagnostics response."
      : "Latest reported diagnostic latency: " + latency.toFixed(1) + " ms.",
    latencyStatus === "warning" || latencyStatus === "critical"
      ? "Repeat diagnostics under idle and loaded conditions, then inspect gateway and upstream path segments."
      : "Compare repeated measurements over time; a single latency sample is not an SLA measurement.",
    { latencyMs: latency, warningThresholdMs: WIRELESS_AUDIT_THRESHOLDS.latencyWarningMs, criticalThresholdMs: WIRELESS_AUDIT_THRESHOLDS.latencyCriticalMs },
  ));

  const lossStatus = packetLoss === null ? "insufficient"
    : packetLoss >= WIRELESS_AUDIT_THRESHOLDS.packetLossCriticalPct ? "critical"
      : packetLoss >= WIRELESS_AUDIT_THRESHOLDS.packetLossWarningPct ? "warning" : "pass";
  checks.push(makeCheck(
    "packet_loss",
    "Diagnostic packet loss",
    lossStatus,
    packetLoss === null ? "No valid packet-loss measurement was reported by the latest diagnostics response."
      : "Latest reported diagnostic packet loss: " + packetLoss.toFixed(1) + "%.",
    lossStatus === "warning" || lossStatus === "critical"
      ? "Repeat the probe and compare local-gateway and Internet-path results to isolate the loss location."
      : "Continue observing packet loss over time; a zero-loss sample does not guarantee sustained service quality.",
    { packetLossPct: packetLoss, warningThresholdPct: WIRELESS_AUDIT_THRESHOLDS.packetLossWarningPct, criticalThresholdPct: WIRELESS_AUDIT_THRESHOLDS.packetLossCriticalPct },
  ));

  const bandNames = ["2.4GHz", "5GHz", "6GHz"];
  const bands = bandNames.map(band => {
    const bandRows = rows.filter(network => network.band === band);
    const measuredBand = bandRows.map(signalValue).filter(value => value !== null);
    return {
      band,
      accessPoints: bandRows.length,
      measuredRssi: measuredBand.length,
      meanRssiDbm: measuredBand.length ? Number((measuredBand.reduce((sum, value) => sum + value, 0) / measuredBand.length).toFixed(1)) : null,
    };
  });

  const summary = {
    passed: checks.filter(check => check.status === "pass").length,
    warnings: checks.filter(check => check.status === "warning").length,
    critical: checks.filter(check => check.status === "critical").length,
    insufficient: checks.filter(check => check.status === "insufficient").length,
    total: checks.length,
  };

  return {
    version: 1,
    source: "live",
    generatedAt: typeof generatedAt === "string" && Number.isFinite(Date.parse(generatedAt)) ? generatedAt : new Date().toISOString(),
    checks,
    summary,
    evidence: {
      accessPoints: rows.length,
      measuredRssi: rssiRows.length,
      measuredSnr: snrRows.length,
      knownSecurity: securedCount + openCount + legacyCount,
      channelMetadata: channelRows.length,
      latency: latency !== null,
      packetLoss: packetLoss !== null,
      unknownSecurity: unknownSecurityCount,
    },
    bands,
  };
}

function csvCell(value) {
  const text = String(value ?? "");
  const protectedText = /^[\s]*[=+@\-]/.test(text) ? "'" + text : text;
  return '"' + protectedText.replace(/"/g, '""') + '"';
}

export function buildWirelessAssuranceCsv(report) {
  const rows = [
    ["Generated at", report?.generatedAt || ""],
    ["Observation source", report?.source || "unavailable"],
    [],
    ["Check", "Status", "Detail", "Recommendation"],
    ...(Array.isArray(report?.checks) ? report.checks.map(check => [
      check.title, check.status, check.detail, check.recommendation,
    ]) : []),
    [],
    ["Evidence", "Count / state"],
    ["Access points", report?.evidence?.accessPoints ?? 0],
    ["Measured RSSI", report?.evidence?.measuredRssi ?? 0],
    ["Measured SNR", report?.evidence?.measuredSnr ?? 0],
    ["Known security modes", report?.evidence?.knownSecurity ?? 0],
    ["Channel metadata", report?.evidence?.channelMetadata ?? 0],
    ["Latency measured", report?.evidence?.latency ? "yes" : "no"],
    ["Packet loss measured", report?.evidence?.packetLoss ? "yes" : "no"],
  ];
  return rows.map(row => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
