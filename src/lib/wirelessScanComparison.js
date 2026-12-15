const BSSID_PATTERN = /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/;
const MAX_RECORDS = 2048;
const MAX_INTERFACE_LENGTH = 128;
const MAX_LABEL_LENGTH = 80;

function normaliseBssid(value) {
  if (typeof value !== "string") return null;
  const bssid = value.trim().replace(/-/g, ":").toUpperCase();
  if (!BSSID_PATTERN.test(bssid)) return null;
  const firstOctet = Number.parseInt(bssid.slice(0, 2), 16);
  if ((firstOctet & 1) !== 0 || bssid === "00:00:00:00:00:00") return null;
  return bssid;
}

function boundedString(value, maximum) {
  if (typeof value !== "string") return "";
  const cleaned = value.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  return cleaned.length <= maximum ? cleaned : cleaned.slice(0, maximum);
}

function boundedNumber(value, minimum, maximum, integer = false) {
  if (value === null || value === undefined || value === "" || typeof value === "boolean") return null;
  const number = Number(value);
  if (!Number.isFinite(number) || number < minimum || number > maximum) return null;
  return integer && !Number.isInteger(number) ? null : number;
}

function captureTimestamp(value) {
  const timestamp = value instanceof Date ? value.getTime() : typeof value === "string" ? Date.parse(value) : Number(value);
  if (!Number.isFinite(timestamp) || timestamp <= 0 || timestamp > Date.now() + 5 * 60 * 1000) {
    throw new TypeError("Scan timestamp must be a valid current or past date.");
  }
  return new Date(timestamp).toISOString();
}

function normaliseRecord(network) {
  const bssid = normaliseBssid(network?.bssid);
  if (!bssid) return null;
  return {
    bssid,
    ssid: boundedString(network?.ssid, 32),
    band: boundedString(network?.band, 16) || "Unknown",
    channel: boundedNumber(network?.channel ?? network?.ch, 1, 233, true),
    security: boundedString(network?.security ?? network?.sec, 64) || "Unknown",
    width: boundedString(network?.width_mhz ?? network?.width, 16),
    rssi_dbm: boundedNumber(network?.rssi ?? network?.rssi_dbm, -127, 0),
    snr_db: boundedNumber(network?.snr, -20, 150),
  };
}

function normaliseRecords(networks) {
  if (!Array.isArray(networks)) throw new TypeError("Scan observations must be an array.");
  if (networks.length > MAX_RECORDS * 2) throw new RangeError("Scan contains too many access point records.");
  const records = [];
  const seen = new Set();
  let rejected = 0;
  for (let index = 0; index < networks.length; index += 1) {
    if (records.length >= MAX_RECORDS) {
      rejected += networks.length - index;
      break;
    }
    const record = normaliseRecord(networks[index]);
    if (!record || seen.has(record.bssid)) {
      rejected += 1;
      continue;
    }
    seen.add(record.bssid);
    records.push(record);
  }
  records.sort((first, second) => first.bssid.localeCompare(second.bssid));
  return { records, rejected };
}

function normaliseInterface(value) {
  return boundedString(value, MAX_INTERFACE_LENGTH);
}

/** Create a browser-local baseline from a successful live scan only. */
export function createWirelessScanSnapshot({
  source,
  networks,
  interfaceName = "",
  capturedAt = Date.now(),
  label = "RF baseline",
} = {}) {
  if (source !== "live") throw new TypeError("Only a successful live scan can be captured as a baseline.");
  const timestamp = captureTimestamp(capturedAt);
  const { records, rejected } = normaliseRecords(networks);
  if (!records.length) throw new TypeError("The live scan did not contain any valid BSSID records.");
  return {
    version: 1,
    source: "live",
    label: boundedString(label, MAX_LABEL_LENGTH) || "RF baseline",
    interfaceName: normaliseInterface(interfaceName),
    capturedAt: timestamp,
    recordCount: records.length,
    rejectedRecordCount: rejected,
    records,
  };
}

/** Re-validate and bound data restored from browser storage before use. */
export function normaliseStoredWirelessScanSnapshot(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.version !== 1 || value.source !== "live") {
    throw new TypeError("The saved RF baseline has an unsupported format.");
  }
  const snapshot = createWirelessScanSnapshot({
    source: "live",
    networks: value.records,
    interfaceName: value.interfaceName,
    capturedAt: value.capturedAt,
    label: value.label,
  });
  return {
    ...snapshot,
    rejectedRecordCount: snapshot.rejectedRecordCount + (Number.isInteger(value.rejectedRecordCount) && value.rejectedRecordCount > 0 ? Math.min(value.rejectedRecordCount, MAX_RECORDS) : 0),
  };
}

function securityRank(value) {
  const security = boundedString(value, 64).toLowerCase();
  if (!security || /^(unknown|n\/a|not reported|—|-)$/.test(security)) return null;
  if (/^(open|none|disabled|unencrypted|no encryption)$/.test(security)) return 0;
  if (/\bwep\b|\btkip\b|wpa-?1|legacy/.test(security)) return 1;
  if (/wpa3|sae|owe/.test(security)) return 3;
  if (/wpa2|802\.1x|\beap\b/.test(security)) return 2;
  return null;
}

function metadataChanges(previous, current) {
  const fields = [
    ["ssid", "SSID"],
    ["band", "Band"],
    ["channel", "Channel"],
    ["security", "Security"],
    ["width", "Channel width"],
  ];
  return fields.filter(([key]) => previous[key] !== current[key]).map(([key, label]) => ({
    field: key,
    label,
    before: previous[key],
    after: current[key],
  }));
}

/** Compare snapshots by unicast BSSID. Missing BSSIDs mean not observed, not offline. */
export function compareWirelessSnapshots(baselineInput, currentInput, {
  signalShiftThresholdDb = 10,
} = {}) {
  const baseline = normaliseStoredWirelessScanSnapshot(baselineInput);
  const current = normaliseStoredWirelessScanSnapshot(currentInput);
  const threshold = boundedNumber(signalShiftThresholdDb, 3, 30);
  if (threshold === null) throw new RangeError("Signal change threshold must be between 3 and 30 dB.");
  if (baseline.interfaceName !== current.interfaceName && (baseline.interfaceName || current.interfaceName)) {
    throw new RangeError("The baseline and current scan use different Wi-Fi interfaces. Capture a new baseline for the active interface.");
  }

  const baselineMap = new Map(baseline.records.map(record => [record.bssid, record]));
  const currentMap = new Map(current.records.map(record => [record.bssid, record]));
  const added = [];
  const notObserved = [];
  const changed = [];
  const signalShifts = [];

  for (const [bssid, record] of currentMap) {
    const previous = baselineMap.get(bssid);
    if (!previous) {
      const rank = securityRank(record.security);
      added.push({ ...record, severity: rank === 0 || rank === 1 ? "warning" : "info" });
      continue;
    }

    const changes = metadataChanges(previous, record);
    const beforeSecurity = securityRank(previous.security);
    const afterSecurity = securityRank(record.security);
    const securityDowngrade = beforeSecurity !== null && afterSecurity !== null && afterSecurity < beforeSecurity;
    const signalDeltaDb = previous.rssi_dbm !== null && record.rssi_dbm !== null
      ? Number((record.rssi_dbm - previous.rssi_dbm).toFixed(1))
      : null;
    if (signalDeltaDb !== null && Math.abs(signalDeltaDb) >= threshold) {
      signalShifts.push({
        bssid,
        ssid: record.ssid,
        band: record.band,
        beforeRssiDbm: previous.rssi_dbm,
        currentRssiDbm: record.rssi_dbm,
        deltaDb: signalDeltaDb,
        direction: signalDeltaDb > 0 ? "stronger" : "weaker",
      });
    }
    if (changes.length) {
      changed.push({
        ...record,
        previous,
        changes,
        signalDeltaDb,
        securityDowngrade,
        severity: securityDowngrade ? "critical" : "warning",
      });
    }
  }

  for (const [bssid, record] of baselineMap) {
    if (!currentMap.has(bssid)) notObserved.push(record);
  }

  added.sort((first, second) => first.bssid.localeCompare(second.bssid));
  notObserved.sort((first, second) => first.bssid.localeCompare(second.bssid));
  changed.sort((first, second) => first.bssid.localeCompare(second.bssid));
  signalShifts.sort((first, second) => Math.abs(second.deltaDb) - Math.abs(first.deltaDb));

  const changedBssids = new Set([
    ...changed.map(item => item.bssid),
    ...signalShifts.map(item => item.bssid),
  ]);

  return {
    version: 1,
    baseline: { label: baseline.label, interfaceName: baseline.interfaceName, capturedAt: baseline.capturedAt, recordCount: baseline.recordCount },
    current: { interfaceName: current.interfaceName, capturedAt: current.capturedAt, recordCount: current.recordCount, rejectedRecordCount: current.rejectedRecordCount },
    summary: {
      added: added.length,
      notObserved: notObserved.length,
      changed: changed.length,
      signalShifts: signalShifts.length,
      securityDowngrades: changed.filter(item => item.securityDowngrade).length,
      unchanged: [...currentMap.keys()].filter(key => baselineMap.has(key) && !changedBssids.has(key)).length,
    },
    added,
    notObserved,
    changed,
    signalShifts,
    note: "BSSID differences describe two scan snapshots. An access point absent from the current scan may be out of range, hidden, temporarily unavailable or missed by the adapter; this comparison does not prove that it is offline or malicious.",
  };
}

function csvCell(value) {
  let text = value === null || value === undefined ? "" : String(value);
  if (typeof value === "string" && /^[\t\r ]*[=+\-@]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
}

export function buildWirelessScanDiffCsv(comparison) {
  if (!comparison || comparison.version !== 1) throw new TypeError("A valid scan comparison is required.");
  const rows = [[
    "change_type", "severity", "bssid", "ssid", "band", "channel", "security",
    "baseline_rssi_dbm", "current_rssi_dbm", "signal_delta_db", "details",
  ]];
  for (const item of comparison.added || []) {
    rows.push(["added", item.severity, item.bssid, item.ssid, item.band, item.channel, item.security, "", item.rssi_dbm, "", "New BSSID observed; verify against the authorised AP inventory."]);
  }
  for (const item of comparison.notObserved || []) {
    rows.push(["not_observed", "info", item.bssid, item.ssid, item.band, item.channel, item.security, item.rssi_dbm, "", "", "Not observed in the current scan; not proof of an offline AP."]);
  }
  for (const item of comparison.changed || []) {
    const details = item.changes.map(change => change.label + ": " + (change.before ?? "—") + " → " + (change.after ?? "—")).join("; ");
    rows.push(["changed", item.severity, item.bssid, item.ssid, item.band, item.channel, item.security,
      item.previous?.rssi_dbm, item.rssi_dbm, item.signalDeltaDb, details]);
  }
  for (const item of comparison.signalShifts || []) {
    rows.push(["signal_shift", "info", item.bssid, item.ssid, item.band, "", "",
      item.beforeRssiDbm, item.currentRssiDbm, item.deltaDb, "Signal " + item.direction + " by " + Math.abs(item.deltaDb) + " dB."]);
  }
  return rows.map(row => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
