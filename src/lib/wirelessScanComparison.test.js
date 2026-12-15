import test from "node:test";
import assert from "node:assert/strict";
import {
  buildWirelessScanDiffCsv,
  compareWirelessSnapshots,
  createWirelessScanSnapshot,
  normaliseStoredWirelessScanSnapshot,
} from "./wirelessScanComparison.js";

const BASE_TIME = "2026-11-28T09:00:00.000Z";
const CURRENT_TIME = "2026-11-28T10:00:00.000Z";
const CORP_BSSID = "AA:BB:CC:DD:EE:FF";
const GUEST_BSSID = "00:11:22:33:44:55";
const NEW_BSSID = "02:10:20:30:40:50";

function snapshot(networks, capturedAt = BASE_TIME, interfaceName = "wlan0") {
  return createWirelessScanSnapshot({
    source: "live",
    networks,
    interfaceName,
    capturedAt,
    label: "Office baseline",
  });
}

test("captures only valid, unique unicast BSSID observations from live scans", () => {
  const result = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", sec: "WPA3", rssi: -50 },
    { bssid: "aa-bb-cc-dd-ee-ff", ssid: "duplicate", channel: 40 },
    { bssid: "bad", ssid: "invalid" },
    { bssid: "FF:FF:FF:FF:FF:FF", ssid: "multicast" },
    { bssid: GUEST_BSSID, ssid: "Guest", channel: 6, band: "2.4GHz", sec: "WPA2", rssi: null },
  ]);
  assert.equal(result.records.length, 2);
  assert.ok(result.records.some(item => item.bssid === CORP_BSSID));
  assert.equal(result.rejectedRecordCount, 3);
  assert.equal(result.records.find(item => item.bssid === GUEST_BSSID).rssi_dbm, null);
});

test("rejects demo/cached observations and empty scans as baselines", () => {
  assert.throws(() => createWirelessScanSnapshot({
    source: "demo",
    networks: [{ bssid: CORP_BSSID, ssid: "Corp" }],
  }), /live scan/);
  assert.throws(() => createWirelessScanSnapshot({
    source: "live",
    networks: [{ ssid: "no BSSID" }],
  }), /valid BSSID/);
});

test("reports new and no-longer-observed BSSIDs without calling them rogue/offline", () => {
  const baseline = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", sec: "WPA3", rssi: -50 },
    { bssid: GUEST_BSSID, ssid: "Guest", channel: 6, band: "2.4GHz", sec: "WPA2", rssi: -70 },
  ]);
  const current = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", sec: "WPA3", rssi: -51 },
    { bssid: NEW_BSSID, ssid: "Corp", channel: 149, band: "5GHz", sec: "WPA3", rssi: -65 },
  ], CURRENT_TIME);
  const comparison = compareWirelessSnapshots(baseline, current);
  assert.equal(comparison.summary.added, 1);
  assert.equal(comparison.summary.notObserved, 1);
  assert.equal(comparison.added[0].bssid, NEW_BSSID);
  assert.equal(comparison.added[0].severity, "info");
  assert.equal(comparison.notObserved[0].bssid, GUEST_BSSID);
  assert.match(comparison.note, /does not prove/);
});

test("detects channel, band, width and SSID changes for a stable BSSID", () => {
  const baseline = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", width: "80MHz", sec: "WPA3", rssi: -50 },
  ]);
  const current = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp-Staff", channel: 44, band: "5GHz", width: "40MHz", sec: "WPA3", rssi: -52 },
  ], CURRENT_TIME);
  const comparison = compareWirelessSnapshots(baseline, current);
  assert.equal(comparison.summary.changed, 1);
  assert.deepEqual(comparison.changed[0].changes.map(item => item.field), ["ssid", "channel", "width"]);
  assert.equal(comparison.changed[0].severity, "warning");
});

test("flags an advertised security downgrade for operator review", () => {
  const baseline = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", sec: "WPA3", rssi: -50 },
  ]);
  const current = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", sec: "Open", rssi: -50 },
  ], CURRENT_TIME);
  const comparison = compareWirelessSnapshots(baseline, current);
  assert.equal(comparison.summary.securityDowngrades, 1);
  assert.equal(comparison.changed[0].securityDowngrade, true);
  assert.equal(comparison.changed[0].severity, "critical");
});

test("signal shifts require measured values on both scans and the configured delta threshold", () => {
  const baseline = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", band: "5GHz", channel: 36, sec: "WPA3", rssi: -50 },
    { bssid: GUEST_BSSID, ssid: "Guest", band: "2.4GHz", channel: 6, sec: "WPA2", rssi: null },
  ]);
  const current = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", band: "5GHz", channel: 36, sec: "WPA3", rssi: -64 },
    { bssid: GUEST_BSSID, ssid: "Guest", band: "2.4GHz", channel: 6, sec: "WPA2", rssi: -30 },
  ], CURRENT_TIME);
  const comparison = compareWirelessSnapshots(baseline, current, { signalShiftThresholdDb: 10 });
  assert.equal(comparison.summary.signalShifts, 1);
  assert.equal(comparison.signalShifts[0].direction, "weaker");
  assert.equal(comparison.signalShifts[0].deltaDb, -14);
});

test("prevents comparing snapshots from different Wi-Fi interfaces", () => {
  const baseline = snapshot([{ bssid: CORP_BSSID, ssid: "Corp" }]);
  const current = snapshot([{ bssid: CORP_BSSID, ssid: "Corp" }], CURRENT_TIME, "wlan1");
  assert.throws(() => compareWirelessSnapshots(baseline, current), /different Wi-Fi interfaces/);
});

test("requires both snapshots to identify the same adapter when one is reported", () => {
  const baseline = snapshot([{ bssid: CORP_BSSID, ssid: "Corp" }], BASE_TIME, "wlan0");
  const current = snapshot([{ bssid: CORP_BSSID, ssid: "Corp" }], CURRENT_TIME, "");
  assert.throws(() => compareWirelessSnapshots(baseline, current), /different Wi-Fi interfaces/);
});

test("re-validates persisted baseline structure and bounds invalid stored records", () => {
  const baseline = snapshot([{ bssid: CORP_BSSID, ssid: "Corp" }]);
  const restored = normaliseStoredWirelessScanSnapshot({
    ...baseline,
    records: [...baseline.records, { bssid: "invalid" }],
  });
  assert.equal(restored.records.length, 1);
  assert.equal(restored.rejectedRecordCount, 1);
  assert.throws(() => normaliseStoredWirelessScanSnapshot({ version: 2 }), /unsupported format/);
});

test("exports comparison rows as CSV with formula-safe SSID fields", () => {
  const baseline = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 36, band: "5GHz", sec: "WPA3", rssi: -50 },
    { bssid: GUEST_BSSID, ssid: "Guest", channel: 6, band: "2.4GHz", sec: "WPA2", rssi: -70 },
  ]);
  const current = snapshot([
    { bssid: CORP_BSSID, ssid: "Corp", channel: 40, band: "5GHz", sec: "WPA3", rssi: -51 },
    { bssid: NEW_BSSID, ssid: "=HYPERLINK(\"https://example.invalid\")", channel: 149, band: "5GHz", sec: "Open", rssi: -60 },
  ], CURRENT_TIME);
  const csv = buildWirelessScanDiffCsv(compareWirelessSnapshots(baseline, current));
  assert.match(csv, /change_type/);
  assert.match(csv, /"'=HYPERLINK/);
  assert.match(csv, /not observed in the current scan/i);
});
