import test from 'node:test';
import assert from 'node:assert/strict';
import { buildWirelessAssuranceCsv, buildWirelessAssuranceReport } from './wirelessAssurance.js';

const generatedAt = '2026-11-29T00:00:00.000Z';

test('does not assess demo, cached or unavailable observations as live evidence', () => {
  const report = buildWirelessAssuranceReport({
    networks: [{ ssid: 'Example', rssi: -40, sec: 'WPA3' }],
    isLive: false,
    generatedAt,
  });
  assert.equal(report.source, 'unavailable');
  assert.equal(report.evidence.accessPoints, 0);
  assert.equal(report.checks[0].status, 'insufficient');
});

test('reports open and legacy security separately from unknown security metadata', () => {
  const report = buildWirelessAssuranceReport({
    isLive: true,
    generatedAt,
    networks: [
      { ssid: 'Open', sec: 'Open', rssi: -55, band: '2.4GHz', ch: 1 },
      { ssid: 'Old', sec: 'WEP', rssi: -80, band: '2.4GHz', ch: 1 },
      { ssid: 'Protected', sec: 'WPA3', rssi: -60, band: '6GHz', ch: 5 },
      { ssid: 'Unknown', sec: 'Unknown', rssi: null },
    ],
  });
  const check = report.checks.find(item => item.id === 'advertised_security');
  assert.equal(check.status, 'critical');
  assert.deepEqual(check.evidence, { open: 1, legacy: 1, secured: 1, unknown: 1 });
  assert.equal(report.evidence.knownSecurity, 3);
});

test('flags weak signal and low SNR only from valid measured values', () => {
  const report = buildWirelessAssuranceReport({
    isLive: true,
    generatedAt,
    networks: [
      { rssi: -80, snr: 12, sec: 'WPA2' },
      { rssi: -55, snr: null, sec: 'WPA2' },
      { rssi: null, snr: 'unknown', sec: 'WPA2' },
    ],
  });
  assert.equal(report.checks.find(item => item.id === 'weak_signal').status, 'warning');
  assert.equal(report.checks.find(item => item.id === 'signal_to_noise').status, 'warning');
  assert.equal(report.evidence.measuredRssi, 2);
  assert.equal(report.evidence.measuredSnr, 1);
});

test('keeps channel reuse distinct from airtime measurement', () => {
  const networks = Array.from({ length: 5 }, (_, index) => ({
    ssid: 'AP ' + index,
    band: '5GHz',
    ch: 36,
    sec: 'WPA2',
  }));
  const report = buildWirelessAssuranceReport({ networks, isLive: true, generatedAt });
  const check = report.checks.find(item => item.id === 'channel_reuse');
  assert.equal(check.status, 'warning');
  assert.match(check.detail, /airtime utilisation and interference are not measured/i);
  assert.equal(check.evidence.reusedChannels[0].count, 5);
});

test('uses explicit thresholds for latency, loss and scanner flags', () => {
  const report = buildWirelessAssuranceReport({
    isLive: true,
    generatedAt,
    diagnostics: { latency_ms: 320, packet_loss_pct: 12 },
    networks: [{ sec: 'WPA2', rogue: true, rssi: -50, snr: 30, ch: 36, band: '5GHz' }],
  });
  assert.equal(report.checks.find(item => item.id === 'gateway_latency').status, 'critical');
  assert.equal(report.checks.find(item => item.id === 'packet_loss').status, 'critical');
  assert.equal(report.checks.find(item => item.id === 'scanner_flags').status, 'warning');
  assert.match(report.checks.find(item => item.id === 'scanner_flags').detail, /not proof of a rogue AP/i);
});

test('missing measurements remain insufficient instead of becoming healthy zeros', () => {
  const report = buildWirelessAssuranceReport({
    networks: [{ ssid: 'One', sec: 'Unknown' }],
    isLive: true,
    generatedAt,
    diagnostics: { latency_ms: null, packet_loss_pct: null },
  });
  assert.equal(report.checks.find(item => item.id === 'signal_to_noise').status, 'insufficient');
  assert.equal(report.checks.find(item => item.id === 'gateway_latency').status, 'insufficient');
  assert.equal(report.checks.find(item => item.id === 'packet_loss').status, 'insufficient');
  assert.equal(report.checks.find(item => item.id === 'advertised_security').status, 'insufficient');
});

test('CSV export includes evidence and neutralises spreadsheet formula cells', () => {
  const report = buildWirelessAssuranceReport({
    isLive: true,
    generatedAt,
    networks: [{ ssid: 'Test', sec: 'WPA2' }],
  });
  report.checks[0].detail = '=HYPERLINK("https://example.invalid")';
  const csv = buildWirelessAssuranceCsv(report);
  assert.match(csv, /'=/);
  assert.match(csv, /"Access points","1"/);
  assert.match(csv, /"Observation source","live"/);
});
