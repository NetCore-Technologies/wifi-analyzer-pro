import test from 'node:test';
import assert from 'node:assert/strict';
import {
  channelCenterMhz,
  recommendBandChannels,
  recommendChannels,
} from './channelRecommendation.js';

test('maps primary channels to band centre frequencies', () => {
  assert.equal(channelCenterMhz('2.4GHz', 6), 2437);
  assert.equal(channelCenterMhz('5GHz', 36), 5180);
  assert.equal(channelCenterMhz('6GHz', 5), 5975);
  assert.equal(channelCenterMhz('6GHz', 2), 5935);
});

test('ranks a clean 2.4 GHz channel ahead of a heavily occupied co-channel', () => {
  const networks = [
    { band: '2.4GHz', channel: 1, rssi: -42, bssid: '00:00:00:00:00:01' },
    { band: '2.4GHz', channel: 1, rssi: -55, bssid: '00:00:00:00:00:02' },
    { band: '2.4GHz', channel: 6, rssi: -65, bssid: '00:00:00:00:00:03' },
  ];
  const result = recommendBandChannels(networks, '2.4GHz');
  assert.equal(result.status, 'ranked');
  assert.equal(result.recommended_channel, 11);
  assert.ok(result.candidates.find(item => item.channel === 1).co_channel_count > 0);
  assert.equal(result.candidates.find(item => item.channel === 11).overlapping_bss_count, 0);
});

test('counts adjacent spectral overlap separately from co-channel contention', () => {
  const result = recommendBandChannels([
    { band: '5GHz', channel: 36, rssi: -55, channel_width_mhz: 80 },
  ], '5GHz');
  const channel36 = result.candidates.find(item => item.channel === 36);
  const channel48 = result.candidates.find(item => item.channel === 48);
  assert.equal(channel36.co_channel_count, 1);
  assert.equal(channel48.adjacent_channel_count, 1);
  assert.equal(channel48.co_channel_count, 0);
});

test('weights stronger neighbouring access points more heavily', () => {
  const weak = recommendBandChannels([{ band: '5GHz', channel: 36, rssi: -90 }], '5GHz');
  const strong = recommendBandChannels([{ band: '5GHz', channel: 36, rssi: -45 }], '5GHz');
  assert.ok(
    strong.candidates.find(item => item.channel === 36).weighted_score
    > weak.candidates.find(item => item.channel === 36).weighted_score,
  );
});

test('never recommends a band for which the scanner returned no observations', () => {
  const results = recommendChannels([{ band: '2.4GHz', channel: 1, rssi: -60 }]);
  assert.equal(results[0].recommended_channel, 6);
  assert.equal(results[1].status, 'insufficient_observations');
  assert.equal(results[2].recommended_channel, null);
});

test('uses the bonded 80 MHz block centre when channel width is reported', () => {
  const result = recommendBandChannels([
    { band: '5GHz', channel: 36, rssi: -55, channel_width_mhz: 80 },
  ], '5GHz');
  const channel48 = result.candidates.find(item => item.channel === 48);
  assert.equal(channel48.adjacent_channel_count, 1);
});

test('does not turn null RSSI into a zero-dBm strong signal', () => {
  const missing = recommendBandChannels([{ band: '5GHz', channel: 36, rssi: null }], '5GHz');
  const unknown = recommendBandChannels([{ band: '5GHz', channel: 36 }], '5GHz');
  assert.equal(
    missing.candidates.find(item => item.channel === 36).weighted_score,
    unknown.candidates.find(item => item.channel === 36).weighted_score,
  );
});

test('uses the correct centre frequency for bonded 6 GHz channels', () => {
  const result = recommendBandChannels([
    { band: '6GHz', channel: 5, rssi: -55, channel_width_mhz: 80 },
  ], '6GHz');
  const channel13 = result.candidates.find(item => item.channel === 13);
  assert.equal(channel13.adjacent_channel_count, 1);
});

test('does not infer reported channel width when the adapter provides none', () => {
  const result = recommendBandChannels([{ band: '6GHz', channel: 5, rssi: -60 }], '6GHz');
  const selected = result.candidates.find(item => item.channel === 5);
  assert.equal(selected.assumed_width_count, 1);
  assert.equal(selected.observed_width_count, 0);
});
