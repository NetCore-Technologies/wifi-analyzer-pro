import test from 'node:test';
import assert from 'node:assert/strict';
import { channelNumber, deriveSnr, finiteDbm } from './rfMeasurement.js';

test('does not coerce absent RSSI or noise values to zero dBm', () => {
  assert.equal(finiteDbm(null), null);
  assert.equal(finiteDbm(undefined), null);
  assert.equal(finiteDbm(''), null);
  assert.equal(finiteDbm(-63), -63);
  assert.equal(finiteDbm(-128), null);
});

test('derives SNR only when signal and noise are both real measurements', () => {
  assert.equal(deriveSnr({}, -60, -95), 35);
  assert.equal(deriveSnr({}, -60, null), null);
  assert.equal(deriveSnr({ snr: null, snr_db: null }, -60, null), null);
  assert.equal(deriveSnr({ snr: 28 }, -60, null), 28);
});

test('rejects missing and out-of-range primary channel values', () => {
  assert.equal(channelNumber({ channel: null }), null);
  assert.equal(channelNumber({}), null);
  assert.equal(channelNumber({ channel: 0 }), null);
  assert.equal(channelNumber({ channel: 36 }), 36);
  assert.equal(channelNumber({ ch: '149' }), 149);
});
