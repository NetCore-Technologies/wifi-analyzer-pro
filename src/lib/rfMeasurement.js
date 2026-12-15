/** Parse a real adapter-provided RSSI/noise value without coercing null to zero. */
export function finiteDbm(value) {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= -127 && number <= 0 ? number : null;
}

/** Prefer adapter-reported SNR, otherwise derive it only from real RSSI and noise. */
export function deriveSnr(network, rssi, noise) {
  const raw = network?.snr ?? network?.snr_db;
  if (raw !== null && raw !== undefined && raw !== '') {
    const value = Number(raw);
    if (Number.isFinite(value) && value >= -100 && value <= 100) return value;
  }
  return rssi !== null && noise !== null ? rssi - noise : null;
}

/** Return a valid IEEE primary channel, or null when the adapter omitted it. */
export function channelNumber(network) {
  const raw = network?.channel ?? network?.ch;
  if (raw === null || raw === undefined || raw === '') return null;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 1 && value <= 233 ? value : null;
}
