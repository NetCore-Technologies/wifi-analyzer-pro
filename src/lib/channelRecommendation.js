const CHANNELS = {
  '2.4GHz': [1, 6, 11],
  '5GHz': [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165],
  '6GHz': Array.from({ length: 59 }, (_, index) => 1 + index * 4),
};

const BAND_WIDTHS = new Set([20, 40, 80, 160, 320]);

export function channelCenterMhz(band, channel, frequencyGhz) {
  const explicit = Number(frequencyGhz);
  if (Number.isFinite(explicit) && explicit > 0) return explicit < 100 ? explicit * 1000 : explicit;
  if (band === '2.4GHz') return channel === 14 ? 2484 : 2407 + channel * 5;
  if (band === '5GHz') return 5000 + channel * 5;
  if (band === '6GHz') return channel === 2 ? 5935 : 5950 + channel * 5;
  return null;
}

function readChannel(network) {
  const value = Number(network?.channel ?? network?.ch);
  return Number.isInteger(value) && value >= 1 && value <= 233 ? value : null;
}

function readRssi(network) {
  const raw = network?.rssi_dbm ?? network?.rssi;
  if (raw === null || raw === undefined || raw === '') return null;
  const value = Number(raw);
  return Number.isFinite(value) && value >= -127 && value <= 0 ? value : null;
}

function observedCenterMhz(network, band, channel, width) {
  const explicit = Number(network?.center_frequency_mhz ?? network?.center_frequency);
  if (Number.isFinite(explicit) && explicit > 0) return explicit < 100 ? explicit * 1000 : explicit;
  if (width === 20) return channelCenterMhz(band, channel, network.frequency);

  if (band === '5GHz') {
    const groups = {
      40: [
        [36, 40], [44, 48], [52, 56], [60, 64],
        [100, 104], [108, 112], [116, 120], [124, 128],
        [132, 136], [140, 144], [149, 153], [157, 161],
        [165, 169], [173, 177],
      ],
      80: [
        [36, 40, 44, 48], [52, 56, 60, 64], [100, 104, 108, 112],
        [116, 120, 124, 128], [132, 136, 140, 144], [149, 153, 157, 161],
        [165, 169, 173, 177],
      ],
      160: [
        [36, 40, 44, 48, 52, 56, 60, 64],
        [100, 104, 108, 112, 116, 120, 124, 128],
        [149, 153, 157, 161, 165, 169, 173, 177],
      ],
    };
    const group = (groups[width] || []).find(channels => channels.includes(channel));
    if (group) return channelCenterMhz(band, (group[0] + group[group.length - 1]) / 2);
  }

  if (band === '6GHz' && [40, 80, 160, 320].includes(width)) {
    const channelSpan = width / 5;
    const first = 1 + Math.floor((channel - 1) / channelSpan) * channelSpan;
    const channelCount = width / 20;
    return channelCenterMhz(band, first + (channelCount - 1) * 2);
  }

  return channelCenterMhz(band, channel, network.frequency);
}

function signalWeight(rssi) {
  if (rssi === null) return 0.2;
  return Math.max(0.025, Math.min(1, 10 ** ((rssi + 67) / 20)));
}

function overlapMHz(firstCenter, firstWidth, secondCenter, secondWidth) {
  const low = Math.max(firstCenter - firstWidth / 2, secondCenter - secondWidth / 2);
  const high = Math.min(firstCenter + firstWidth / 2, secondCenter + secondWidth / 2);
  return Math.max(0, high - low);
}

function evaluateCandidate(networks, band, channel) {
  const center = channelCenterMhz(band, channel);
  const width = 20;
  let coChannelCount = 0;
  let adjacentChannelCount = 0;
  let weightedScore = 0;
  let overlappedBssCount = 0;
  let knownWidthCount = 0;
  let assumedWidthCount = 0;

  for (const network of networks) {
    if (network?.band !== band) continue;
    const observedChannel = readChannel(network);
    if (observedChannel === null) continue;
    const rawWidth = Number(network.channel_width_mhz ?? network.width_mhz ?? network.channel_width);
    const observedWidth = BAND_WIDTHS.has(rawWidth) ? rawWidth : 20;
    const observedCenter = observedCenterMhz(network, band, observedChannel, observedWidth);
    if (!Number.isFinite(observedCenter)) continue;
    if (BAND_WIDTHS.has(rawWidth)) knownWidthCount += 1;
    else assumedWidthCount += 1;

    const overlap = overlapMHz(center, width, observedCenter, observedWidth);
    if (overlap <= 0) continue;
    overlappedBssCount += 1;
    const sameChannel = observedChannel === channel;
    if (sameChannel) coChannelCount += 1;
    else adjacentChannelCount += 1;

    const fraction = overlap / Math.min(width, observedWidth);
    weightedScore += fraction * signalWeight(readRssi(network)) * (sameChannel ? 1 : 1.25);
  }

  return {
    channel,
    width_mhz: width,
    co_channel_count: coChannelCount,
    adjacent_channel_count: adjacentChannelCount,
    overlapping_bss_count: overlappedBssCount,
    weighted_score: Math.round(weightedScore * 1000) / 1000,
    observed_width_count: knownWidthCount,
    assumed_width_count: assumedWidthCount,
  };
}

/**
 * Rank conservative primary-channel candidates using scan-time BSS centre
 * frequencies, reported channel widths and measured RSSI. This is not airtime
 * utilisation, a propagation model or a country-specific regulatory decision.
 */
export function recommendBandChannels(networks, band) {
  const records = Array.isArray(networks) ? networks : [];
  const observations = records.filter(network => network?.band === band && readChannel(network) !== null);
  if (!observations.length) {
    return {
      band,
      status: 'insufficient_observations',
      observation_count: 0,
      candidates: [],
      recommended_channel: null,
      basis: 'No live BSS channel observations were returned for this band.',
    };
  }

  const candidates = (CHANNELS[band] || [])
    .map(channel => evaluateCandidate(records, band, channel))
    .sort((first, second) => (
      first.weighted_score - second.weighted_score
      || first.overlapping_bss_count - second.overlapping_bss_count
      || first.channel - second.channel
    ));

  return {
    band,
    status: 'ranked',
    observation_count: observations.length,
    candidates,
    recommended_channel: candidates[0]?.channel ?? null,
    basis: '20 MHz candidate channels scored against measured BSS centre frequencies, reported widths and RSSI.',
  };
}

export function recommendChannels(networks) {
  return ['2.4GHz', '5GHz', '6GHz'].map(band => recommendBandChannels(networks, band));
}
