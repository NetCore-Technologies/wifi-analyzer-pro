import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, Download, FileImage, MapPin, RefreshCw, Trash2, Upload, Wifi } from 'lucide-react';
import { apiBase, apiFetch } from '../lib/api.js';

const DATABASE_NAME = 'wifi-analyzer-pro-floorplans';
const DATABASE_VERSION = 1;
const SURVEY_KEY = 'active-floorplan-survey';
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const MAX_IMAGE_PIXELS = 60_000_000;
const MAX_POINTS = 1000;

function openSurveyDatabase() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      reject(new Error('This browser does not support local survey storage.'));
      return;
    }
    const request = window.indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains('surveys')) {
        database.createObjectStore('surveys', { keyPath: 'id' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Could not open local survey storage.'));
  });
}

async function readSavedSurvey() {
  const database = await openSurveyDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const request = database.transaction('surveys', 'readonly').objectStore('surveys').get(SURVEY_KEY);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error || new Error('Could not restore the local survey.'));
    });
  } finally {
    database.close();
  }
}

async function writeSavedSurvey(value) {
  const database = await openSurveyDatabase();
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction('surveys', 'readwrite');
      transaction.objectStore('surveys').put(value);
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error || new Error('Could not persist the local survey.'));
      transaction.onabort = () => reject(transaction.error || new Error('Local survey storage was aborted.'));
    });
  } finally {
    database.close();
  }
}

function signalColour(value) {
  if (!Number.isFinite(value)) return '#94a3b8';
  if (value >= -55) return '#10b981';
  if (value >= -67) return '#22d3ee';
  if (value >= -75) return '#f59e0b';
  return '#f43f5e';
}

function finiteDbm(value) {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= -127 && number <= 0 ? number : null;
}

function pointId() {
  return globalThis.crypto?.randomUUID?.() || ('sample-' + Date.now() + '-' + Math.random().toString(16).slice(2));
}

function downloadFile(filename, contents, mimeType) {
  const blob = new Blob([contents], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function drawMeasuredHeatmap(canvas, width, height, points) {
  if (!canvas || !width || !height) return;
  const scale = Math.min(1, 220 / Math.max(width, height));
  const gridWidth = Math.max(1, Math.round(width * scale));
  const gridHeight = Math.max(1, Math.round(height * scale));
  canvas.width = gridWidth;
  canvas.height = gridHeight;
  const context = canvas.getContext('2d');
  if (!context) return;
  context.clearRect(0, 0, gridWidth, gridHeight);
  const measured = points.filter(point => Number.isFinite(point.rssi_dbm)).slice(-250);
  if (!measured.length) return;

  const image = context.createImageData(gridWidth, gridHeight);
  const falloff = Math.max(width, height) * 0.24;
  const colours = measured.map(point => {
    const colour = signalColour(point.rssi_dbm);
    return colour.match(/[a-f0-9]{2}/gi).map(value => parseInt(value, 16));
  });

  for (let y = 0; y < gridHeight; y += 1) {
    for (let x = 0; x < gridWidth; x += 1) {
      const px = (x / Math.max(1, gridWidth - 1)) * width;
      const py = (y / Math.max(1, gridHeight - 1)) * height;
      let weightTotal = 0;
      let r = 0;
      let g = 0;
      let b = 0;
      let nearest = Infinity;
      for (let index = 0; index < measured.length; index += 1) {
        const point = measured[index];
        const dx = px - point.x_px;
        const dy = py - point.y_px;
        const distanceSquared = dx * dx + dy * dy;
        nearest = Math.min(nearest, Math.sqrt(distanceSquared));
        const weight = 1 / (distanceSquared + 400);
        weightTotal += weight;
        r += colours[index][0] * weight;
        g += colours[index][1] * weight;
        b += colours[index][2] * weight;
      }
      const offset = (y * gridWidth + x) * 4;
      const confidenceFade = Math.max(0, 1 - nearest / falloff);
      image.data[offset] = r / weightTotal;
      image.data[offset + 1] = g / weightTotal;
      image.data[offset + 2] = b / weightTotal;
      image.data[offset + 3] = Math.round(150 * confidenceFade);
    }
  }
  context.putImageData(image, 0, 0);
}

export default function InteractiveFloorplanMapper() {
  const [imageBlob, setImageBlob] = useState(null);
  const [imageName, setImageName] = useState('');
  const [imageUrl, setImageUrl] = useState('');
  const [dimensions, setDimensions] = useState({ width: 0, height: 0 });
  const [points, setPoints] = useState([]);
  const [networks, setNetworks] = useState([]);
  const [selectedBssid, setSelectedBssid] = useState('');
  const [floorName, setFloorName] = useState('Level 1');
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('Upload a floorplan, refresh the live AP list, then click where you are standing to take a measurement.');
  const [storageStatus, setStorageStatus] = useState('Restoring local survey…');
  const canvasRef = useRef(null);
  const mapRef = useRef(null);
  const imageInputRef = useRef(null);
  const liveNetworks = useMemo(() => networks.filter(network => (
    typeof network?.bssid === 'string' && finiteDbm(network.rssi ?? network.rssi_dbm) !== null
  )), [networks]);

  useEffect(() => {
    let active = true;
    let restoredUrl = '';
    readSavedSurvey().then(saved => {
      if (!active || !saved) return;
      if (saved.image instanceof Blob) {
        restoredUrl = URL.createObjectURL(saved.image);
        setImageBlob(saved.image);
        setImageName(saved.image_name || 'Saved floorplan');
      }
      if (Array.isArray(saved.points)) setPoints(saved.points.slice(-MAX_POINTS));
      if (saved.floor_name) setFloorName(saved.floor_name);
      if (saved.width > 0 && saved.height > 0) setDimensions({ width: saved.width, height: saved.height });
      setStorageStatus('Local survey restored');
      setNotice('Your previous floorplan and measured points were restored from this browser.');
    }).catch(() => {
      if (active) setStorageStatus('Local storage unavailable · export your survey to keep it');
    });
    return () => {
      active = false;
      if (restoredUrl) URL.revokeObjectURL(restoredUrl);
    };
  }, []);

  useEffect(() => {
    if (!imageBlob) {
      setImageUrl('');
      return undefined;
    }
    const url = URL.createObjectURL(imageBlob);
    setImageUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [imageBlob]);

  useEffect(() => {
    if (dimensions.width > 0 && dimensions.height > 0) {
      drawMeasuredHeatmap(canvasRef.current, dimensions.width, dimensions.height, points);
    }
  }, [dimensions, points]);

  useEffect(() => {
    if (!imageBlob) return undefined;
    const timeout = window.setTimeout(() => {
      writeSavedSurvey({
        id: SURVEY_KEY,
        image: imageBlob,
        image_name: imageName,
        width: dimensions.width,
        height: dimensions.height,
        floor_name: floorName,
        points,
        updated_at: new Date().toISOString(),
      }).then(() => setStorageStatus('Auto-saved locally')).catch(() => {
        setStorageStatus('Local save failed · export your survey to keep it');
      });
    }, 250);
    return () => window.clearTimeout(timeout);
  }, [imageBlob, imageName, dimensions, floorName, points]);

  const refreshAccessPoints = useCallback(async () => {
    setScanning(true);
    setError('');
    try {
      const response = await apiFetch(apiBase() + '/api/scan', { signal: AbortSignal.timeout(20000) });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || 'The live Wi-Fi scan failed.');
      if (data.source !== 'live') throw new Error('A live adapter scan is required. Demo or cached samples cannot be used for a floorplan survey.');
      if (!Array.isArray(data.networks)) throw new Error('The scanner returned an invalid network list.');
      const measured = data.networks.filter(network => typeof network?.bssid === 'string' && finiteDbm(network.rssi ?? network.rssi_dbm) !== null);
      setNetworks(data.networks);
      setSelectedBssid(current => measured.some(network => network.bssid === current)
        ? current
        : measured[0]?.bssid || '');
      setNotice(measured.length
        ? 'Live scan complete. Choose the access point you want to map, then click a survey location.'
        : 'The adapter returned no access points with real RSSI in dBm. This platform may only expose signal percentages or lack scan permissions.');
      return measured;
    } catch (scanError) {
      setError(scanError.message || 'Unable to collect live Wi-Fi observations.');
      return [];
    } finally {
      setScanning(false);
    }
  }, []);

  async function importFloorplan(event) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setError('Choose a PNG, JPEG or WebP floorplan image.');
      return;
    }
    if (file.size > MAX_IMAGE_BYTES) {
      setError('Floorplan images must not exceed 10 MiB.');
      return;
    }
    const url = URL.createObjectURL(file);
    const image = new Image();
    image.onload = () => {
      URL.revokeObjectURL(url);
      if (!image.naturalWidth || !image.naturalHeight || image.naturalWidth * image.naturalHeight > MAX_IMAGE_PIXELS) {
        setError('The image dimensions are invalid or exceed the 60-megapixel survey limit.');
        return;
      }
      setImageBlob(file);
      setImageName(file.name);
      setDimensions({ width: image.naturalWidth, height: image.naturalHeight });
      setPoints([]);
      setError('');
      setNotice('Floorplan loaded. Refresh the live AP list and select the access point to survey.');
    };
    image.onerror = () => {
      URL.revokeObjectURL(url);
      setError('The selected file could not be decoded as a floorplan image.');
    };
    image.src = url;
  }

  async function measureAt(event) {
    if (!imageBlob || !mapRef.current || busy) return;
    const bounds = mapRef.current.getBoundingClientRect();
    const x = Math.max(0, Math.min(1, (event.clientX - bounds.left) / bounds.width));
    const y = Math.max(0, Math.min(1, (event.clientY - bounds.top) / bounds.height));
    setBusy(true);
    setError('');
    try {
      const response = await apiFetch(apiBase() + '/api/scan', { signal: AbortSignal.timeout(20000) });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || 'The live Wi-Fi scan failed.');
      if (data.source !== 'live' || !Array.isArray(data.networks)) {
        throw new Error('No live measurement was recorded. Connect a supported Wi-Fi adapter and disable demo mode.');
      }
      setNetworks(data.networks);
      const preferred = selectedBssid
        ? data.networks.find(network => network.bssid === selectedBssid)
        : null;
      const usable = data.networks.filter(network => finiteDbm(network.rssi ?? network.rssi_dbm) !== null);
      const selected = preferred && finiteDbm(preferred.rssi ?? preferred.rssi_dbm) !== null
        ? preferred
        : usable.sort((first, second) => finiteDbm(second.rssi ?? second.rssi_dbm) - finiteDbm(first.rssi ?? first.rssi_dbm))[0];
      if (!selected) throw new Error('The adapter returned no actual RSSI measurement in dBm. No sample was added.');
      const rssi = finiteDbm(selected.rssi ?? selected.rssi_dbm);
      const noise = finiteDbm(selected.noise ?? selected.noise_dbm);
      const providedSnr = Number(selected.snr ?? selected.snr_db);
      const snr = Number.isFinite(providedSnr) ? providedSnr : (noise === null ? null : rssi - noise);
      const sample = {
        id: pointId(),
        recorded_at: typeof data.timestamp === 'number' ? new Date(data.timestamp * 1000).toISOString() : new Date().toISOString(),
        x_px: Math.round(x * dimensions.width),
        y_px: Math.round(y * dimensions.height),
        x_percent: Number((x * 100).toFixed(3)),
        y_percent: Number((y * 100).toFixed(3)),
        rssi_dbm: rssi,
        noise_dbm: noise,
        snr_db: snr,
        ssid: String(selected.ssid || '<Hidden network>').slice(0, 128),
        bssid: selected.bssid,
        band: selected.band || null,
        channel: Number.isInteger(Number(selected.channel)) ? Number(selected.channel) : null,
      };
      setPoints(current => [...current, sample].slice(-MAX_POINTS));
      setSelectedBssid(selected.bssid);
      setNotice('Recorded a real RSSI measurement from ' + sample.ssid + ' at ' + rssi + ' dBm.');
    } catch (measureError) {
      setError(measureError.message || 'Unable to record a live measurement.');
    } finally {
      setBusy(false);
    }
  }

  function exportJson() {
    const report = {
      schema_version: 1,
      tool: 'WiFi Analyzer Pro Floorplan RF Survey',
      floor_name: floorName,
      floorplan: { image_name: imageName, width_px: dimensions.width, height_px: dimensions.height },
      created_at: points[0]?.recorded_at || null,
      exported_at: new Date().toISOString(),
      measurements: points,
      interpretation: 'Measurement markers are real adapter RSSI observations. The coloured surface is inverse-distance interpolation between sampled points and is not a propagation prediction.',
    };
    downloadFile('wifi-floorplan-survey.json', JSON.stringify(report, null, 2), 'application/json');
  }

  function exportCsv() {
    const columns = ['recorded_at', 'x_px', 'y_px', 'rssi_dbm', 'noise_dbm', 'snr_db', 'ssid', 'bssid', 'band', 'channel'];
    const csvCell = value => '"' + String(value ?? '').replaceAll('"', '""') + '"';
    const rows = [columns.join(','), ...points.map(point => columns.map(column => csvCell(point[column])).join(','))];
    downloadFile('wifi-floorplan-measurements.csv', rows.join('\n'), 'text/csv;charset=utf-8');
  }

  function removePoint(id) {
    setPoints(current => current.filter(point => point.id !== id));
  }

  const strongCount = points.filter(point => point.rssi_dbm >= -67).length;
  const weakCount = points.filter(point => point.rssi_dbm < -75).length;
  const latest = points[points.length - 1];

  return (
    <div className="space-y-4">
      <section className="glass rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <div className="rounded-lg bg-primary/10 border border-primary/20 p-2"><MapPin className="w-5 h-5 text-primary" /></div>
            <div>
              <div className="text-sm font-semibold text-foreground">Interactive Wi-Fi floorplan mapper</div>
              <p className="text-xs text-muted-foreground mt-1">Walk the site, click your position, and capture a fresh signal reading at each point.</p>
            </div>
          </div>
          <div className="text-[11px] text-muted-foreground">{storageStatus}</div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          <div className="rounded-lg bg-secondary/30 p-3"><div className="text-2xl font-mono font-semibold text-foreground">{points.length}</div><div className="text-[11px] text-muted-foreground">Measured points</div></div>
          <div className="rounded-lg bg-secondary/30 p-3"><div className="text-2xl font-mono font-semibold text-emerald-300">{strongCount}</div><div className="text-[11px] text-muted-foreground">Good signal ≥ −67 dBm</div></div>
          <div className="rounded-lg bg-secondary/30 p-3"><div className="text-2xl font-mono font-semibold text-rose-300">{weakCount}</div><div className="text-[11px] text-muted-foreground">Weak signal below −75 dBm</div></div>
          <div className="rounded-lg bg-secondary/30 p-3"><div className="text-2xl font-mono font-semibold text-primary">{latest ? latest.rssi_dbm + ' dBm' : '—'}</div><div className="text-[11px] text-muted-foreground">Latest RSSI</div></div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-[1fr,1fr,auto] gap-2">
          <label className="text-xs text-muted-foreground space-y-1">
            Floor / area name
            <input value={floorName} onChange={event => setFloorName(event.target.value.slice(0, 80))}
              className="w-full rounded-lg bg-background/70 border border-border px-3 py-2 text-sm text-foreground" maxLength={80} />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            Access point to measure
            <select value={selectedBssid} onChange={event => setSelectedBssid(event.target.value)}
              className="w-full rounded-lg bg-background/70 border border-border px-3 py-2 text-sm text-foreground">
              <option value="">Strongest measured AP</option>
              {liveNetworks.map(network => (
                <option key={network.bssid} value={network.bssid}>
                  {(network.ssid || '<Hidden>') + ' · ' + network.band + ' Ch ' + network.channel + ' · ' + network.rssi + ' dBm'}
                </option>
              ))}
            </select>
          </label>
          <div className="flex items-end">
            <button type="button" onClick={() => void refreshAccessPoints()} disabled={scanning}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-primary/30 bg-primary/10 px-3 py-2 text-xs font-semibold text-primary disabled:opacity-50">
              <RefreshCw className={'h-3.5 w-3.5 ' + (scanning ? 'animate-spin' : '')} /> Refresh live APs
            </button>
          </div>
        </div>
        {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/5 p-3 text-xs text-red-300">{error}</div>}
        {notice && <div role="status" className="rounded-lg border border-primary/20 bg-primary/5 p-3 text-xs text-muted-foreground">{notice}</div>}
      </section>

      <section className="glass rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-foreground">Survey floorplan</div>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={() => imageInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-lg border border-border bg-secondary/40 px-3 py-2 text-xs text-foreground">
              {imageBlob ? <FileImage className="h-3.5 w-3.5" /> : <Upload className="h-3.5 w-3.5" />}
              {imageBlob ? 'Replace floorplan' : 'Upload floorplan'}
            </button>
            <input ref={imageInputRef} type="file" accept="image/png,image/jpeg,image/webp" onChange={importFloorplan} className="hidden" />
            <button type="button" onClick={exportJson} disabled={!points.length}
              className="inline-flex items-center gap-2 rounded-lg border border-border bg-secondary/40 px-3 py-2 text-xs text-foreground disabled:opacity-40">
              <Download className="h-3.5 w-3.5" /> JSON
            </button>
            <button type="button" onClick={exportCsv} disabled={!points.length}
              className="inline-flex items-center gap-2 rounded-lg border border-border bg-secondary/40 px-3 py-2 text-xs text-foreground disabled:opacity-40">
              <Download className="h-3.5 w-3.5" /> CSV
            </button>
          </div>
        </div>
        {imageBlob ? (
          <>
            <div className="text-[11px] text-muted-foreground">
              {imageName} · {dimensions.width.toLocaleString()} × {dimensions.height.toLocaleString()} px · click the plan to take a live sample
            </div>
            <div ref={mapRef} onClick={measureAt} role="application" aria-label="Clickable floorplan survey canvas"
              className="relative mx-auto w-full max-w-5xl overflow-hidden rounded-xl border border-border bg-slate-950 cursor-crosshair select-none"
              style={{ lineHeight: 0 }}>
              <img src={imageUrl} alt={floorName + ' floorplan'} className="block h-auto w-full" draggable="false"
                onLoad={event => {
                  const width = event.currentTarget.naturalWidth;
                  const height = event.currentTarget.naturalHeight;
                  if (width && height) setDimensions({ width, height });
                }} />
              <canvas ref={canvasRef} className="absolute inset-0 h-full w-full pointer-events-none" style={{ imageRendering: 'auto' }} />
              {points.map((point, index) => (
                <button key={point.id} type="button" title={point.ssid + ' · ' + point.rssi_dbm + ' dBm'}
                  onClick={event => { event.stopPropagation(); setNotice(point.ssid + ' · ' + point.rssi_dbm + ' dBm' + (point.snr_db === null ? ' · SNR unavailable' : ' · SNR ' + point.snr_db + ' dB')); }}
                  className="absolute z-10 -translate-x-1/2 -translate-y-1/2 flex items-center justify-center rounded-full border-2 border-slate-950 shadow-lg text-[9px] font-bold text-slate-950"
                  style={{ left: point.x_percent + '%', top: point.y_percent + '%', width: 27, height: 27, background: signalColour(point.rssi_dbm) }}>
                  {index + 1}
                </button>
              ))}
              {busy && <div className="absolute inset-0 bg-slate-950/35 flex items-center justify-center pointer-events-none"><div className="rounded-lg bg-slate-950/90 px-4 py-3 text-xs text-white flex items-center gap-2"><RefreshCw className="h-4 w-4 animate-spin" /> Scanning radio…</div></div>}
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] text-muted-foreground">
              <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-emerald-500" /> Strong ≥ −55 dBm</span>
              <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-cyan-400" /> Good −55 to −67 dBm</span>
              <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-amber-400" /> Fair −67 to −75 dBm</span>
              <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-rose-500" /> Weak below −75 dBm</span>
            </div>
          </>
        ) : (
          <button type="button" onClick={() => imageInputRef.current?.click()}
            className="w-full min-h-56 rounded-xl border border-dashed border-border bg-secondary/20 flex flex-col items-center justify-center gap-3 text-muted-foreground hover:border-primary/40">
            <FileImage className="h-8 w-8" />
            <span className="text-sm font-semibold text-foreground">Upload a floorplan image</span>
            <span className="text-xs">PNG, JPEG or WebP · up to 10 MiB</span>
          </button>
        )}
      </section>

      <section className="glass rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-foreground"><Activity className="h-4 w-4 text-primary" /> Measurement log</div>
          <button type="button" onClick={() => setPoints([])} disabled={!points.length || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-300 disabled:opacity-40">
            <Trash2 className="h-3.5 w-3.5" /> Clear points
          </button>
        </div>
        {!points.length ? (
          <p className="text-xs text-muted-foreground">No measurements yet. After uploading the floorplan, click your current location to capture the first real reading.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-muted-foreground border-b border-border">
                <tr>{['#', 'Location', 'Access point', 'RSSI', 'Noise', 'SNR', 'Time', ''].map(label => <th key={label} className="py-2 px-2 font-medium whitespace-nowrap">{label}</th>)}</tr>
              </thead>
              <tbody>
                {points.slice().reverse().slice(0, 100).map(point => (
                  <tr key={point.id} className="border-b border-border/50 text-foreground">
                    <td className="py-2 px-2 font-mono">{points.indexOf(point) + 1}</td>
                    <td className="py-2 px-2 font-mono">{point.x_px}, {point.y_px}</td>
                    <td className="py-2 px-2 min-w-36">{point.ssid}<div className="text-[10px] text-muted-foreground">{point.band || 'Band unknown'} · Ch {point.channel ?? '—'}</div></td>
                    <td className="py-2 px-2 font-mono" style={{ color: signalColour(point.rssi_dbm) }}>{point.rssi_dbm} dBm</td>
                    <td className="py-2 px-2 font-mono">{point.noise_dbm === null ? '—' : point.noise_dbm + ' dBm'}</td>
                    <td className="py-2 px-2 font-mono">{point.snr_db === null ? '—' : point.snr_db + ' dB'}</td>
                    <td className="py-2 px-2 whitespace-nowrap text-muted-foreground">{new Date(point.recorded_at).toLocaleTimeString()}</td>
                    <td className="py-2 px-2"><button type="button" onClick={() => removePoint(point.id)} aria-label="Remove measurement" className="text-muted-foreground hover:text-red-300"><Trash2 className="h-3.5 w-3.5" /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {points.length > 100 && <div className="text-[11px] text-muted-foreground mt-2">Showing the latest 100 of {points.length} stored samples. All points are included in exports.</div>}
          </div>
        )}
      </section>
      <div className="rounded-xl border border-primary/15 bg-primary/5 p-3 text-xs text-muted-foreground">
        <Wifi className="inline h-3.5 w-3.5 mr-1 text-primary" />
        Each marker is a fresh adapter-reported RSSI measurement, not an estimate. SNR is displayed only when both signal and noise are available. The coloured background is an inverse-distance interpolation between measured points; it is a visual aid, not a wall-loss or RF propagation simulation. The floorplan image and measurements are automatically saved to this browser's IndexedDB and are not uploaded. Export JSON or CSV to move a survey to another device.
      </div>
    </div>
  );
}
