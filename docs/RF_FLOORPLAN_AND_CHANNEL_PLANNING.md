# RF floorplan surveys and channel planning

## Interactive floorplan mapper

The WiFi Analyzer page and the main Visualisation workspace include an interactive floorplan survey. Upload a PNG, JPEG or WebP plan (10 MiB and 60 megapixel limits), name the floor/area, refresh the live adapter scan, choose an access point and click your position on the drawing. Each click performs a new authenticated `/api/scan` request and records only a real, finite RSSI measurement in dBm. The selected BSSID is used when it remains visible in the new scan; otherwise the mapper records the strongest AP with a valid RSSI and reports that selection.

Noise and SNR are retained only when returned by the adapter. If the operating system supplies a signal percentage without a dBm reading, the mapper refuses to add a sample rather than converting the percentage into invented dBm. Demo scans and cached observations are refused.

The floorplan image, dimensions, survey label and up to 1,000 measurements are saved in the browser's IndexedDB. The image itself is not uploaded to the API. JSON and CSV exports are available for portability. A coloured surface is inverse-distance interpolation between sampled points, with a fade beyond the nearest observations; it is a visual aid only. It does not infer walls, AP positions, path loss, SNR, roaming performance or unsampled coverage. Each sample marker remains a direct measurement.

## Automated channel recommendation

The Best Channel analyser ranks conservative 20 MHz primary-channel candidates for 2.4, 5 and 6 GHz against the current scan. It uses observed BSS channel/frequency, explicit channel width where available, and RSSI-derived weighting. It reports co-channel observations separately from adjacent spectrum overlap. Reported 40/80/160 MHz 5 GHz blocks and 40/80/160/320 MHz 6 GHz blocks are mapped to their bonded channel centre before overlap is calculated.

An absent channel-width field is not guessed: neighbours default to the 20 MHz scoring assumption and the UI counts assumptions separately. A missing RSSI does not become 0 dBm; it receives a low-confidence neutral weight. A band with no live scan records receives no recommendation. The candidate list is a scan-time RF ranking, not an airtime-utilisation measurement. Regulatory domain, DFS availability, router model/capabilities, hidden BSSs, interference from non-Wi-Fi devices and channel-power limits are not inferred. The app does not push changes to a router; verify legality and router support before switching.

## Data quality

Both tools use the existing live scan API. They do not use demo fixture data for measurements. Windows adapters that expose only percentage signal values may be unable to produce a floorplan dBm survey; use a driver/adapter that exposes RSSI in dBm. Channel analysis can still use the channel observations supplied by the adapter.