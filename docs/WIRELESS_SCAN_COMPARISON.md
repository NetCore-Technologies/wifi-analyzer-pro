# Wireless scan comparison

The Scan Comparison workspace stores one named RF baseline in browser local storage, scoped to the signed-in username. The snapshot contains normalised BSSID, SSID, band, channel, advertised security, channel width, RSSI and SNR fields plus its timestamp and adapter name.

## Workflow

1. Connect the local analyzer and complete a successful live Wi-Fi scan.
2. Give the baseline a useful label, such as "Office opening baseline", and choose **Save current as baseline**.
3. After a later scan, choose **Compare current scan**.
4. Review newly observed BSSIDs, BSSIDs not observed in the later scan, radio metadata changes, advertised-security decreases and RSSI shifts above the selected threshold.
5. Export the comparison as JSON or CSV for an operations record.

## Interpretation

Comparisons match records by unicast BSSID. SSID, band, channel, channel width and advertised security are compared as metadata. An advertised security rank decrease is marked critical for operator review; this is not a cryptographic validation of the access point. Signal shifts require valid RSSI values in both snapshots and default to 10 dB. Missing signal readings are not inferred.

A BSSID absent from the current scan is described as **not observed**, not offline. The AP may be out of range, hidden, temporarily unavailable or missed by the adapter. A newly observed BSSID is not called malicious; verify it against the site inventory and Trusted AP Baseline.

A comparison is blocked when both snapshots identify different Wi-Fi interfaces. Capture a new baseline when changing adapters. Demo/cached observations are never accepted as baselines or comparison evidence.

Baselines are local to this browser profile and signed-in username; they are not uploaded to the backend, synchronised between devices or shared with teammates. Clearing browser site data removes the saved baseline.
