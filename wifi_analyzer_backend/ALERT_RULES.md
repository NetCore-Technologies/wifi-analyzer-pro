# Site-scoped alert rules

## Evaluation scope

The persistent alert engine evaluates measured observations from the host's live Wi-Fi scans and a server-owned background gateway/Internet monitor for the configured `WIFI_ANALYZER_LOCAL_SITE_ID` (default `local`). The background worker runs while the dashboard is closed. Configure its sample interval with `WIFI_ANALYZER_OUTAGE_MONITOR_INTERVAL_SECONDS` (default 30), its public-IP target with `WIFI_ANALYZER_INTERNET_PROBE_TARGET` (default `1.1.1.1`), or disable it with `WIFI_ANALYZER_OUTAGE_MONITOR_ENABLED=false`. Rules can be read for other assigned sites, but creation is rejected until a telemetry evaluator is connected to that site. Demo observations are never evaluated.

## Supported measurements

| Metric | Source | Meaning |
|---|---|---|
| `minimum_rssi_dbm` | Live scan | Weakest valid measured RSSI in the scan |
| `network_count` | Live scan | Number of access-point records returned by the scan |
| `open_network_count` | Live scan | Count explicitly reported with open security |
| `gateway_latency_ms` | Host diagnostics | Mean RTT from the local default-gateway ping |
| `packet_loss_pct` | Host diagnostics | Packet loss from the local default-gateway ping |
| `gateway_jitter_ms` | Host diagnostics | Mean absolute change between successive gateway ping RTT samples |
| `dns_resolution_ms` | Host diagnostics | DNS resolution duration only when the optional DNS probe is configured and succeeds |
| `internet_latency_ms` | Background monitor | Mean RTT to the configured public IP target |
| `internet_packet_loss_pct` | Background monitor | Packet loss to the configured public IP target |
| `internet_outage` | Background monitor | 1 when public target is unreachable, 0 when reachable |

Missing, invalid, unavailable or unconfigured measurements are omitted. They do not count as healthy values and do not resolve an active incident. The open-network count is unknown if any observed AP has missing or explicitly unknown security metadata; unknown does not mean secured. The current platform scanner returns an empty list for both a genuinely empty scan and some adapter/command failures, so an empty scan is treated as unknown and does not trigger a zero-network rule. A distinct successful-empty scan status is required before that alert can be enabled safely.

## Rule semantics

Rules are scoped to a site and support greater-than/greater-or-equal/less-than/less-or-equal thresholds, `info`/`warning`/`critical` severity, an optional recovery threshold, a sustained-breach hold from 0 to 3600 seconds, a deduplication window from 60 to 86400 seconds, and optional quiet hours in an IANA time zone.

Recovery thresholds provide hysteresis. When a rule is edited, its existing active incident is resolved and any hold timer is reset; the next observation is evaluated against the new policy. A pending sustained breach is reset when successive observations are more than five minutes apart.

Repeated breaches update one active incident and increment its occurrence count rather than creating an incident for every scan. Quiet hours set an incident suppression indicator in the site's configured time zone; they do not prevent incident persistence.

Incidents transition through active, acknowledged and resolved. Acknowledgements record the authenticated username and are audited. An incident resolves only after a measured value crosses its recovery boundary. Deleting or disabling a rule resolves its active incident.

## API and access control

- `GET /api/sites/alert-rules?site_id=SITE` requires `sites.read` and explicit site assignment.
- `POST /api/sites/alert-rules` requires `sites.manage`; operations are `save`, `delete` and `acknowledge`.
- Writes are audit-first: if the request event cannot be persisted to the tamper-evident audit ledger, the rule or acknowledgement change is not applied.
- Rules are limited to 100 per site. Resolved incident history is retained for up to 365 days and bounded to 20,000 events per site; active incidents are not discarded to satisfy the history limit.
- SQLite state is stored outside the repository with owner-only permissions on POSIX systems. Override the database path with `WIFI_ANALYZER_ALERT_DB`.

Native Discord, Slack and Telegram delivery is optional. Set `WIFI_ANALYZER_DISCORD_WEBHOOK_URL`, `WIFI_ANALYZER_SLACK_WEBHOOK_URL`, or both `WIFI_ANALYZER_TELEGRAM_BOT_TOKEN` and `WIFI_ANALYZER_TELEGRAM_CHAT_ID` in the protected server environment. The monitor stores retryable delivery jobs in a separate SQLite outbox and sends provider-native JSON to fixed official HTTPS hosts. Credentials are not stored in SQLite. TLS verification, public-address DNS resolution, pinned peer connections, response limits and redirect refusal are enforced. The existing signed generic webhook bridge remains independent. Incident transitions are written to a durable SQLite outbox with the incident change. The bridge applies the saved subscription's event, severity and site filters, signs matching events using a protected external key file and enqueues them into the existing DNS-pinned HTTPS delivery queue. Email, Slack, Discord and MQTT transports are not built into the alert engine itself.

When the incident snapshot has `quiet_hours_active=true`, the bridge marks its transition `suppressed` and does not enqueue it. The incident remains visible and can still be acknowledged or resolved. Other delivery failures remain retryable in the notification outbox; `queued` means prepared for the dispatcher, not accepted by the destination. The Webhook Delivery Center reports the actual HTTP delivery outcome separately.

## Privacy and interpretation

The rule engine stores rule configuration and incident metrics, not raw SSIDs, BSSIDs, client addresses or scan payloads. An RSSI rule uses the weakest measured RSSI in a scan, so it detects weak observations but does not estimate coverage or client experience. Gateway metrics are measured from the local host to its detected default gateway; they are not WAN performance measurements. Internet metrics use an independent ICMP probe to the configured public IP. Blocked ICMP, missing ping permissions or missing tools are treated as unavailable; unknown observations do not create outage or recovery events.