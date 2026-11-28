"""Autonomous local-network outage monitoring and native chat notifications.

The monitor only evaluates host measurements. Provider credentials remain in the
process environment and are never persisted in the notification database.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import platform
import re
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from .alert_rule_store import AlertRuleStore, diagnostic_observations
else:
    from alert_rule_store import AlertRuleStore, diagnostic_observations

MAX_MESSAGE_BYTES = 8192
MAX_RESPONSE_BYTES = 4096
MAX_ATTEMPTS = 10
PROVIDER_HOSTS = {
    "discord": "discord.com",
    "slack": "hooks.slack.com",
    "telegram": "api.telegram.org",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _utc_now()).astimezone(timezone.utc).isoformat()


def _provider_configurations() -> dict[str, dict]:
    configured: dict[str, dict] = {}
    discord = os.environ.get("WIFI_ANALYZER_DISCORD_WEBHOOK_URL", "").strip()
    if discord:
        try:
            parsed = urlsplit(discord)
            valid = (
                parsed.scheme == "https"
                and parsed.hostname == PROVIDER_HOSTS["discord"]
                and parsed.port in (None, 443)
                and parsed.username is None and parsed.password is None
                and not parsed.query and not parsed.fragment
                and re.fullmatch(r"/api/webhooks/[0-9]{15,25}/[A-Za-z0-9._-]{16,200}", parsed.path or "")
            )
        except ValueError:
            valid = False
            parsed = None
        if not valid or parsed is None:
            raise ValueError("Discord webhook URL must be an official discord.com HTTPS webhook URL")
        configured["discord"] = {"host": PROVIDER_HOSTS["discord"], "path": parsed.path}

    slack = os.environ.get("WIFI_ANALYZER_SLACK_WEBHOOK_URL", "").strip()
    if slack:
        try:
            parsed = urlsplit(slack)
            valid = (
                parsed.scheme == "https"
                and parsed.hostname == PROVIDER_HOSTS["slack"]
                and parsed.port in (None, 443)
                and parsed.username is None and parsed.password is None
                and not parsed.query and not parsed.fragment
                and re.fullmatch(r"/services/[A-Za-z0-9]{6,}/[A-Za-z0-9]{6,}/[A-Za-z0-9_-]{16,}", parsed.path or "")
            )
        except ValueError:
            valid = False
            parsed = None
        if not valid or parsed is None:
            raise ValueError("Slack webhook URL must be an official hooks.slack.com HTTPS URL")
        configured["slack"] = {"host": PROVIDER_HOSTS["slack"], "path": parsed.path}

    telegram_token = os.environ.get("WIFI_ANALYZER_TELEGRAM_BOT_TOKEN", "").strip()
    telegram_chat = os.environ.get("WIFI_ANALYZER_TELEGRAM_CHAT_ID", "").strip()
    if telegram_token or telegram_chat:
        if (
            not re.fullmatch(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,128}", telegram_token)
            or not re.fullmatch(r"-?[0-9]{1,24}", telegram_chat)
        ):
            raise ValueError("Telegram requires a valid bot token and numeric chat ID")
        configured["telegram"] = {
            "host": PROVIDER_HOSTS["telegram"],
            "path": "/bot" + telegram_token + "/sendMessage",
            "chat_id": telegram_chat,
        }
    return configured


def configured_provider_names() -> list[str]:
    return sorted(_provider_configurations())


def _safe_provider_message(event: dict, transition: str) -> str:
    if not isinstance(event, dict) or transition not in {"opened", "resolved"}:
        raise ValueError("alert notification event is invalid")
    severity = str(event.get("severity") or "warning").upper()
    site_id = str(event.get("site_id") or "local")[:128]
    rule_name = str(event.get("rule_name") or "Network alert")[:128]
    message = str(event.get("message") or "A measured network condition changed.")[:512]
    observed = event.get("observed_value")
    threshold = event.get("threshold")
    lines = [
        "WiFi Analyzer Pro · " + ("ALERT" if transition == "opened" else "RECOVERED"),
        "[" + severity + "] " + rule_name,
        "Site: " + site_id,
        message,
    ]
    if observed is not None:
        lines.append("Measured: " + str(observed) + ((" · threshold " + str(threshold)) if threshold is not None else ""))
    stamp = event.get("resolved_at") if transition == "resolved" else event.get("first_seen_at")
    if stamp:
        lines.append(("Resolved: " if transition == "resolved" else "First observed: ") + str(stamp)[:64])
    return "\n".join(lines)[:1800]


def _post_provider_json(host: str, path: str, payload: dict, *, timeout_seconds: float = 8) -> int:
    """POST to a fixed provider host over TLS with DNS-address pinning and no redirects."""
    if host not in PROVIDER_HOSTS.values():
        raise ValueError("notification host is not an approved provider")
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or any(ord(c) < 32 for c in path):
        raise ValueError("notification path is invalid")
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if not body or len(body) > MAX_MESSAGE_BYTES:
        raise ValueError("notification payload exceeds the configured limit")
    answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    targets = []
    for family, socktype, proto, _canonname, sockaddr in answers:
        address = ipaddress.ip_address(sockaddr[0])
        if not address.is_global:
            raise OSError("provider DNS resolved to a non-public address")
        key = (family, socktype, proto, str(address), sockaddr)
        if key not in targets:
            targets.append(key)
    if not targets:
        raise OSError("provider DNS returned no usable public address")

    last_error: Exception | None = None
    for family, socktype, proto, address_text, sockaddr in targets[:4]:
        raw = None
        secure = None
        try:
            address = ipaddress.ip_address(address_text)
            raw = socket.socket(family, socktype, proto)
            raw.settimeout(timeout_seconds)
            raw.connect(sockaddr)
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            secure = context.wrap_socket(raw, server_hostname=host)
            raw = None
            if ipaddress.ip_address(secure.getpeername()[0]) != address:
                raise OSError("provider connection peer differs from the pinned address")
            headers = {
                "Host": host,
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Connection": "close",
                "User-Agent": "WiFiAnalyzerPro-OutageMonitor/1.0",
            }
            request = [f"POST {path} HTTP/1.1"]
            request.extend(f"{name}: {value}" for name, value in headers.items())
            secure.sendall(("\r\n".join(request) + "\r\n\r\n").encode("ascii") + body)
            response = http.client.HTTPResponse(secure)
            response.begin()
            response_data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(response_data) > MAX_RESPONSE_BYTES:
                raise OSError("provider response exceeded the size limit")
            if 300 <= response.status < 400:
                raise OSError("provider redirects are refused")
            if not 200 <= response.status < 300:
                raise OSError("provider returned HTTP " + str(response.status))
            return response.status
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as error:
            last_error = error
        finally:
            if secure is not None:
                secure.close()
            if raw is not None:
                raw.close()
    raise OSError("provider delivery failed") from last_error


def send_provider_notification(provider: str, message: str) -> int:
    configuration = _provider_configurations().get(provider)
    if configuration is None:
        raise ValueError("notification provider is no longer configured")
    if not isinstance(message, str) or not message.strip() or len(message.encode("utf-8")) > 1800:
        raise ValueError("notification message is invalid")
    if provider == "discord":
        payload = {"content": message[:1900], "allowed_mentions": {"parse": []}}
    elif provider == "slack":
        payload = {"text": message[:3500]}
    elif provider == "telegram":
        payload = {
            "chat_id": configuration["chat_id"],
            "text": message[:4000],
            "disable_web_page_preview": True,
        }
    else:
        raise ValueError("notification provider is unsupported")
    return _post_provider_json(configuration["host"], configuration["path"], payload)


class ProviderNotificationStore:
    """Durable, provider-specific retry queue; secrets and webhook URLs are never stored."""

    def __init__(self, path: str | os.PathLike | None = None, *, alert_store: AlertRuleStore | None = None):
        if path is not None:
            self.path = Path(path).expanduser()
        elif alert_store is not None:
            self.path = alert_store.path.with_name("outage-provider-deliveries.sqlite3")
        elif os.name == "nt":
            self.path = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "WiFiAnalyzerPro" / "outage-provider-deliveries.sqlite3"
        elif platform.system() == "Darwin":
            self.path = Path.home() / "Library" / "Application Support" / "WiFi Analyzer Pro" / "outage-provider-deliveries.sqlite3"
        else:
            self.path = Path(os.getenv("XDG_STATE_HOME", str(Path.home() / ".local" / "state"))).expanduser() / "wifi-analyzer-pro" / "outage-provider-deliveries.sqlite3"
        self._ensure_parent()

    def _ensure_parent(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()):
            raise ValueError("outage notification database must be a regular non-symbolic-link file")
        if os.name != "nt":
            try:
                os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
            if self.path.exists():
                os.chmod(self.path, 0o600)

    @contextmanager
    def _db(self):
        self._ensure_parent()
        connection = sqlite3.connect(str(self.path), timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=10000")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS provider_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_key TEXT NOT NULL UNIQUE,
                provider TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT NOT NULL,
                lease_owner TEXT,
                lease_until TEXT,
                last_error_code TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                delivered_at TEXT
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_provider_notifications_due
            ON provider_notifications(status, next_attempt_at, id)
        """)
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()
            if os.name != "nt" and self.path.exists():
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass

    def enqueue(self, provider: str, event_key: str, message: str, *, now: datetime | None = None) -> bool:
        if provider not in PROVIDER_HOSTS:
            raise ValueError("provider is unsupported")
        if not isinstance(event_key, str) or not event_key or len(event_key) > 512:
            raise ValueError("event_key must be a non-empty bounded identifier")
        if not isinstance(message, str) or not message.strip() or len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise ValueError("message must be non-empty and no larger than 8 KiB")
        stamp = _iso(now)
        with self._db() as db:
            cursor = db.execute("""
                INSERT OR IGNORE INTO provider_notifications
                (event_key, provider, message, status, attempts, next_attempt_at, created_at, updated_at)
                VALUES (?, ?, ?, 'pending', 0, ?, ?, ?)
            """, (event_key, provider, message, stamp, stamp, stamp))
        return cursor.rowcount == 1

    def claim_due(self, worker_id: str, *, now: datetime | None = None, limit: int = 20, lease_seconds: int = 60) -> list[dict]:
        if not isinstance(worker_id, str) or not worker_id or len(worker_id) > 64:
            raise ValueError("worker_id is invalid")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be from 1 to 100")
        moment = now or _utc_now()
        stamp = _iso(moment)
        lease_until = _iso(moment + timedelta(seconds=lease_seconds))
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                UPDATE provider_notifications
                SET status='pending', lease_owner=NULL, lease_until=NULL, updated_at=?
                WHERE status='sending' AND lease_until < ?
            """, (stamp, stamp))
            rows = db.execute("""
                SELECT * FROM provider_notifications
                WHERE status='pending' AND next_attempt_at <= ?
                ORDER BY id LIMIT ?
            """, (stamp, limit)).fetchall()
            for row in rows:
                db.execute("""
                    UPDATE provider_notifications
                    SET status='sending', lease_owner=?, lease_until=?, updated_at=?
                    WHERE id=? AND status='pending'
                """, (worker_id, lease_until, stamp, row["id"]))
            claimed = db.execute(
                "SELECT * FROM provider_notifications WHERE lease_owner=? AND status='sending' ORDER BY id",
                (worker_id,),
            ).fetchall()
        return [dict(row) for row in claimed]

    def complete(self, job_id: int, worker_id: str, *, now: datetime | None = None) -> None:
        stamp = _iso(now)
        with self._db() as db:
            cursor = db.execute("""
                UPDATE provider_notifications
                SET status='delivered', lease_owner=NULL, lease_until=NULL,
                    last_error_code=NULL, updated_at=?, delivered_at=?
                WHERE id=? AND status='sending' AND lease_owner=?
            """, (stamp, stamp, job_id, worker_id))
            if cursor.rowcount != 1:
                raise ValueError("notification delivery lease was lost")

    def retry(self, job_id: int, worker_id: str, error_code: str, *, now: datetime | None = None) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code):
            raise ValueError("error_code is invalid")
        moment = now or _utc_now()
        with self._db() as db:
            row = db.execute(
                "SELECT attempts FROM provider_notifications WHERE id=? AND status='sending' AND lease_owner=?",
                (job_id, worker_id),
            ).fetchone()
            if row is None:
                raise ValueError("notification delivery lease was lost")
            attempts = int(row["attempts"]) + 1
            status = "dead_letter" if attempts >= MAX_ATTEMPTS else "pending"
            delay = min(3600, 15 * (2 ** min(attempts - 1, 8)))
            next_attempt = _iso(moment + timedelta(seconds=delay))
            db.execute("""
                UPDATE provider_notifications
                SET status=?, attempts=?, next_attempt_at=?, lease_owner=NULL, lease_until=NULL,
                    last_error_code=?, updated_at=?
                WHERE id=? AND status='sending' AND lease_owner=?
            """, (status, attempts, next_attempt, error_code, _iso(moment), job_id, worker_id))

    def summary(self) -> dict:
        with self._db() as db:
            rows = db.execute(
                "SELECT status, COUNT(*) AS count FROM provider_notifications GROUP BY status"
            ).fetchall()
        return {row["status"]: int(row["count"]) for row in rows}


class BackgroundOutageMonitor:
    """Continuously sample gateway/Internet health and deliver alert transitions."""

    def __init__(
        self,
        alert_store: AlertRuleStore | None = None,
        site_id: str = "local",
        *,
        diagnostics_probe=None,
        interval_seconds: int = 30,
        internet_target: str | None = None,
        notification_store: ProviderNotificationStore | None = None,
        sender=None,
    ):
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int) or not 5 <= interval_seconds <= 3600:
            raise ValueError("interval_seconds must be from 5 to 3600")
        target = (internet_target or os.environ.get("WIFI_ANALYZER_INTERNET_PROBE_TARGET", "1.1.1.1")).strip()
        try:
            parsed_target = ipaddress.ip_address(target)
        except ValueError as error:
            raise ValueError("internet probe target must be a literal IP address") from error
        if not parsed_target.is_global:
            raise ValueError("internet probe target must be a public IP address")
        self.alert_store = alert_store or AlertRuleStore()
        self.site_id = site_id
        self.diagnostics_probe = diagnostics_probe or (lambda: {})
        self.interval_seconds = interval_seconds
        self.internet_target = str(parsed_target)
        self.notification_store = notification_store or ProviderNotificationStore(alert_store=self.alert_store)
        self.sender = sender or send_provider_notification
        self.worker_id = "outage-" + uuid.uuid4().hex[:16]
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_check_at: str | None = None
        self._last_probe: dict = {}
        self._last_error: str | None = None
        self._lock = threading.RLock()

    @staticmethod
    def _tcp_probe(address: ipaddress.IPv4Address | ipaddress.IPv6Address, timeout_seconds: int) -> dict | None:
        started = time.monotonic()
        connection = None
        try:
            connection = socket.create_connection(
                (str(address), 443),
                timeout=min(3, timeout_seconds),
            )
            elapsed = round((time.monotonic() - started) * 1000, 2)
            return {
                "internet_probe_status": "reachable",
                "internet_latency_ms": elapsed,
                "internet_probe_method": "tcp_connect",
            }
        except OSError:
            return None
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass

    @staticmethod
    def probe_internet(target: str, *, system: str | None = None, timeout_seconds: int = 7) -> dict:
        address = ipaddress.ip_address(target)
        if not address.is_global:
            raise ValueError("Internet probe target must be a public IP address")
        operating_system = (system or platform.system()).lower()
        if operating_system == "windows":
            command = ["ping", "-n", "2", "-w", str(timeout_seconds * 1000), str(address)]
        elif operating_system == "darwin":
            command = ["ping", "-c", "2", "-W", str(timeout_seconds * 1000), str(address)]
        else:
            command = ["ping", "-c", "2", "-W", str(timeout_seconds), str(address)]
        try:
            result = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=timeout_seconds + 2, check=False,
            )
        except FileNotFoundError:
            return BackgroundOutageMonitor._tcp_probe(address, timeout_seconds) or {"internet_probe_status": "tool_missing"}
        except PermissionError:
            return BackgroundOutageMonitor._tcp_probe(address, timeout_seconds) or {"internet_probe_status": "permission_denied"}
        except subprocess.TimeoutExpired:
            return BackgroundOutageMonitor._tcp_probe(address, timeout_seconds) or {
                "internet_probe_status": "unreachable", "internet_packet_loss_pct": 100.0,
            }
        except OSError:
            return BackgroundOutageMonitor._tcp_probe(address, timeout_seconds) or {"internet_probe_status": "unavailable"}

        raw = result.stdout or b""
        output = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else str(raw)
        times = [float(value) for value in re.findall(r"time[=<]([0-9.]+)\s*ms", output, re.I)]
        loss_match = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", output, re.I)
        windows_loss = re.search(r"\((\d+(?:\.\d+)?)%\s*loss\)", output, re.I)
        loss = float(loss_match.group(1)) if loss_match else (
            float(windows_loss.group(1)) if windows_loss else None
        )
        if times:
            return {
                "internet_probe_status": "reachable",
                "internet_latency_ms": round(sum(times) / len(times), 2),
                "internet_packet_loss_pct": loss if loss is not None else 0.0,
            }
        lower = output.lower()
        tcp_result = BackgroundOutageMonitor._tcp_probe(address, timeout_seconds)
        if tcp_result is not None:
            return tcp_result
        if loss == 100 or any(value in lower for value in ("network is unreachable", "no route to host", "100% packet loss")):
            return {
                "internet_probe_status": "unreachable",
                "internet_packet_loss_pct": 100.0 if loss is None else loss,
                "internet_probe_method": "icmp",
            }
        return {"internet_probe_status": "unavailable", "internet_probe_method": "icmp"}

    def evaluate_observations(self, observations: dict, *, observed_at: str | None = None) -> dict:
        result = self.alert_store.evaluate(self.site_id, observations, observed_at=observed_at)
        self._queue_transitions(result)
        return result

    def observe_diagnostics(self, diagnostics: dict, *, include_internet: bool = False) -> dict:
        if not isinstance(diagnostics, dict):
            raise ValueError("diagnostics probe must return an object")
        snapshot = dict(diagnostics)
        if include_internet:
            snapshot.update(self.probe_internet(self.internet_target))
        evaluation = self.evaluate_observations(diagnostic_observations(snapshot))
        with self._lock:
            self._last_check_at = _iso()
            self._last_probe = {
                "gateway_probe_status": snapshot.get("gateway_probe_status"),
                "internet_probe_status": snapshot.get("internet_probe_status", "not_sampled"),
                "latency_ms": snapshot.get("latency_ms"),
                "packet_loss_pct": snapshot.get("packet_loss_pct"),
                "internet_latency_ms": snapshot.get("internet_latency_ms"),
                "internet_packet_loss_pct": snapshot.get("internet_packet_loss_pct"),
                "internet_probe_method": snapshot.get("internet_probe_method"),
            }
        return {"diagnostics": snapshot, "evaluation": evaluation}

    def _queue_transitions(self, evaluation: dict) -> int:
        event_ids = [
            *((event_id, "opened") for event_id in evaluation.get("created_event_ids", [])),
            *((event_id, "resolved") for event_id in evaluation.get("resolved_event_ids", [])),
        ]
        if not event_ids:
            return 0
        try:
            providers = configured_provider_names()
        except ValueError:
            with self._lock:
                self._last_error = "InvalidProviderConfiguration"
            return 0
        if not providers:
            return 0
        events = {
            event["event_id"]: event
            for event in self.alert_store.list_events(self.site_id, limit=500)
        }
        queued = 0
        for event_id, transition in event_ids:
            event = events.get(event_id)
            if event is None:
                continue
            message = _safe_provider_message(event, transition)
            for provider in providers:
                key = self.site_id + ":" + event_id + ":" + transition + ":" + provider
                if self.notification_store.enqueue(provider, key, message):
                    queued += 1
        return queued

    def dispatch_once(self, *, limit: int = 20) -> dict:
        jobs = self.notification_store.claim_due(self.worker_id, limit=limit)
        delivered = failed = 0
        for job in jobs:
            try:
                self.sender(job["provider"], job["message"])
                self.notification_store.complete(job["id"], self.worker_id)
                delivered += 1
            except Exception:
                try:
                    self.notification_store.retry(job["id"], self.worker_id, "provider_delivery_failed")
                except ValueError:
                    pass
                failed += 1
        return {"claimed_count": len(jobs), "delivered_count": delivered, "failed_count": failed}

    def run_once(self) -> dict:
        try:
            diagnostics = self.diagnostics_probe()
            if not isinstance(diagnostics, dict):
                raise ValueError("diagnostics probe returned an invalid snapshot")
            self.observe_diagnostics(diagnostics, include_internet=True)
            result = self.dispatch_once()
            with self._lock:
                self._last_error = None
            return result
        except Exception as error:
            with self._lock:
                self._last_error = type(error).__name__
            raise

    def _run(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                # The monitor remains alive; detailed probe output is not written to logs.
                pass
            self._stop.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="wifi-analyzer-outage-monitor", daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 10) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._thread = None

    def status(self) -> dict:
        with self._lock:
            snapshot = dict(self._last_probe)
            checked_at = self._last_check_at
            last_error = self._last_error
        try:
            providers = configured_provider_names()
            configuration_error = None
        except ValueError:
            providers = []
            configuration_error = "invalid_provider_configuration"
        return {
            "enabled": True,
            "running": bool(self._thread and self._thread.is_alive()),
            "interval_seconds": self.interval_seconds,
            "internet_probe_target": self.internet_target,
            "last_check_at": checked_at,
            "last_probe": snapshot,
            "last_error": last_error,
            "providers": providers,
            "configuration_error": configuration_error,
            "delivery_queue": self.notification_store.summary(),
        }
