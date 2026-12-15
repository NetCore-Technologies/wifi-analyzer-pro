"""Tests for autonomous gateway/Internet outage monitoring and provider notifications."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from wifi_analyzer_backend.alert_rule_store import AlertRuleStore, diagnostic_observations
from wifi_analyzer_backend.outage_monitor import (
    BackgroundOutageMonitor,
    ProviderNotificationStore,
    configured_provider_names,
)


DISCORD_URL = (
    "https://discord.com/api/webhooks/"
    "123456789012345678/"
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)


class BackgroundOutageMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.alerts = AlertRuleStore(Path(self.temp.name) / "state" / "alerts.sqlite3")
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def add_outage_rule(self):
        return self.alerts.save_rule("local", {
            "name": "Internet connection lost",
            "metric": "internet_outage",
            "operator": "gte",
            "threshold": 1,
            "recovery_threshold": 0,
            "severity": "critical",
            "enabled": True,
            "hold_for_seconds": 0,
            "dedupe_window_seconds": 900,
            "quiet_start": None,
            "quiet_end": None,
            "timezone": "UTC",
        })

    def monitor(self, *, sender=None):
        return BackgroundOutageMonitor(
            self.alerts,
            "local",
            diagnostics_probe=lambda: {"gateway_probe_status": "measured"},
            interval_seconds=5,
            notification_store=ProviderNotificationStore(
                Path(self.temp.name) / "state" / "provider-deliveries.sqlite3",
                alert_store=self.alerts,
            ),
            sender=sender or (lambda _provider, _message: None),
        )

    def test_probe_parser_recognises_reachable_and_packet_loss(self):
        output = (
            b"2 packets transmitted, 2 received, 0% packet loss\n"
            b"rtt min/avg/max/mdev = 20.000/25.000/30.000/5.000 ms\n"
            b"64 bytes from 1.1.1.1: time=20.0 ms\n"
            b"64 bytes from 1.1.1.1: time=30.0 ms\n"
        )
        with patch("wifi_analyzer_backend.outage_monitor.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["ping"], 0, stdout=output)
            result = BackgroundOutageMonitor.probe_internet("1.1.1.1", system="linux")
        self.assertEqual(result["internet_probe_status"], "reachable")
        self.assertEqual(result["internet_latency_ms"], 25.0)
        self.assertEqual(result["internet_packet_loss_pct"], 0.0)
        run.assert_called_once()

    def test_probe_parser_reports_unreachable_without_fabricating_latency(self):
        output = b"2 packets transmitted, 0 received, 100% packet loss\n"
        with patch("wifi_analyzer_backend.outage_monitor.subprocess.run") as run, patch(
            "wifi_analyzer_backend.outage_monitor.socket.create_connection",
            side_effect=OSError("TCP probe unavailable"),
        ):
            run.return_value = subprocess.CompletedProcess(["ping"], 1, stdout=output)
            result = BackgroundOutageMonitor.probe_internet("1.1.1.1", system="linux")
        self.assertEqual(result["internet_probe_status"], "unreachable")
        self.assertEqual(result["internet_packet_loss_pct"], 100.0)
        self.assertNotIn("internet_latency_ms", result)

    def test_missing_ping_tool_is_unknown_not_an_outage(self):
        with patch(
            "wifi_analyzer_backend.outage_monitor.subprocess.run",
            side_effect=FileNotFoundError,
        ), patch(
            "wifi_analyzer_backend.outage_monitor.socket.create_connection",
            side_effect=OSError("TCP probe unavailable"),
        ):
            result = BackgroundOutageMonitor.probe_internet("1.1.1.1", system="linux")
        self.assertEqual(result, {"internet_probe_status": "tool_missing"})
        metrics = diagnostic_observations(result)
        self.assertIsNone(metrics["internet_outage"])
        self.assertIsNone(metrics["internet_packet_loss_pct"])

    def test_tcp_fallback_detects_internet_when_icmp_tool_is_missing(self):
        fake_socket = MagicMock()
        with patch(
            "wifi_analyzer_backend.outage_monitor.subprocess.run",
            side_effect=FileNotFoundError,
        ), patch(
            "wifi_analyzer_backend.outage_monitor.socket.create_connection",
            return_value=fake_socket,
        ):
            result = BackgroundOutageMonitor.probe_internet("1.1.1.1", system="linux")
        self.assertEqual(result["internet_probe_status"], "reachable")
        self.assertEqual(result["internet_probe_method"], "tcp_connect")
        self.assertIn("internet_latency_ms", result)
        fake_socket.close.assert_called_once()

    def test_public_probe_refuses_private_or_loopback_targets(self):
        for target in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "::1"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "public IP"):
                    BackgroundOutageMonitor.probe_internet(target)

    def test_invalid_provider_host_is_rejected(self):
        with patch.dict(os.environ, {
            "WIFI_ANALYZER_DISCORD_WEBHOOK_URL":
                "https://attacker.example/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789",
            "WIFI_ANALYZER_SLACK_WEBHOOK_URL": "",
            "WIFI_ANALYZER_TELEGRAM_BOT_TOKEN": "",
            "WIFI_ANALYZER_TELEGRAM_CHAT_ID": "",
        }, clear=False):
            with self.assertRaisesRegex(ValueError, "official discord.com"):
                configured_provider_names()

    def test_alert_transitions_queue_and_deliver_once_with_durable_state(self):
        self.add_outage_rule()
        delivered = []
        monitor = self.monitor(sender=lambda provider, message: delivered.append((provider, message)))
        with patch.dict(os.environ, {
            "WIFI_ANALYZER_DISCORD_WEBHOOK_URL": DISCORD_URL,
            "WIFI_ANALYZER_SLACK_WEBHOOK_URL": "",
            "WIFI_ANALYZER_TELEGRAM_BOT_TOKEN": "",
            "WIFI_ANALYZER_TELEGRAM_CHAT_ID": "",
        }, clear=False):
            first = monitor.evaluate_observations(
                {"internet_outage": 1.0},
                observed_at=self.now.isoformat(),
            )
            repeated = monitor.evaluate_observations(
                {"internet_outage": 1.0},
                observed_at=(self.now + timedelta(seconds=30)).isoformat(),
            )
            self.assertEqual(len(first["created_event_ids"]), 1)
            self.assertEqual(repeated["created_event_ids"], [])
            self.assertEqual(monitor.notification_store.summary().get("pending"), 1)

            result = monitor.dispatch_once()
            self.assertEqual(result["delivered_count"], 1)
            self.assertEqual(len(delivered), 1)
            self.assertIn("ALERT", delivered[0][1])
            self.assertEqual(monitor.dispatch_once()["claimed_count"], 0)

            recovered = monitor.evaluate_observations(
                {"internet_outage": 0.0},
                observed_at=(self.now + timedelta(minutes=1)).isoformat(),
            )
            self.assertEqual(len(recovered["resolved_event_ids"]), 1)
            self.assertEqual(monitor.dispatch_once()["delivered_count"], 1)
            self.assertIn("RECOVERED", delivered[-1][1])

        reopened = ProviderNotificationStore(
            Path(self.temp.name) / "state" / "provider-deliveries.sqlite3",
            alert_store=self.alerts,
        )
        summary = reopened.summary()
        self.assertEqual(summary.get("delivered"), 2)

    def test_invalid_probe_result_does_not_resolve_incident(self):
        self.add_outage_rule()
        monitor = self.monitor()
        opened = monitor.evaluate_observations(
            {"internet_outage": 1.0},
            observed_at=self.now.isoformat(),
        )
        missing = monitor.evaluate_observations(
            {"internet_outage": None},
            observed_at=(self.now + timedelta(minutes=1)).isoformat(),
        )
        self.assertEqual(len(opened["created_event_ids"]), 1)
        self.assertEqual(missing["resolved_event_ids"], [])
        self.assertEqual(self.alerts.list_events("local")[0]["status"], "active")


if __name__ == "__main__":
    unittest.main()
