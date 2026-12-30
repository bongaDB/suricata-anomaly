"""Alert sinks: console, file, and webhook (Slack/Discord format).

Webhook posting uses urllib from the standard library on purpose — a single
JSON POST does not justify pulling in `requests`.
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Optional

from .config import Config
from .rules import Alert

# ANSI colours for the console sink.
_SEV_COLOR = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m"}
_RESET = "\033[0m"


def format_text(alert: Alert) -> str:
    """One-line human-readable representation of an alert."""
    ev = alert.event
    return (
        f"[{alert.severity.upper()}] {alert.rule}: {alert.message} "
        f"(type={ev.event_type} ts={ev.timestamp})"
    )


def build_webhook_payload(alert: Alert, fmt: str) -> dict:
    """Build a Slack- or Discord-compatible JSON payload.

    Both platforms accept a simple {"text": ...} / {"content": ...} body, which
    is the most portable option for an incoming webhook.
    """
    text = format_text(alert)
    if fmt == "discord":
        return {"content": f":rotating_light: **Suricata anomaly**\n{text}"}
    # default: slack
    return {"text": f":rotating_light: *Suricata anomaly*\n{text}"}


class AlertDispatcher:
    """Fans an alert out to every enabled sink. Sinks are best-effort: a failing
    webhook must not stop console/file output or crash the monitor."""

    def __init__(self, cfg: Config, *, use_color: bool = True, poster=None):
        self.cfg = cfg
        self.use_color = use_color and sys.stdout.isatty()
        # poster is injectable for testing (defaults to real HTTP POST).
        self._poster = poster or _http_post
        self._file_handle = None
        if cfg.file_enabled:
            # line-buffered append
            self._file_handle = open(cfg.file_path, "a", buffering=1, encoding="utf-8")

    def dispatch(self, alert: Alert) -> None:
        if self.cfg.console_enabled:
            self._to_console(alert)
        if self.cfg.file_enabled and self._file_handle:
            self._to_file(alert)
        if self.cfg.webhook_enabled:
            self._to_webhook(alert)

    def _to_console(self, alert: Alert) -> None:
        line = format_text(alert)
        if self.use_color:
            color = _SEV_COLOR.get(alert.severity, "")
            line = f"{color}{line}{_RESET}"
        print(line)

    def _to_file(self, alert: Alert) -> None:
        stamp = datetime.now(timezone.utc).isoformat()
        self._file_handle.write(f"{stamp} {format_text(alert)}\n")

    def _to_webhook(self, alert: Alert) -> None:
        payload = build_webhook_payload(alert, self.cfg.webhook_format)
        try:
            self._poster(self.cfg.webhook_url, payload)
        except Exception as exc:  # never let a sink crash the pipeline
            print(f"[alerting] webhook POST failed: {exc}", file=sys.stderr)

    def close(self) -> None:
        if self._file_handle:
            self._file_handle.close()
            self._file_handle = None


def _http_post(url: str, payload: dict) -> int:
    """POST JSON to a webhook URL. Returns the HTTP status code."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status
