"""Load and validate the detector configuration from YAML."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml


class ConfigError(Exception):
    """Raised when the config file is missing required fields or malformed."""


@dataclass
class Config:
    # Frequency rule: more than `max_events` from one src_ip within
    # `window_seconds` raises an alert.
    freq_enabled: bool = True
    freq_window_seconds: int = 60
    freq_max_events: int = 100

    # Suspicious TLD rule: DNS queries / HTTP hosts ending in these TLDs.
    suspicious_tlds: list[str] = field(default_factory=list)

    # Known-bad ports rule: flows to these destination ports.
    bad_ports: list[int] = field(default_factory=list)

    # Alert sinks.
    console_enabled: bool = True
    file_enabled: bool = False
    file_path: str = "alerts.log"
    webhook_enabled: bool = False
    webhook_url: str = ""
    webhook_format: str = "slack"  # "slack" or "discord"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        if not isinstance(data, dict):
            raise ConfigError("config root must be a mapping")

        rules = data.get("rules", {}) or {}
        freq = rules.get("frequency", {}) or {}
        tld = rules.get("suspicious_tlds", {}) or {}
        ports = rules.get("bad_ports", {}) or {}
        alerts = data.get("alerting", {}) or {}
        webhook = alerts.get("webhook", {}) or {}
        filesink = alerts.get("file", {}) or {}

        cfg = cls()

        # frequency
        cfg.freq_enabled = bool(freq.get("enabled", True))
        cfg.freq_window_seconds = int(freq.get("window_seconds", 60))
        cfg.freq_max_events = int(freq.get("max_events", 100))
        if cfg.freq_window_seconds <= 0:
            raise ConfigError("rules.frequency.window_seconds must be > 0")

        # suspicious tlds: normalise to lower-case, leading dot stripped
        raw_tlds = tld.get("list", []) or []
        cfg.suspicious_tlds = [t.lower().lstrip(".") for t in raw_tlds]

        # bad ports
        raw_ports = ports.get("list", []) or []
        try:
            cfg.bad_ports = [int(p) for p in raw_ports]
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"rules.bad_ports.list must be integers: {exc}") from exc

        # alerting sinks
        cfg.console_enabled = bool(alerts.get("console", True))

        cfg.file_enabled = bool(filesink.get("enabled", False))
        cfg.file_path = str(filesink.get("path", "alerts.log"))

        cfg.webhook_enabled = bool(webhook.get("enabled", False))
        cfg.webhook_url = str(webhook.get("url", ""))
        cfg.webhook_format = str(webhook.get("format", "slack")).lower()
        if cfg.webhook_enabled and not cfg.webhook_url:
            raise ConfigError("alerting.webhook.enabled is true but url is empty")
        if cfg.webhook_format not in ("slack", "discord"):
            raise ConfigError("alerting.webhook.format must be 'slack' or 'discord'")

        return cfg


def load_config(path: str) -> Config:
    """Read a YAML config file and return a validated Config."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    return Config.from_dict(data or {})
