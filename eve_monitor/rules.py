"""Detection rules run against parsed events.

Each rule inspects an Event and returns zero or one Alert. The RuleEngine holds
any state a rule needs (e.g. the frequency rule's sliding window per source IP).
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional

from .config import Config
from .events import Event


@dataclass
class Alert:
    rule: str          # which rule fired
    severity: str      # low | medium | high
    message: str       # human-readable
    event: Event       # the triggering event


class RuleEngine:
    def __init__(self, cfg: Config, clock=time.time):
        self.cfg = cfg
        # injectable clock makes the frequency rule testable without sleeping.
        self._clock = clock
        # per-src_ip deque of event timestamps (monotonic-ish, from clock).
        self._windows: dict[str, deque] = defaultdict(deque)

    def evaluate(self, ev: Event) -> list[Alert]:
        """Run every enabled rule against one event; return the alerts raised."""
        alerts: list[Alert] = []

        a = self._check_frequency(ev)
        if a:
            alerts.append(a)

        a = self._check_suspicious_tld(ev)
        if a:
            alerts.append(a)

        a = self._check_bad_port(ev)
        if a:
            alerts.append(a)

        return alerts

    # -- frequency rule -----------------------------------------------------

    def _check_frequency(self, ev: Event) -> Optional[Alert]:
        if not self.cfg.freq_enabled or not ev.src_ip:
            return None

        now = self._clock()
        window = self._windows[ev.src_ip]
        window.append(now)

        # Drop timestamps older than the window.
        cutoff = now - self.cfg.freq_window_seconds
        while window and window[0] < cutoff:
            window.popleft()

        if len(window) > self.cfg.freq_max_events:
            count = len(window)
            # Reset so we don't re-alert on every subsequent event in the burst.
            window.clear()
            return Alert(
                rule="frequency",
                severity="high",
                message=(
                    f"{ev.src_ip} produced {count} events in "
                    f"{self.cfg.freq_window_seconds}s "
                    f"(threshold {self.cfg.freq_max_events})"
                ),
                event=ev,
            )
        return None

    # -- suspicious TLD rule ------------------------------------------------

    def _check_suspicious_tld(self, ev: Event) -> Optional[Alert]:
        if not self.cfg.suspicious_tlds:
            return None

        name = ""
        if ev.event_type == "dns":
            name = ev.extra.get("rrname", "")
        elif ev.event_type == "http":
            name = ev.extra.get("hostname", "")
        if not name:
            return None

        name = name.rstrip(".").lower()
        for tld in self.cfg.suspicious_tlds:
            if name.endswith("." + tld) or name == tld:
                return Alert(
                    rule="suspicious_tld",
                    severity="medium",
                    message=f"{ev.event_type} to suspicious TLD .{tld}: {name}",
                    event=ev,
                )
        return None

    # -- known-bad port rule ------------------------------------------------

    def _check_bad_port(self, ev: Event) -> Optional[Alert]:
        if not self.cfg.bad_ports or ev.dest_port is None:
            return None
        if ev.dest_port in self.cfg.bad_ports:
            return Alert(
                rule="bad_port",
                severity="medium",
                message=(
                    f"flow to known-bad port {ev.dest_port} "
                    f"({ev.src_ip} -> {ev.dest_ip}:{ev.dest_port})"
                ),
                event=ev,
            )
        return None
