"""Parse Suricata EVE JSON lines into lightweight event objects.

Suricata writes one JSON object per line to eve.json. Every record has an
"event_type" field (alert, dns, http, flow, ...) plus common network 5-tuple
fields. We keep a normalised subset that the rules need.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Event:
    raw: dict[str, Any]
    event_type: str
    timestamp: str = ""
    src_ip: str = ""
    dest_ip: str = ""
    src_port: Optional[int] = None
    dest_port: Optional[int] = None
    proto: str = ""

    # type-specific extras (populated when relevant)
    extra: dict[str, Any] = field(default_factory=dict)


def parse_line(line: str) -> Optional[Event]:
    """Parse one eve.json line. Returns None for blank or malformed lines
    (a corrupt line should never crash the monitor)."""
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None

    etype = obj.get("event_type", "")
    ev = Event(
        raw=obj,
        event_type=etype,
        timestamp=obj.get("timestamp", ""),
        src_ip=obj.get("src_ip", ""),
        dest_ip=obj.get("dest_ip", ""),
        src_port=_as_int(obj.get("src_port")),
        dest_port=_as_int(obj.get("dest_port")),
        proto=obj.get("proto", ""),
    )

    # Pull the fields each event type needs for the rules.
    if etype == "alert":
        a = obj.get("alert", {}) or {}
        ev.extra = {
            "signature": a.get("signature", ""),
            "category": a.get("category", ""),
            "severity": a.get("severity"),
            "signature_id": a.get("signature_id"),
        }
    elif etype == "dns":
        d = obj.get("dns", {}) or {}
        # Suricata v2 nests query under dns.query[].rrname; v1 uses dns.rrname.
        rrname = d.get("rrname", "")
        if not rrname:
            q = d.get("query") or []
            if isinstance(q, list) and q:
                rrname = q[0].get("rrname", "")
        ev.extra = {"rrname": rrname, "rrtype": d.get("rrtype", "")}
    elif etype == "http":
        h = obj.get("http", {}) or {}
        ev.extra = {
            "hostname": h.get("hostname", ""),
            "url": h.get("url", ""),
            "http_method": h.get("http_method", ""),
            "status": h.get("status"),
        }

    return ev


def _as_int(v: Any) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
