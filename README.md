# suricata-anomaly

Streams Suricata **EVE JSON** logs (`tail -f` style), detects simple anomalies
with configurable rules, and alerts to the console, a file, and/or a
Slack/Discord webhook.

Modular, standard-library-first (only `PyYAML` is required at runtime — a single
JSON webhook POST uses `urllib`, so `requests` is not pulled in).

## Architecture

```
            eve.json (appended by Suricata)
                     │
          ┌──────────▼──────────┐
          │ reader.follow()     │  tail -f stream, handles log rotation
          └──────────┬──────────┘
                     │ raw line
          ┌──────────▼──────────┐
          │ events.parse_line() │  JSON -> Event (alert/dns/http/flow)
          └──────────┬──────────┘  corrupt lines are skipped, not fatal
                     │ Event
          ┌──────────▼──────────┐
          │ rules.RuleEngine    │  frequency / suspicious TLD / bad port
          └──────────┬──────────┘
                     │ Alert(s)
          ┌──────────▼──────────┐
          │ alerting.Dispatcher │  console + file + webhook (best-effort)
          └─────────────────────┘
```

Each stage is its own module under `eve_monitor/`, so rules and sinks can be
tested in isolation (and they are — see `tests/`).

```
eve_monitor/
├── config.py     # load + validate YAML
├── reader.py     # tail -f streaming with rotation handling
├── events.py     # EVE JSON -> Event
├── rules.py      # detection rules + sliding-window state
├── alerting.py   # console / file / webhook sinks
└── cli.py        # entry point
```

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
# follow a live eve.json
python -m eve_monitor.cli -c samples/config.example.yaml -f /var/log/suricata/eve.json

# one-shot over an existing file (no tail), e.g. the bundled sample
python -m eve_monitor.cli -c samples/config.example.yaml -f samples/eve.json --once
```

Flags: `-c/--config`, `-f/--file`, `--once` (process existing lines and exit),
`--from-start` (when following, replay existing lines first).

## Detection rules

Configured in YAML (see `samples/config.example.yaml`):

| Rule | Triggers on | Severity |
| --- | --- | --- |
| `frequency` | more than `max_events` from one `src_ip` within `window_seconds` | high |
| `suspicious_tld` | DNS query / HTTP hostname ending in a listed TLD (e.g. `.tk`, `.xyz`) | medium |
| `bad_port` | a flow whose `dest_port` is in the known-bad list (e.g. 4444, 31337, 6667) | medium |

Example config:

```yaml
rules:
  frequency:
    enabled: true
    window_seconds: 60
    max_events: 100
  suspicious_tlds:
    list: [tk, top, xyz, zip, mov]
  bad_ports:
    list: [4444, 1337, 31337, 6667]

alerting:
  console: true
  file:
    enabled: true
    path: alerts.log
  webhook:
    enabled: false
    url: "https://hooks.slack.com/services/XXX/YYY/ZZZ"
    format: slack      # slack | discord
```

## Alerting

- **console** — colourised one-liner per alert (colour auto-off when not a TTY).
- **file** — same line, UTC-timestamped, appended to `path`.
- **webhook** — JSON POST in Slack (`{"text": ...}`) or Discord
  (`{"content": ...}`) format. Webhook failures are logged and never stop the
  pipeline.

## Tests

```bash
pytest
```

Covers EVE parsing (alert/dns v1+v2/http, corrupt and non-object lines), all
three rules (including the frequency sliding window via an injected clock and a
TLD false-positive guard), and the alert sinks (Slack/Discord payload shape,
webhook dispatch via an injected poster, webhook-failure resilience, file sink).

### Demo

`samples/eve.json` includes events that trip each rule (plus a deliberately
corrupt line and benign traffic). Running the one-shot command above produces:

```
[MEDIUM] suspicious_tld: dns to suspicious TLD .tk: malware-c2.tk ...
[MEDIUM] suspicious_tld: http to suspicious TLD .xyz: download-now.xyz ...
[MEDIUM] bad_port: flow to known-bad port 4444 (10.0.0.9 -> 185.100.87.9:4444) ...
[MEDIUM] bad_port: flow to known-bad port 6667 ...
[MEDIUM] suspicious_tld: dns to suspicious TLD .top: exfil.top ...
[MEDIUM] bad_port: flow to known-bad port 31337 ...
```

## Scope / caveats

- This is a lightweight **triage/hunting** helper, not an IDS. The rules are
  intentionally simple heuristics — tune thresholds and lists to your network.
- The frequency window is in-memory and per-process; it resets on restart.
- Destination-port matching looks at any event carrying `dest_port` (flows,
  alerts, etc.), so tune `bad_ports` to avoid noise from legitimate services.

## License

MIT
