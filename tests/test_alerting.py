from eve_monitor.alerting import AlertDispatcher, build_webhook_payload, format_text
from eve_monitor.config import Config
from eve_monitor.events import parse_line
from eve_monitor.rules import Alert


def _alert():
    ev = parse_line('{"event_type":"dns","src_ip":"1.1.1.1","dns":{"rrname":"c2.tk"}}')
    return Alert(rule="suspicious_tld", severity="medium", message="dns to .tk: c2.tk", event=ev)


def test_format_text_contains_rule_and_severity():
    txt = format_text(_alert())
    assert "suspicious_tld" in txt
    assert "MEDIUM" in txt


def test_slack_payload_shape():
    p = build_webhook_payload(_alert(), "slack")
    assert "text" in p
    assert "Suricata anomaly" in p["text"]


def test_discord_payload_shape():
    p = build_webhook_payload(_alert(), "discord")
    assert "content" in p
    assert "Suricata anomaly" in p["content"]


def test_webhook_dispatch_calls_poster():
    cfg = Config()
    cfg.console_enabled = False
    cfg.webhook_enabled = True
    cfg.webhook_url = "https://example.test/hook"
    cfg.webhook_format = "slack"

    captured = {}

    def fake_poster(url, payload):
        captured["url"] = url
        captured["payload"] = payload
        return 200

    disp = AlertDispatcher(cfg, use_color=False, poster=fake_poster)
    disp.dispatch(_alert())
    disp.close()

    assert captured["url"] == "https://example.test/hook"
    assert "text" in captured["payload"]


def test_webhook_failure_does_not_raise():
    cfg = Config()
    cfg.console_enabled = False
    cfg.webhook_enabled = True
    cfg.webhook_url = "https://example.test/hook"

    def boom(url, payload):
        raise RuntimeError("network down")

    disp = AlertDispatcher(cfg, use_color=False, poster=boom)
    # must not raise despite the failing webhook
    disp.dispatch(_alert())
    disp.close()


def test_file_sink_writes(tmp_path):
    cfg = Config()
    cfg.console_enabled = False
    cfg.file_enabled = True
    cfg.file_path = str(tmp_path / "alerts.log")

    disp = AlertDispatcher(cfg, use_color=False)
    disp.dispatch(_alert())
    disp.close()

    content = (tmp_path / "alerts.log").read_text()
    assert "suspicious_tld" in content
    assert "c2.tk" in content
