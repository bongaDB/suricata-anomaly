from eve_monitor.config import Config
from eve_monitor.events import parse_line
from eve_monitor.rules import RuleEngine


def make_cfg(**kw):
    cfg = Config()
    cfg.suspicious_tlds = ["tk", "xyz", "top"]
    cfg.bad_ports = [4444, 31337, 6667]
    cfg.freq_window_seconds = 60
    cfg.freq_max_events = 5
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


def test_suspicious_tld_dns():
    eng = RuleEngine(make_cfg())
    ev = parse_line('{"event_type":"dns","src_ip":"1.1.1.1","dns":{"rrname":"c2.tk"}}')
    alerts = eng.evaluate(ev)
    assert any(a.rule == "suspicious_tld" for a in alerts)


def test_suspicious_tld_http_hostname():
    eng = RuleEngine(make_cfg())
    ev = parse_line('{"event_type":"http","src_ip":"1.1.1.1","http":{"hostname":"download.xyz"}}')
    alerts = eng.evaluate(ev)
    assert any(a.rule == "suspicious_tld" for a in alerts)


def test_suspicious_tld_does_not_false_positive():
    eng = RuleEngine(make_cfg())
    # .xyztld should NOT match .xyz (we match on the dotted boundary)
    ev = parse_line('{"event_type":"dns","src_ip":"1.1.1.1","dns":{"rrname":"notxyz.com"}}')
    alerts = eng.evaluate(ev)
    assert not any(a.rule == "suspicious_tld" for a in alerts)


def test_bad_port():
    eng = RuleEngine(make_cfg())
    ev = parse_line('{"event_type":"flow","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","dest_port":4444}')
    alerts = eng.evaluate(ev)
    assert any(a.rule == "bad_port" for a in alerts)


def test_good_port_no_alert():
    eng = RuleEngine(make_cfg())
    ev = parse_line('{"event_type":"flow","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","dest_port":443}')
    alerts = eng.evaluate(ev)
    assert not any(a.rule == "bad_port" for a in alerts)


def test_frequency_threshold_with_fake_clock():
    # freeze time so all events land in the same window
    fake_now = [1000.0]
    eng = RuleEngine(make_cfg(freq_max_events=5), clock=lambda: fake_now[0])
    line = '{"event_type":"flow","src_ip":"9.9.9.9","dest_port":443}'

    fired = []
    for _ in range(6):  # 6 > threshold of 5
        for a in eng.evaluate(parse_line(line)):
            if a.rule == "frequency":
                fired.append(a)
    assert len(fired) == 1
    assert "9.9.9.9" in fired[0].message


def test_frequency_window_expiry():
    # events spread beyond the window must NOT trip the threshold
    t = [0.0]
    eng = RuleEngine(make_cfg(freq_max_events=3, freq_window_seconds=10),
                     clock=lambda: t[0])
    line = '{"event_type":"flow","src_ip":"8.8.8.8","dest_port":443}'
    fired = []
    for i in range(10):
        t[0] = i * 5.0  # 5s apart -> at most 2-3 per 10s window
        fired += [a for a in eng.evaluate(parse_line(line)) if a.rule == "frequency"]
    assert fired == []


def test_multiple_rules_one_event():
    eng = RuleEngine(make_cfg())
    # http to a bad port AND suspicious tld in one event
    ev = parse_line('{"event_type":"http","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","dest_port":6667,"http":{"hostname":"c2.top"}}')
    rules = {a.rule for a in eng.evaluate(ev)}
    assert "bad_port" in rules
    assert "suspicious_tld" in rules
