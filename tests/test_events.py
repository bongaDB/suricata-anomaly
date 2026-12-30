from eve_monitor.events import parse_line


def test_parse_alert():
    line = '{"event_type":"alert","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","dest_port":80,"alert":{"signature":"sig","category":"cat","severity":2,"signature_id":123}}'
    ev = parse_line(line)
    assert ev is not None
    assert ev.event_type == "alert"
    assert ev.src_ip == "1.1.1.1"
    assert ev.dest_port == 80
    assert ev.extra["signature"] == "sig"
    assert ev.extra["signature_id"] == 123


def test_parse_dns_v1_rrname():
    line = '{"event_type":"dns","src_ip":"1.1.1.1","dns":{"rrname":"evil.tk","rrtype":"A"}}'
    ev = parse_line(line)
    assert ev.extra["rrname"] == "evil.tk"


def test_parse_dns_v2_query_list():
    line = '{"event_type":"dns","src_ip":"1.1.1.1","dns":{"query":[{"rrname":"evil.xyz","rrtype":"A"}]}}'
    ev = parse_line(line)
    assert ev.extra["rrname"] == "evil.xyz"


def test_parse_http():
    line = '{"event_type":"http","src_ip":"1.1.1.1","http":{"hostname":"host.top","url":"/x","http_method":"GET","status":200}}'
    ev = parse_line(line)
    assert ev.extra["hostname"] == "host.top"
    assert ev.extra["status"] == 200


def test_blank_line_returns_none():
    assert parse_line("   ") is None
    assert parse_line("") is None


def test_corrupt_line_returns_none():
    assert parse_line('{"broken": ') is None
    assert parse_line("not json at all") is None


def test_non_object_json_returns_none():
    # valid JSON but not an object
    assert parse_line("[1,2,3]") is None


def test_port_coercion_handles_bad_values():
    line = '{"event_type":"flow","src_ip":"1.1.1.1","dest_port":"notaport"}'
    ev = parse_line(line)
    assert ev.dest_port is None
