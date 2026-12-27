from watcher.config import Config
from watcher import security
from watcher.es_client import ESClient


def _cfg():
    # Defaults: min_suspicious=1, scan_min_4xx=40, scan_min_paths=15, auth_fail=25
    return Config()


# ── evaluate_security: Schwellen + Falsch-Positiv-Schutz ──

def test_quiet_traffic_no_signal():
    sec = {"total_requests": 5000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"1.2.3.4": {"total": 4000, "c4xx": 2, "auth_fail": 0, "distinct_paths": 3}}}
    assert security.evaluate_security(sec, _cfg()) == []


def test_suspicious_paths_fire():
    sec = {"total_requests": 1000,
           "suspicious": {"count": 12, "ip_count": 2,
                          "answered": {"count": 1, "paths": {"/.env": 1}, "ips": {"45.9.1.2": 1},
                                       "statuses": {"200": 1}}},
           "by_ip": {}}
    sigs = security.evaluate_security(sec, _cfg())
    assert [s.kind for s in sigs] == ["suspicious_requests"]
    assert sigs[0].severity_hint == "high"
    assert "45.9.1.2" in sigs[0].detail and "HTTP 200" in sigs[0].detail


def test_scan_with_only_404_is_no_alarm():
    # 27.12.2026: fünf Aufrufe auf /api/.env & Co., alle 404 -> drei HIGH-Pings an einem Nachmittag.
    sec = {"total_requests": 1000,
           "suspicious": {"count": 500, "ip_count": 5,
                          "answered": {"count": 0, "paths": {}, "ips": {}, "statuses": {}}},
           "by_ip": {}}
    assert security.evaluate_security(sec, _cfg()) == []


def test_api_scan_detected():
    sec = {"total_requests": 2000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"5.6.7.8": {"total": 200, "c4xx": 120, "auth_fail": 0, "distinct_paths": 80}}}
    sigs = security.evaluate_security(sec, _cfg())
    assert [s.kind for s in sigs] == ["api_scan"]
    assert "5.6.7.8" in sigs[0].detail


def test_legit_repeated_404_on_few_paths_not_a_scan():
    # Bot trifft wiederholt 2 Endpoints -> viele 4xx, aber wenige Pfade -> KEIN Scan.
    sec = {"total_requests": 2000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"172.26.0.1": {"total": 300, "c4xx": 290, "auth_fail": 0, "distinct_paths": 2}}}
    assert security.evaluate_security(sec, _cfg()) == []


def test_auth_bruteforce_detected():
    sec = {"total_requests": 500, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"9.9.9.9": {"total": 60, "c4xx": 60, "auth_fail": 55, "distinct_paths": 1}}}
    sigs = security.evaluate_security(sec, _cfg())
    kinds = [s.kind for s in sigs]
    assert "auth_bruteforce" in kinds
    assert "9.9.9.9" in [s.detail for s in sigs if s.kind == "auth_bruteforce"][0]


def test_disabled_via_config():
    import os
    os.environ["SECURITY_CHECK"] = "false"
    try:
        c = Config()
        sec = {"total_requests": 1000, "suspicious": {"count": 99, "answered": {"count": 99}},
               "by_ip": {}}
        assert security.evaluate_security(sec, c) == []
    finally:
        del os.environ["SECURITY_CHECK"]


def test_security_kinds_constant():
    assert security.SECURITY_KINDS == {"suspicious_requests", "api_scan", "auth_bruteforce"}


# ── ESClient._parse_security: Aggregations-Antwort korrekt auslesen ──

def test_parse_security_response():
    resp = {
        "hits": {"total": {"value": 1234}},
        "aggregations": {
            "suspicious": {"doc_count": 7, "ip_count": {"value": 3},
                           "answered": {"doc_count": 2,
                                        "paths": {"buckets": [{"key": "/.env", "doc_count": 2}]},
                                        "ips": {"buckets": [{"key": "45.9.1.2", "doc_count": 2}]},
                                        "statuses": {"buckets": [{"key": 200, "doc_count": 2}]}}},
            "by_ip": {"buckets": [
                {"key": "45.9.1.2", "doc_count": 90,
                 "c4xx": {"doc_count": 88}, "auth_fail": {"doc_count": 0},
                 "distinct_paths": {"value": 60}},
            ]},
        },
    }
    out = ESClient._parse_security(resp)
    assert out["total_requests"] == 1234
    assert out["suspicious"]["count"] == 7
    assert out["suspicious"]["ip_count"] == 3
    assert out["suspicious"]["answered"] == {"count": 2, "paths": {"/.env": 2}, "ips": {"45.9.1.2": 2},
                                             "statuses": {"200": 2}}
    assert out["by_ip"]["45.9.1.2"]["c4xx"] == 88
    assert out["by_ip"]["45.9.1.2"]["distinct_paths"] == 60


def test_parse_security_empty():
    out = ESClient._parse_security({"hits": {"total": {"value": 0}}, "aggregations": {}})
    assert out == {"total_requests": 0,
                   "suspicious": {"count": 0, "ip_count": 0,
                               "answered": {"count": 0, "paths": {}, "ips": {}, "statuses": {}}},
                   "by_ip": {}}


# ── auth_bruteforce: nur Auth-Endpunkte zählen (abgelaufene Tokens sind kein Angriff) ──

def test_expired_token_polling_is_not_bruteforce():
    # Legitimer Client pollt mit abgelaufenem Token: 360x 401 auf /api/notifications,
    # aber 0 auf /api/auth/* -> kein 🚨-Alarm.
    sec = {"total_requests": 400, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"10.0.0.5": {"total": 360, "c4xx": 360, "auth_fail": 360,
                                  "auth_fail_scoped": 0, "distinct_paths": 2}}}
    assert [s.kind for s in security.evaluate_security(sec, _cfg())] == []


def test_bruteforce_on_auth_endpoints_fires():
    sec = {"total_requests": 400, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"9.9.9.9": {"total": 90, "c4xx": 90, "auth_fail": 90,
                                 "auth_fail_scoped": 88, "distinct_paths": 1}}}
    sigs = security.evaluate_security(sec, _cfg())
    assert [s.kind for s in sigs] == ["auth_bruteforce"]
    assert "88" in sigs[0].detail and "/api/auth" in sigs[0].detail


def test_falls_back_to_unscoped_count_when_agg_missing():
    # Fehlt der gescopte Zähler (Feld/Aggregation nicht vorhanden), gilt das alte Verhalten —
    # der Security-Check darf nicht still verstummen.
    sec = {"total_requests": 400, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"9.9.9.9": {"total": 60, "c4xx": 60, "auth_fail": 55, "distinct_paths": 1}}}
    assert [s.kind for s in security.evaluate_security(sec, _cfg())] == ["auth_bruteforce"]


def test_security_window_scopes_auth_agg_to_prefix():
    captured = {}

    def fake_search(body, index=None):
        captured["body"] = body
        return {"hits": {"total": {"value": 0}}, "aggregations": {}}

    c = ESClient(_cfg())
    c._search = fake_search
    c.security_window("a", "b")
    scoped = captured["body"]["aggs"]["by_ip"]["aggs"]["auth_fail_scoped"]["filter"]
    assert scoped["bool"]["must"][1]["prefix"]["url.path"]["value"] == "/api/auth"
    # ungescopter Zähler bleibt erhalten (Fallback/Transparenz)
    assert captured["body"]["aggs"]["by_ip"]["aggs"]["auth_fail"]["filter"] == {
        "terms": {"http.response.status_code": [401, 403]}}


# ── api_scan: 4xx-gescopte Pfadzahl + Outbound-HttpClient-Ausschluss (Fall 09.09.2026) ──

def test_api_scan_nutzt_4xx_gescopte_pfadzahl():
    """Ein legitimer Client, der 27 Endpunkte bedient und nur auf EINEM davon 4xx sammelt
    (Admin-Sweep mit toten Upstream-URLs), ist kein Scanner."""
    sec = {"total_requests": 50000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"::ffff:172.28.0.1": {
               "total": 5000, "c4xx": 744, "auth_fail": 0,
               "distinct_paths": 27, "distinct_paths_4xx": 1}}}
    assert security.evaluate_security(sec, _cfg()) == []


def test_api_scan_feuert_bei_vielen_4xx_pfaden():
    sec = {"total_requests": 50000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"45.9.1.2": {
               "total": 900, "c4xx": 800, "auth_fail": 0,
               "distinct_paths": 40, "distinct_paths_4xx": 38}}}
    sigs = security.evaluate_security(sec, _cfg())
    assert [s.kind for s in sigs] == ["api_scan"]
    assert "38" in sigs[0].detail


def test_api_scan_fallback_ohne_gescopte_pfadzahl():
    """Alte/fremde Aggregation ohne distinct_paths_4xx -> ungescopter Zaehler wie bisher."""
    sec = {"total_requests": 50000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"45.9.1.2": {"total": 900, "c4xx": 800, "auth_fail": 0, "distinct_paths": 40}}}
    assert [s.kind for s in security.evaluate_security(sec, _cfg())] == ["api_scan"]


def test_security_window_query_schliesst_outbound_aus_und_scoped_pfade():
    cfg = _cfg()
    es = ESClient(cfg)
    bodies = []
    es._search = lambda body, index=None: bodies.append(body) or {}
    es.security_window("2026-09-09T08:54:00Z", "2026-09-09T14:54:00Z")
    q = bodies[0]["query"]["bool"]
    assert q["must_not"] == [{"prefix": {"log.logger": {"value": "System.Net.Http."}}}]
    c4xx = bodies[0]["aggs"]["by_ip"]["aggs"]["c4xx"]
    assert c4xx["aggs"]["paths_4xx"] == {"cardinality": {"field": cfg.security_path_field}}


def test_security_window_ohne_exclude_prefixe_kein_must_not():
    cfg = _cfg()
    cfg.security_exclude_logger_prefixes = []
    es = ESClient(cfg)
    bodies = []
    es._search = lambda body, index=None: bodies.append(body) or {}
    es.security_window("2026-09-09T08:54:00Z", "2026-09-09T14:54:00Z")
    assert "must_not" not in bodies[0]["query"]["bool"]


def test_api_scan_ignored_ip_is_quiet_but_others_still_fire():
    # Eigener UI-Sweep gegen Dev (10./11.10.2026) — nur api_scan wird für die IP ausgesetzt.
    cfg = _cfg()
    cfg.security_scan_ignore_ips = ["10.24.12.12"]
    sec = {"total_requests": 2000, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"10.24.12.12": {"total": 9000, "c4xx": 82, "auth_fail": 0, "distinct_paths": 15},
                     "5.6.7.8": {"total": 200, "c4xx": 120, "auth_fail": 0, "distinct_paths": 80}}}
    sigs = security.evaluate_security(sec, cfg)
    assert [s.kind for s in sigs] == ["api_scan"]
    assert "5.6.7.8" in sigs[0].detail


def test_api_scan_ignored_ip_still_reports_auth_bruteforce():
    cfg = _cfg()
    cfg.security_scan_ignore_ips = ["10.24.12.12"]
    sec = {"total_requests": 500, "suspicious": {"count": 0, "paths": {}, "ips": {}},
           "by_ip": {"10.24.12.12": {"total": 60, "c4xx": 60, "auth_fail": 55, "distinct_paths": 20}}}
    assert [s.kind for s in security.evaluate_security(sec, cfg)] == ["auth_bruteforce"]


def test_scan_ignore_ips_from_yaml_string_is_split():
    cfg = Config().with_overrides({"security_scan_ignore_ips": "10.24.12.12, 10.0.0.1"})
    assert cfg.security_scan_ignore_ips == ["10.24.12.12", "10.0.0.1"]


def test_query_counts_every_scan_but_separates_non_404():
    c = ESClient(_cfg())
    bodies = []
    c._search = lambda body, index=None: bodies.append(body) or {}
    c.security_window("a", "b")
    agg = bodies[0]["aggs"]["suspicious"]
    assert "must" not in agg["filter"]["bool"]          # 2xx auf /.env darf nicht vorab herausfallen
    assert agg["aggs"]["answered"]["filter"] == {
        "bool": {"must_not": [{"term": {"http.response.status_code": 404}}]}}
