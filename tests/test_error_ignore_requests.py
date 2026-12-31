"""error_ignore_requests: erwartete HTTP-Fehler (Status + Pfad-Präfix) zählen nicht als Fehler."""
from watcher.config import Config, parse_ignore_request
from watcher.es_client import ESClient

EXPECTED = {"bool": {"filter": [{"term": {"http.response.status_code": 503}},
                                {"prefix": {"url.path": {"value": "/api/live-boards/"}}}]}}


def _bodies(cfg):
    c, bodies = ESClient(cfg), []

    def fake(body, index=None):
        bodies.append(body)
        return {"hits": {"total": {"value": 0}, "hits": []}}

    c._search = fake
    c.aggregate_window("a", "b")
    c.fetch_samples("a", "b", 5, "message")
    return bodies


def test_status_and_prefix_are_excluded_from_counts_and_samples():
    agg, samples = _bodies(Config().with_overrides({"error_ignore_requests": ["503 /api/live-boards/"]}))
    assert agg["query"]["bool"]["must_not"] == [EXPECTED]
    assert samples["query"]["bool"]["must"][0]["bool"]["must_not"] == [EXPECTED]


def test_without_entries_query_is_unchanged():
    agg, _ = _bodies(Config())
    assert list(agg["query"]) == ["range"]


def test_malformed_entries_are_config_errors():
    for bad in ("503", "/api/x", "abc /api/x", "503 api/x"):
        assert parse_ignore_request(bad) is None
        cfg = Config().with_overrides({"error_ignore_requests": [bad]})
        assert any("error_ignore_requests" in e for e in cfg.validate())
