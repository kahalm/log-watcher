"""Lücken im Tagesbericht: ausgefallene Teilprüfungen und ein ausgefallener Anthropic-Schlüssel.

Eine Teilprüfung (Security, Linux, Heartbeat, Index-Stille), die nicht läuft, ist keine Entwarnung: „alles in
Ordnung“ bleibt aus, und einmal am Tag nennt eine Meldung die Lücken. Dasselbe gilt für Schlüssel 1, solange
Schlüssel 2 einspringt — die Bewertung läuft dann, aber ohne Reserve.
"""
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from test_llm_second_key import CREDIT, _fake_anthropic
from watcher import analyzer, main, state
from watcher.config import Config
from watcher.es_client import ESClient, ESError

K1, K2 = "sk-ant-geheim-eins", "sk-ant-geheim-zwei"


@pytest.fixture(autouse=True)
def _fresh_key_state():
    analyzer._reset_key_state()
    yield
    analyzer._reset_key_state()


def _now(hour=8, minute=0, day=29):
    return datetime(2026, 9, day, hour, minute, tzinfo=timezone.utc)


def _cfg(tmp_path, name="rookhub-prod", **kw):
    cfg = Config()
    cfg.name, cfg.es_url = name, "http://10.24.13.6:9200"
    cfg.discord_webhook_url, cfg.smtp_host = "https://discord.example/webhook", None
    cfg.state_file = str(tmp_path / "state.json")
    cfg.dry_run, cfg.digest_enabled, cfg.index_alerts = False, False, False
    cfg.alliswell_enabled, cfg.alliswell_hour = True, 8
    cfg.anthropic_api_key = cfg.anthropic_api_key_2 = None
    cfg.index_silent_window_hours = 0
    cfg.heartbeat_max_staleness_minutes = 0
    cfg.security_check = False
    cfg.linux_check, cfg.linux_indices = True, ["filebeat-*"]
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


class _ES:
    """Hauptabfrage geht, die Linux-Abfrage scheitert mit `error` (None = geht)."""
    def __init__(self, error=None):
        self.error = error

    def aggregate_window(self, a, b):
        return {"total": 100, "levels": {"Information": 100}, "error_messages": {}, "per_index": {}}

    def linux_window(self, *_a):
        if self.error:
            raise self.error
        return {"hosts": {}, "baseline_hosts": {}}


def _cycle(clients, now):
    """Ein Durchlauf wie in main(); liefert die Discord-Texte."""
    glob, targets = clients[0][0], [c for c, _ in clients]
    with patch("watcher.main.discord_notify.post_text") as post:
        results = main._run_cycles(clients, now)
        st = state.load_state(glob.state_file)
        main._record_cycle_results(glob, st, results, now)
        main._maybe_llm_outage_warning(glob, st, now)
        main._maybe_cycle_outage_warning(glob, targets, st, now)
        main._maybe_gap_report(glob, targets, st, now)
        main._maybe_alliswell(glob, targets, st, now)
    return [c.args[1] for c in post.call_args_list]


def test_failed_check_replaces_all_is_well_by_one_report_a_day(tmp_path):
    clients = [(_cfg(tmp_path), _ES(ESError("HTTP 403 http://10.24.13.6:9200/filebeat", status=403)))]
    assert _cycle(clients, _now(7, 45)) == []          # erster Fehlschlag, vor der Berichtszeit
    texts = [t for m in (0, 15, 30, 45) for t in _cycle(clients, _now(8, m))]

    assert len(texts) == 1
    assert "Linux" in texts[0] and "rookhub-prod" in texts[0] and "ES HTTP 403" in texts[0]
    assert "alles in Ordnung" not in texts[0] and "10.24.13.6" not in texts[0]

    assert len(_cycle(clients, _now(8, 0, day=30))) == 1   # am nächsten Tag wieder einer

    # Prüfung läuft wieder → die Entwarnung kommt noch am selben Tag
    texts = _cycle([(clients[0][0], _ES())], _now(9, 0, day=30))
    assert len(texts) == 1 and "alles in Ordnung" in texts[0]


def test_single_hiccup_only_delays_all_is_well(tmp_path):
    cfg = _cfg(tmp_path)
    assert _cycle([(cfg, _ES(ESError("weg", status=503)))], _now(8, 0)) == []
    texts = _cycle([(cfg, _ES())], _now(8, 15))
    assert len(texts) == 1 and "alles in Ordnung" in texts[0]


def test_report_is_repeated_until_delivered(tmp_path):
    cfg = _cfg(tmp_path)
    st = {}
    for m in (0, 15):
        state.record_check_results(st, cfg.name, {"linux": "ES HTTP 403"}, _now(7, m).timestamp())
    with patch("watcher.main.discord_notify.post_text", side_effect=OSError("502")):
        main._maybe_gap_report(cfg, [cfg], st, _now(8))
    with patch("watcher.main.discord_notify.post_text") as post:
        main._maybe_gap_report(cfg, [cfg], st, _now(8, 15))
        main._maybe_gap_report(cfg, [cfg], st, _now(8, 30))
    assert post.call_count == 1


def test_field_error_400_counts_as_failed_check(tmp_path):
    """400 liefert ein leeres Ergebnis statt eines Fehlers — geprüft wurde trotzdem nicht."""
    cfg = _cfg(tmp_path, security_check=True, index_silent_window_hours=6, ingestion_drop_check=True)
    es = ESClient(cfg)

    def search(body, index=None):
        if index or "by_ip" in body.get("aggs", {}) or not body.get("track_total_hits"):
            raise ESError("illegal_argument", status=400)
        return {"hits": {"total": {"value": 10}}, "aggregations": {}}

    es._search = search
    failed: dict = {}
    main.collect_signals(cfg, es, _now(), failed=failed)
    assert failed == {"index_silence": "ES HTTP 400", "security": "ES HTTP 400", "linux": "ES HTTP 400"}

    es._search = lambda body, index=None: {"hits": {"total": {"value": 10}}, "aggregations": {}}
    failed = {}
    main.collect_signals(cfg, es, _now(), failed=failed)
    assert failed == {}


def _bewerten(cfg):
    signal = type("S", (), {"kind": "error_spike", "detail": "x", "severity_hint": "medium"})()
    return analyzer.assess(cfg, {"total": 1}, {"total": 1}, [signal], use_llm=True)


def test_dead_first_key_is_reported_once_a_day_without_its_value(tmp_path):
    calls = []
    cfg = _cfg(tmp_path, linux_check=False, anthropic_api_key=K1, anthropic_api_key_2=K2)
    clients = [(cfg, _ES())]
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({K1: CREDIT}, calls)}):
        assert _bewerten(cfg)["llm_used"] is True
        texts = [t for m in (0, 15, 30) for t in _cycle(clients, _now(8, m))]

    berichte = [t for t in texts if "ANTHROPIC_API_KEY" in t]
    assert len(berichte) == 1 and "Guthaben" in berichte[0]
    assert sum("alles in Ordnung" in t for t in texts) == 1   # geprüft und bewertet wurde ja
    for geheim in (K1, K2):
        assert not any(geheim in t for t in texts)
        assert geheim not in (tmp_path / "state.json").read_text()


def test_repaired_first_key_is_not_reported(tmp_path):
    calls = []
    cfg = _cfg(tmp_path, linux_check=False, anthropic_api_key=K1, anthropic_api_key_2=K2)
    clients = [(cfg, _ES())]
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({K1: CREDIT}, calls)}):
        _bewerten(cfg)
        assert _cycle(clients, _now(7)) == []
    analyzer._reset_key_state()                       # Neustart mit neuem Schlüssel
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({}, calls)}):
        texts = _cycle(clients, _now(8))
    assert len(texts) == 1 and "alles in Ordnung" in texts[0]
    assert "llm_key_outages" not in state.load_state(cfg.state_file)


def test_both_keys_dead_stays_with_the_outage_warning(tmp_path):
    cfg = _cfg(tmp_path, linux_check=False, anthropic_api_key=K1, anthropic_api_key_2=K2)
    st = {}
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({K1: CREDIT, K2: CREDIT}, [])}):
        a = _bewerten(cfg)
        state.set_llm_outage(st, a["llm_error_kind"], a["llm_error"], _now(7).timestamp())
        with patch("watcher.main.discord_notify.post_text") as post:
            main._maybe_gap_report(cfg, [cfg], st, _now(8))
    post.assert_not_called()


def test_gap_ages_come_from_the_first_failure():
    st = {}
    start = _now(6)
    for h in range(3):
        state.record_check_results(st, "t", {"linux": "ES HTTP 403"}, (start + timedelta(hours=h)).timestamp())
    o = state.check_outages(st, "t")["linux"]
    assert o["since"] == start.timestamp() and o["cycles"] == 3
    state.record_check_results(st, "t", {}, _now(9).timestamp())
    assert state.check_outages(st, "t") == {}
