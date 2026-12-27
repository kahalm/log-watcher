"""Cooldown je Signal statt je Kombination, Scan-Zeilen im Tagesbericht (27.12.2026).

Szenario: aus zwei Scans wurden drei HIGH-Meldungen, weil warn_spike dazukam und wieder wegfiel —
die Signatur ging über die Kombination, jede Änderung war ein neuer Vorfall.
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from watcher import main as m, state
from watcher.config import Config
from watcher.es_client import ESError
from watcher.rules import Signal

NOW = datetime(2026, 12, 27, 9, 0, 0, tzinfo=timezone.utc)
ERR = Signal("error_spike", "medium", "6 Fehler im Fenster (Vorfenster: 0).")
WARN = Signal("warn_spike", "low", "190 Warnungen im Fenster (Vorfenster: 35).")
SCAN = Signal("api_scan", "high", "IP 45.9.1.2: 90 4xx-Antworten über 40 verschiedene Pfade.")


@pytest.fixture
def cfg(tmp_path):
    c = Config()
    c.name, c.state_file = "t", str(tmp_path / "state.json")
    c.dry_run, c.smtp_host, c.anthropic_api_key, c.index_alerts = False, None, None, False
    c.discord_webhook_url, c.alliswell_enabled, c.alliswell_hour = "https://discord.example/webhook", True, 8
    c.cooldown_hours = 12.0
    return c


def _cycle(cfg, signals, minutes=0, delivered=True):
    """Ein Zyklus mit festen Signalen; liefert (Ergebnis, gemeldete Signal-Arten, Schweregrad)."""
    window = {"total": 100, "levels": {}, "error_messages": {}, "per_index": {}}
    sent = []
    copies = [Signal(s.kind, s.severity_hint, s.detail) for s in signals]

    def build(subject, assessment, sigs, *rest):
        sent.append(([s.kind for s in sigs], assessment["severity"]))
        return {}
    with patch("watcher.main.collect_signals", return_value=(window, window, copies)), \
         patch("watcher.main.discord_notify.build_alert_payload", side_effect=build), \
         patch("watcher.main.discord_notify.post", side_effect=None if delivered else OSError("502")):
        result = m.run_cycle(cfg, None, NOW + timedelta(minutes=minutes))["result"]
    return result, *(sent[0] if sent else ([], None))


def test_signal_joining_or_leaving_is_no_new_incident(cfg):
    assert _cycle(cfg, [SCAN, WARN])[:2] == ("alerted", ["api_scan", "warn_spike"])
    assert _cycle(cfg, [SCAN], 10)[0] == "suppressed"           # warn_spike fällt weg
    assert _cycle(cfg, [WARN], 20)[0] == "suppressed"
    assert _cycle(cfg, [SCAN, WARN], 30)[0] == "suppressed"


def test_only_the_new_signal_is_reported_with_its_own_severity(cfg):
    assert _cycle(cfg, [SCAN]) == ("alerted", ["api_scan"], "high")
    # Der schon gemeldete Scan darf die neue, kleine Auffälligkeit nicht wieder zu HIGH machen.
    result, kinds, severity = _cycle(cfg, [SCAN, ERR], 10)
    assert (result, kinds) == ("alerted", ["error_spike"]) and severity != "high"


def test_second_attacker_still_alerts(cfg):
    _cycle(cfg, [SCAN])
    other = Signal("api_scan", "high", SCAN.detail.replace("45.9.1.2", "45.9.1.3"))
    assert _cycle(cfg, [SCAN, other], 10)[:2] == ("alerted", ["api_scan"])


def test_alerts_again_after_cooldown(cfg):
    _cycle(cfg, [SCAN])
    assert _cycle(cfg, [SCAN], 12 * 60 + 1)[0] == "alerted"


def test_undelivered_sets_no_cooldown(cfg):
    assert _cycle(cfg, [SCAN, ERR], delivered=False)[0] == "undelivered"
    assert _cycle(cfg, [SCAN, ERR], 10)[:2] == ("alerted", ["api_scan", "error_spike"])


class _ScanES:
    def __init__(self, count=5, answered=0, error=None):
        self.susp = {"count": count, "ip_count": 5, "answered": {"count": answered}}
        self.error, self.calls = error, 0

    def security_window(self, start, end):
        self.calls += 1
        if self.error:
            raise self.error
        return {"suspicious": self.susp}


def _daily(cfg, es, st, now=NOW, fail=False):
    with patch("watcher.main.discord_notify.post_text", side_effect=OSError("502") if fail else None) as post:
        m._maybe_daily_report(cfg, [(cfg, es)], st, now)
    return [c.args[1] for c in post.call_args_list]


def _ok_state(**target):
    return {"targets": {"t": {"last_ok": NOW.timestamp(), **target}}}


@pytest.fixture(autouse=True)
def _checked(monkeypatch):
    monkeypatch.setattr(m, "_blind_targets", lambda *a: [])


def test_scans_are_part_of_the_all_is_well_message(cfg):
    st, es = _ok_state(), _ScanES()
    (msg,) = _daily(cfg, es, st)
    assert "alles in Ordnung" in msg and "5 Aufruf(e) von 5 IP(s), alle mit 404 beantwortet" in msg
    assert _daily(cfg, es, st, NOW + timedelta(minutes=10)) == [] and es.calls == 1     # einmal am Tag


def test_scans_go_out_alone_when_all_is_well_is_held_back(cfg):
    st = _ok_state(alerts={"x": NOW.timestamp() - 3600})
    (msg,) = _daily(cfg, _ScanES(answered=2), st)
    assert "alles in Ordnung" not in msg and "2 davon NICHT mit 404 beantwortet" in msg


def test_no_scans_no_extra_message(cfg):
    (msg,) = _daily(cfg, _ScanES(count=0), _ok_state())
    assert "Scanner" not in msg
    assert _daily(cfg, _ScanES(count=0), _ok_state(alerts={"x": NOW.timestamp() - 3600})) == []


def test_scan_report_waits_for_hour_and_retries(cfg):
    st, es = _ok_state(alerts={"x": NOW.timestamp() - 3600}), _ScanES()
    assert _daily(cfg, es, st, NOW.replace(hour=7)) == [] and es.calls == 0
    _daily(cfg, _ScanES(error=ESError("weg")), st)
    assert "last_scan_report" not in st                          # ES weg: Tag bleibt offen
    _daily(cfg, es, st, fail=True)
    assert "last_scan_report" not in st                          # Discord weg: ebenso
    assert len(_daily(cfg, es, st)) == 1 and st["last_scan_report"] == "2026-12-27"
    assert state.load_state(cfg.state_file)["last_scan_report"] == "2026-12-27"
