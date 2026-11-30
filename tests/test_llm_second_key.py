"""Zweiter Anthropic-Schlüssel (ANTHROPIC_API_KEY_2): Schlüssel 1 ohne Guthaben -> derselbe Aufruf mit
Schlüssel 2, Schlüssel 1 ruht KEY_COOLDOWN_SECONDS. Nur Schlüssel 2 gesetzt -> er ist der einzige."""
import sys
import types
from unittest.mock import patch

import pytest

from watcher import analyzer
from watcher.config import Config, llm_keys

CREDIT = Exception("Error code: 400 - {'error': {'message': 'Your credit balance is too low to access the "
                   "Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.'}}")


class _S:
    kind, detail, severity_hint = "error_spike", "30 Fehler", "medium"


@pytest.fixture(autouse=True)
def _fresh_key_state():
    analyzer._reset_key_state()
    yield
    analyzer._reset_key_state()


def _fake_anthropic(fail: dict, calls: list):
    """anthropic-Attrappe: Schlüssel in `fail` werfen die zugeordnete Ausnahme, sonst ein Tool-Ergebnis."""
    mod = types.ModuleType("anthropic")

    class _Messages:
        def __init__(self, key):
            self.key = key

        def create(self, **_kw):
            calls.append(self.key)
            if self.key in fail:
                raise fail[self.key]
            block = types.SimpleNamespace(type="tool_use", name="report_assessment",
                                          input={"anomalous": True, "severity": "high", "summary": "ok"})
            return types.SimpleNamespace(content=[block], usage=types.SimpleNamespace(input_tokens=1, output_tokens=1))

    class _Client:
        def __init__(self, api_key=None, **_kw):
            self.messages = _Messages(api_key)

    class _Timeout:
        def __init__(self, timeout, *, connect=None):
            self.read, self.connect = timeout, connect

    mod.Anthropic = _Client
    mod.Timeout = _Timeout
    return mod


def _cfg(k1, k2):
    cfg = Config()
    cfg.anthropic_api_key, cfg.anthropic_api_key_2 = k1, k2
    return cfg


def _assess(cfg):
    return analyzer.assess(cfg, {"total": 10}, {"total": 5}, [_S()], use_llm=True)


def test_empty_first_key_falls_back_to_second_and_rests():
    calls = []
    cfg = _cfg("k-eins", "k-zwei")
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({"k-eins": CREDIT}, calls)}):
        assert _assess(cfg)["llm_used"] is True
        assert calls == ["k-eins", "k-zwei"]
        # gleich danach: direkt Schlüssel 2
        assert _assess(cfg)["llm_used"] is True
        assert calls == ["k-eins", "k-zwei", "k-zwei"]
        # nach der Ruhezeit wieder Schlüssel 1 zuerst
        with patch("time.time", return_value=__import__("time").time() + analyzer.KEY_COOLDOWN_SECONDS + 5):
            _assess(cfg)
        assert calls[3] == "k-eins"


def test_only_second_key_is_the_only_one():
    calls = []
    cfg = _cfg(None, "k-zwei")
    assert llm_keys(cfg) == ["k-zwei"]
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({}, calls)}):
        assert analyzer.assess(cfg, {"total": 10}, {"total": 5}, [_S()])["llm_used"] is True   # use_llm aus dem Schlüssel
    assert calls == ["k-zwei"]


def test_both_empty_degrades_to_rules_as_guthaben():
    calls = []
    cfg = _cfg("k-eins", "k-zwei")
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({"k-eins": CREDIT, "k-zwei": CREDIT}, calls)}):
        a = _assess(cfg)
    assert a["llm_used"] is False and a["llm_error_kind"] == "guthaben"
    assert calls == ["k-eins", "k-zwei"]


def test_other_error_does_not_switch_keys():
    calls = []
    cfg = _cfg("k-eins", "k-zwei")
    err = Exception("Error code: 400 - max_tokens: 99999 > 8192, which is the maximum allowed")
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({"k-eins": err}, calls)}):
        a = _assess(cfg)
    assert a["llm_used"] is False
    assert calls == ["k-eins"]


def test_probe_uses_the_second_key_too():
    calls = []
    cfg = _cfg("k-eins", "k-zwei")
    with patch.dict(sys.modules, {"anthropic": _fake_anthropic({"k-eins": CREDIT}, calls)}):
        assert analyzer.probe(cfg) == (True, None, None)
    assert calls == ["k-eins", "k-zwei"]


def test_llm_keys_dedupes_and_ignores_blank():
    assert llm_keys(_cfg("a", "a")) == ["a"]
    assert llm_keys(_cfg("  ", None)) == []
    assert llm_keys(_cfg("a", "b")) == ["a", "b"]
