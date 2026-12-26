"""Der LLM-Aufruf mit dem ECHTEN anthropic-SDK gegen einen Stub auf 127.0.0.1 (nie gegen die Claude-API).

Die übrigen LLM-Tests ersetzen das SDK durch Attrappen und merken deshalb nicht, wenn ein neuer SDK-Major
Anmeldung, API-Version oder Antwort-Strukturen ändert."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from watcher import analyzer
from watcher.config import Config

pytest.importorskip("anthropic")

VERDICT = {"anomalous": True, "severity": "high", "summary": "Fehlerhäufung"}
OK = (200, {"id": "msg_1", "type": "message", "role": "assistant", "model": "stub", "stop_reason": "tool_use",
            "stop_sequence": None, "usage": {"input_tokens": 11, "output_tokens": 7},
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "report_assessment", "input": VERDICT}]})


def _error(status, kind, message):
    return status, {"type": "error", "error": {"type": kind, "message": message}}


CREDIT = _error(400, "invalid_request_error", "Your credit balance is too low to access the Anthropic API.")
DENIED = _error(401, "authentication_error", "invalid API key")


class _S:
    kind, detail, severity_hint = "error_spike", "30 Fehler", "medium"


@pytest.fixture
def stub(monkeypatch):
    """(answers, seen): Antwort je Schlüssel und die eingegangenen Anfragen (Pfad, Kopfzeilen, Rumpf)."""
    answers, seen = {}, []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers, body))
            status, payload = answers[self.headers.get("Authorization", "").removeprefix("Bearer ")]
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_a):
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    analyzer._reset_key_state()
    yield answers, seen
    analyzer._reset_key_state()
    server.shutdown()
    server.server_close()
    thread.join()


def _assess(k1="k-eins", k2=None):
    cfg = Config()
    cfg.anthropic_api_key, cfg.anthropic_api_key_2 = k1, k2
    return analyzer.assess(cfg, {"total": 10}, {"total": 5}, [_S()], use_llm=True)


def test_request_and_answer_on_the_wire(stub):
    answers, seen = stub
    answers["k-eins"] = OK
    assert _assess() == {**VERDICT, "llm_used": True, "llm_tokens": 18}
    path, headers, body = seen[0]
    assert path == "/v1/messages"
    # SDK 2.x: Schlüssel als Bearer statt x-api-key, API-Version 2026-10-21
    assert headers["Authorization"] == "Bearer k-eins" and headers["X-Api-Key"] is None
    assert headers["anthropic-version"] == "2026-10-21"
    # diese API-Version lehnt Sampling-Parameter mit 400 ab
    assert not {"temperature", "top_p", "top_k"} & body.keys()
    assert body["tool_choice"] == {"type": "tool", "name": "report_assessment"}


@pytest.mark.parametrize("answer, kind", [(CREDIT, "guthaben"), (DENIED, "schluessel")])
def test_rejected_key_falls_back_to_second(stub, answer, kind):
    answers, seen = stub
    answers.update({"k-eins": answer, "k-zwei": OK})
    assert _assess(k2="k-zwei")["llm_used"] is True
    assert [h["Authorization"] for _, h, _ in seen] == ["Bearer k-eins", "Bearer k-zwei"]
    assert list(analyzer._key_result.values()) == [kind, None]


def test_rejected_only_key_degrades_to_rules(stub):
    answers, _ = stub
    answers["k-eins"] = DENIED
    result = _assess()
    assert result["llm_used"] is False and result["llm_error_kind"] == "schluessel"
