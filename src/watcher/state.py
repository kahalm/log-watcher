"""Persistenter State (atomar; Schreibfehler werden geloggt und gezählt, halten aber nicht an):

- pro Target: Cooldown-Alerts, First-seen-Fingerprints, Verdict-Cache
- global: LLM-Tagesbudget, Digest-Marker
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile

from .metrics import METRICS

log = logging.getLogger("log-watcher")

# Freistehende Zahlen (Zähler, Schwellen, Minuten) in den Signal-Details. Die Lookarounds
# schützen Zahlen, die Teil eines Namens sind: Host "vm2"/"vm-01", Index "logs-2", IP
# "45.9.1.2" und IPv6 "2001:db8::42" (deshalb auch ':' in den Lookarounds — ohne das kollabieren
# zwei verschiedene IPv6-Angreifer auf dieselbe Signatur) — sonst bekämen zwei verschiedene
# Hosts/Indizes/Angreifer dieselbe Signatur und
# würden einander wegdedupen (12h-Cooldown + gecachtes Verdict). Ein blosses \b reicht dafür
# NICHT: '-' und '.' sind Nicht-Wortzeichen, "logs-2" würde damit zu "logs-<n>".
_VOLATILE_NUM = re.compile(r"(?<![\w.:-])\d+(?![\w.:-])")

_SEEN_RETENTION = 180 * 86400
_VERDICT_RETENTION = 7 * 86400
_ALERT_RETENTION = 30 * 86400


def signature(signals) -> str:
    """Stabile Signatur über Art + NORMALISIERTES Detail der Signale.

    Die Details tragen die Zähler des Fensters ("30 Fehler … Vorfenster: 4"). Roh gehasht
    ergäbe ein anhaltender Vorfall pro Zyklus eine neue Signatur — Cooldown und
    Verdict-Cache liefen ins Leere (jedes Mal neuer LLM-Call + neuer Alert). Nur die
    Zähler werden ersetzt, NICHT (wie bei fingerprint()) auch Namen in Anführungszeichen:
    'rookhub-api' und 'schach-bot' müssen unterscheidbare Signaturen behalten. Die
    Roh-Details in Mail/Discord bleiben unverändert.
    """
    parts = sorted(f"{s.kind}:{_VOLATILE_NUM.sub('<n>', str(s.detail))}" for s in signals)
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError, OSError):
        return {}


# Pfade, deren letzter Schreibversuch scheiterte. Die ERROR-Zeile kommt einmal je Ausfall (der
# Heartbeat schreibt alle 60 s), die Metrik state_write_errors_total zählt jeden Fehlschlag.
_write_failing: set = set()

_WRITE_CONSEQUENCE = {
    "STATE_FILE": "Cooldown, Verdict-Cache, LLM-Tagesbudget und Tagesmarker gehen verloren",
    "HEARTBEAT_FILE": "der Docker-Healthcheck meldet unhealthy",
}


def atomic_write(path: str, text: str, what: str) -> bool:
    """Schreibt `text` atomar (tmp + replace). True = geschrieben.

    Ein OSError (Rechte, volle Platte, nur lesbar eingehängt) hält den Wächter nicht an, bleibt
    aber nicht mehr stumm: einmal ERROR je Ausfall, Zähler state_write_errors_total, und die
    angefangene .tmp-Datei wird weggeräumt (sonst eine weitere je Heartbeat).
    """
    d = os.path.dirname(path) or "."
    tmp = None
    try:
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError as e:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        METRICS.inc("state_write_errors_total")
        if path not in _write_failing:
            _write_failing.add(path)
            log.error("%s %s nicht schreibbar (%s: %s) — %s. Rechte und freien Platz prüfen.",
                      what, path, type(e).__name__, e, _WRITE_CONSEQUENCE.get(what, "Zustand geht verloren"))
        return False
    if path in _write_failing:
        _write_failing.discard(path)
        log.info("%s %s wieder schreibbar.", what, path)
    return True


def check_writable(path: str) -> "str | None":
    """Schreibprobe im Verzeichnis von `path` (für den Start). None = ok, sonst der Grund."""
    d = os.path.dirname(path) or "."
    try:
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, suffix=".probe")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("probe")
        finally:
            os.unlink(tmp)
    except OSError as e:
        return f"{type(e).__name__}: {e}"
    return None


def save_state(path: str, state: dict) -> bool:
    return atomic_write(path, json.dumps(state), "STATE_FILE")


def _target(state: dict, name: str) -> dict:
    return state.setdefault("targets", {}).setdefault(name, {})


# --- Cooldown / Dedupe ---
def in_cooldown(state: dict, target: str, sig: str, cooldown_seconds: float, now: float) -> bool:
    last = _target(state, target).get("alerts", {}).get(sig)
    return last is not None and (now - last) < cooldown_seconds


def record_alert(state: dict, target: str, sig: str, now: float) -> dict:
    t = _target(state, target)
    alerts = t.setdefault("alerts", {})
    alerts[sig] = now
    t["alerts"] = {k: v for k, v in alerts.items() if v >= now - _ALERT_RETENTION}
    return state


# --- First-seen-Fingerprints (Feature 9) ---
def known_fingerprints(state: dict, target: str) -> set:
    """Bereits jemals gesehene Fingerprints (für 'wirklich neu, nicht nur seit Vorfenster')."""
    return set(_target(state, target).get("seen", {}).keys())


def record_fingerprints(state: dict, target: str, fps, now: float) -> dict:
    """Merkt die aktuellen Fingerprints als gesehen (mit Retention-Aufräumen)."""
    t = _target(state, target)
    seen = t.setdefault("seen", {})
    for fp in fps:
        seen[fp] = now
    t["seen"] = {k: v for k, v in seen.items() if v >= now - _SEEN_RETENTION}
    return state


# --- Verdict-Cache (Feature 12) ---
def get_cached_verdict(state: dict, target: str, sig: str, ttl_seconds: float, now: float):
    v = _target(state, target).get("verdicts", {}).get(sig)
    if v and (now - v.get("ts", 0)) < ttl_seconds:
        return v.get("assessment")
    return None


def put_verdict(state: dict, target: str, sig: str, assessment: dict, now: float) -> dict:
    t = _target(state, target)
    vs = t.setdefault("verdicts", {})
    vs[sig] = {"assessment": assessment, "ts": now}
    t["verdicts"] = {k: val for k, val in vs.items() if val.get("ts", 0) >= now - _VERDICT_RETENTION}
    return state


# --- LLM-Ausfall (Guthaben leer, Schluessel abgelehnt, ...), global ---
# Ein Ausfall ist NICHT "alles in Ordnung": solange er anhaelt, faellt die Bewertung auf die
# Regeln zurueck und niemand darf aus dem Ausbleiben eines Alarms auf Ruhe schliessen. Deshalb
# wird er im Zustand gemerkt (nicht je Target, sondern global — der Schluessel ist derselbe).
def set_llm_outage(state: dict, kind: str, reason: str, now: float) -> dict:
    """Merkt einen gescheiterten LLM-Aufruf. `since` bleibt die ERSTE Beobachtung."""
    outage = state.get("llm_outage")
    if not isinstance(outage, dict) or "since" not in outage:
        outage = {"since": now}
    outage["kind"] = kind
    outage["reason"] = reason
    outage["last_seen"] = now
    state["llm_outage"] = outage
    return state


def llm_outage(state: dict) -> dict | None:
    """Der laufende Ausfall, oder None."""
    outage = state.get("llm_outage")
    return outage if isinstance(outage, dict) else None


def llm_outage_needs_notice(state: dict, now: float, every_seconds: float) -> bool:
    """True, wenn ueber den laufenden Ausfall (wieder) zu warnen ist."""
    outage = llm_outage(state)
    if outage is None:
        return False
    last = outage.get("notified_at")
    return not isinstance(last, (int, float)) or (now - last) >= every_seconds


def record_llm_outage_notice(state: dict, now: float) -> dict:
    outage = llm_outage(state)
    if outage is not None:
        outage["notified_at"] = now
    return state


def clear_llm_outage(state: dict) -> dict | None:
    """Beendet den Ausfall und gibt den beendeten Eintrag zurueck (fuer die Entwarnung)."""
    return state.pop("llm_outage", None)


# --- Zyklus-Erfolg je Target (ES weg, Zyklus scheitert) ---
# Ein gescheiterter Zyklus ist NICHT „keine Auffälligkeit": der Wächter hat nicht nachgesehen.
# Deshalb merkt sich der Zustand je Target den letzten erfolgreichen Zyklus und einen laufenden
# Ausfall — die All-is-well-Meldung darf nur kommen, wenn wirklich geprüft wurde.
def record_cycle_ok(state: dict, target: str, now: float) -> "dict | None":
    """Merkt einen erfolgreichen Zyklus; beendet einen laufenden Ausfall und gibt ihn zurück."""
    t = _target(state, target)
    t["last_ok"] = now
    ended = t.pop("outage", None)
    return ended if isinstance(ended, dict) else None


def record_cycle_failure(state: dict, target: str, reason: str, now: float) -> dict:
    """Merkt einen gescheiterten Zyklus. `since` bleibt die ERSTE Beobachtung, `cycles` zählt mit."""
    t = _target(state, target)
    outage = t.get("outage")
    if not isinstance(outage, dict) or "since" not in outage:
        outage = {"since": now, "cycles": 0}
    outage["reason"] = reason
    outage["last_seen"] = now
    outage["cycles"] = int(outage.get("cycles", 0) or 0) + 1
    t["outage"] = outage
    return state


def cycle_outage(state: dict, target: str) -> "dict | None":
    """Der laufende Zyklus-Ausfall eines Targets, oder None."""
    outage = state.get("targets", {}).get(target, {}).get("outage")
    return outage if isinstance(outage, dict) else None


def last_cycle_ok(state: dict, target: str) -> "float | None":
    """Zeitpunkt des letzten erfolgreichen Zyklus eines Targets, oder None."""
    v = state.get("targets", {}).get(target, {}).get("last_ok")
    return v if isinstance(v, (int, float)) else None


# --- Teilprüfungen je Target (Security, Linux, Heartbeat, Index-Stille) ---
def record_check_results(state: dict, target: str, failed: dict, now: float) -> dict:
    """Merkt die im Zyklus ausgefallenen Teilprüfungen ({Prüfung: Grund}); was wieder läuft, fällt heraus."""
    t = _target(state, target)
    old = check_outages(state, target)
    outages = {}
    for check, reason in failed.items():
        prev = old.get(check) or {"since": now, "cycles": 0}
        outages[check] = {**prev, "reason": reason, "cycles": prev["cycles"] + 1}
    t.pop("check_outages", None)
    if outages:
        t["check_outages"] = outages
    return state


def check_outages(state: dict, target: str) -> dict:
    """Die gerade ausgefallenen Teilprüfungen eines Targets: {Prüfung: {since, reason, cycles}}."""
    outages = state.get("targets", {}).get(target, {}).get("check_outages")
    return outages if isinstance(outages, dict) else {}


# --- Einzelne Anthropic-Schlüssel (nur Nummer und Fehlerart, nie der Schlüssel) ---
def record_key_results(state: dict, results: dict, now: float) -> dict:
    """results: {Nummer: None (geht) | Fehlerart}. Schlüssel ohne Ergebnis behalten ihren Stand."""
    outages = key_outages(state)
    for number, kind in results.items():
        if kind is None:
            outages.pop(str(number), None)
        else:
            outages[str(number)] = {"since": outages.get(str(number), {}).get("since", now), "kind": kind}
    state.pop("llm_key_outages", None)
    if outages:
        state["llm_key_outages"] = outages
    return state


def key_outages(state: dict) -> dict:
    """Ausgefallene Schlüssel: {Nummer als Text: {since, kind}}."""
    outages = state.get("llm_key_outages")
    return dict(outages) if isinstance(outages, dict) else {}


# --- LLM-Tagesbudget (Feature 11), global ---
def llm_calls_remaining(state: dict, day: str, max_calls: int) -> int:
    b = state.get("llm_budget", {})
    used = b.get("calls", 0) if b.get("day") == day else 0
    return max(0, max_calls - used)


def record_llm_call(state: dict, day: str, tokens: int = 0) -> dict:
    b = state.get("llm_budget", {})
    if b.get("day") != day:
        b = {"day": day, "calls": 0, "tokens": 0}
    b["calls"] += 1
    b["tokens"] += int(tokens or 0)
    state["llm_budget"] = b
    return state
