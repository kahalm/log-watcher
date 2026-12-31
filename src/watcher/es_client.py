"""Elasticsearch-Aggregat-Abfragen (ausschließlich lesend, size=0).

Robust gegen Fehlkonfiguration der Feldnamen: schlägt die volle Aggregation mit 400 fehl
(z.B. message_field nicht aggregierbar), wird stufenweise reduziert, statt den
ganzen Zyklus zu verlieren. Andere Fehler (Auth, fehlender Index, Rate-Limit, 5xx,
Verbindung) werden als ESError weitergereicht.
"""
from __future__ import annotations

import base64
import logging

import requests

log = logging.getLogger("log-watcher")


class ESError(Exception):
    def __init__(self, message: str, status: "int | None" = None):
        super().__init__(message)
        self.status = status  # HTTP-Status (4xx/5xx) oder None bei Verbindungsfehler


def _field_fallback_ok(e: "ESError") -> bool:
    """Nur ein 400 (Bad Request: Feld nicht aggregierbar, falscher Typ) ist durch eine reduzierte
    Abfrage heilbar. 401/403 (Auth), 404 (Index fehlt), 429 (Rate-Limit), 5xx und
    Verbindungsfehler sind keine Feldfrage — die fliegen als ESError weiter (S5-002), statt
    als stille Nullen/leere Ergebnisse in die Auswertung zu gehen."""
    return e.status == 400


def _write_error(what: str, e: "requests.RequestException") -> ESError:
    """ESError fuer die schreibenden Aufrufe (Alert-Template/-Dokument) mit HTTP-Status wie in
    ``_search`` (S2-006): ein 403/429 ist so von einem Verbindungsabbruch (status None)
    unterscheidbar. Bei einer Antwort ohne die requests-Meldung samt URL, nur Status + Auszug."""
    if isinstance(e, requests.HTTPError) and e.response is not None:
        status = e.response.status_code
        return ESError(f"{what}: ES HTTP {status}: {e.response.text[:300]}", status=status)
    return ESError(f"{what}: ES nicht erreichbar: {e}", status=None)


class ESClient:
    def __init__(self, cfg):
        self.cfg = cfg
        # Grund, wenn eine Teilprüfung wegen eines Feldfehlers (400) nur ein leeres Ergebnis lieferte; der
        # Aufrufer setzt ihn vor jeder Prüfung zurück (main.collect_signals).
        self.field_error: "str | None" = None

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.cfg.es_api_key:
            h["Authorization"] = f"ApiKey {self.cfg.es_api_key}"
        elif self.cfg.es_user:
            token = base64.b64encode(
                f"{self.cfg.es_user}:{self.cfg.es_pass or ''}".encode()
            ).decode()
            h["Authorization"] = f"Basic {token}"
        return h

    def _search(self, body: dict, index: "str | None" = None) -> dict:
        index = index or ",".join(self.cfg.es_indices)
        url = f"{self.cfg.es_url.rstrip('/')}/{index}/_search"
        try:
            r = requests.post(url, json=body, headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json()
        except requests.HTTPError as e:
            status = e.response.status_code if e.response is not None else None
            detail = (e.response.text[:300] if e.response is not None else str(e))
            raise ESError(f"ES HTTP {status}: {detail}", status=status) from e
        except requests.RequestException as e:
            raise ESError(f"ES nicht erreichbar: {e}", status=None) from e

    def _range(self, start_iso: str, end_iso: str) -> dict:
        return {"range": {self.cfg.timestamp_field: {"gte": start_iso, "lt": end_iso}}}

    def _window_query(self, start_iso: str, end_iso: str) -> dict:
        """Zeitfenster ohne die erwarteten HTTP-Fehler aus `error_ignore_requests`."""
        from .config import parse_ignore_request
        cfg = self.cfg
        rng = self._range(start_iso, end_iso)
        ignored = [p for p in map(parse_ignore_request, getattr(cfg, "error_ignore_requests", None) or []) if p]
        if not ignored:
            return rng
        return {"bool": {"filter": [rng], "must_not": [
            {"bool": {"filter": [{"term": {cfg.security_status_field: status}},
                                 {"prefix": {cfg.security_path_field: {"value": prefix}}}]}}
            for status, prefix in ignored]}}

    def aggregate_window(self, start_iso: str, end_iso: str) -> dict:
        """Aggregate für ein Zeitfenster: {total, levels, error_messages}.

        Fallback-Leiter nur bei 400 (z.B. ungültiges Feld): volle Aggregation ->
        nur Levels -> nur total. Andere Fehler (Verbindung, 401/403/404/429, 5xx) sofort
        weiterreichen; scheitert auch die Gesamtzahl mit 400, ESError statt Null-Fenster.
        """
        cfg = self.cfg
        q = self._window_query(start_iso, end_iso)
        all_err_levels = cfg.error_levels + cfg.warn_levels

        by_index = {"by_index": {"terms": {"field": "_index", "size": 50}}}
        full = {
            "size": 0, "track_total_hits": True, "query": q,
            "aggs": {
                "by_level": {"terms": {"field": cfg.level_field, "size": 30}},
                **by_index,
                "errors": {
                    "filter": {"terms": {cfg.level_field: all_err_levels}},
                    "aggs": {"top_messages": {"terms": {"field": cfg.message_field, "size": 15}}},
                },
            },
        }
        levels_only = {
            "size": 0, "track_total_hits": True, "query": q,
            "aggs": {"by_level": {"terms": {"field": cfg.level_field, "size": 30}}, **by_index},
        }
        total_only = {"size": 0, "track_total_hits": True, "query": q}

        # note = was wegfällt, wenn GENAU DIESE Stufe scheitert. Früher hing der Hinweis an der
        # Folgestufe: die volle Aggregation (message_field als text gemappt -> 400) fiel ohne
        # jedes Log weg, und „ohne Top-Messages" erschien erst, wenn schon die Levels scheiterten.
        for body, note in ((full, "Fallback ohne Top-Messages (Feld nicht aggregierbar?)"),
                           (levels_only, "Fallback nur Gesamtzahl (Level-Aggregation nicht möglich?)"),
                           (total_only, None)):
            try:
                return self._parse(self._search(body))
            except ESError as e:
                if not _field_fallback_ok(e) or note is None:
                    # Kein Feldfehler, oder auch die Gesamtzahl scheitert: ein stilles Null-Fenster
                    # sähe aus wie „keine Logs“ (Wächter blind, ohne es zu merken).
                    raise
                log.warning("Aggregation reduziert (%s): %s", note, e)
        raise AssertionError("unerreichbar")  # pragma: no cover

    def fetch_samples(self, start_iso: str, end_iso: str, size: int, field: str) -> list:
        """Jüngste Fehler-Logzeilen (nur das angegebene Feld) als LLM-Kontext (Feature 14).

        Über die `fields`-Option statt `_source`: so klappen auch verschachtelte ECS-Felder
        (labels.MessageTemplate) und keyword-Unterfelder (messageTemplate.keyword) — per
        `_source` kämen die nie an und die Samples blieben still leer.
        """
        cfg = self.cfg
        body = {
            "size": max(0, size),
            "query": {"bool": {
                "must": [self._window_query(start_iso, end_iso)],
                "filter": [{"terms": {cfg.level_field: cfg.error_levels}}],
            }},
            "sort": [{cfg.timestamp_field: {"order": "desc"}}],
            "_source": False,
            "fields": [field],
        }
        try:
            resp = self._search(body)
        except ESError:
            return []  # Samples sind optional -> nie den Zyklus killen
        out = []
        for h in resp.get("hits", {}).get("hits", []):
            vals = (h.get("fields") or {}).get(field) or []
            val = vals[0] if isinstance(vals, list) and vals else None
            if val:
                out.append(str(val)[:300])
        return out

    def count(self, index: str, query: dict) -> int:
        """_count gegen ein (ggf. nicht existierendes) Index-Pattern.

        0 nur bei 404 (Index/Pattern existiert nicht) oder wirklich leerem Ergebnis.
        Verbindungs-/HTTP-Fehler werden als ESError geworfen: ein stilles 0 liest die
        Heartbeat-Prüfung als „kein Lebenszeichen" und meldet bei einem einzigen
        ES-Timeout ALLE Dienste gleichzeitig als tot.
        """
        url = f"{self.cfg.es_url.rstrip('/')}/{index}/_count"
        try:
            r = requests.post(url, json={"query": query}, headers=self._headers(), timeout=15)
            if r.status_code == 404:
                return 0
            r.raise_for_status()
            return int(r.json().get("count", 0))
        except requests.HTTPError as e:
            status = e.response.status_code if e.response is not None else None
            raise ESError(f"ES _count HTTP {status} für '{index}'", status=status) from e
        except requests.RequestException as e:
            raise ESError(f"ES _count nicht erreichbar: {e}", status=None) from e
        except ValueError as e:
            raise ESError(f"ES _count: unlesbare Antwort: {e}") from e

    def per_index_counts(self, start_iso: str, end_iso: str) -> dict:
        """Nur Doc-Counts je Index für ein Fenster (leichtgewichtig, für die Index-Stille-Prüfung).

        {index_name: count}. Bei 400 (z.B. Feld nicht aggregierbar) leeres Dict;
        alle anderen Fehler werden weitergereicht.
        """
        body = {
            "size": 0, "track_total_hits": False,
            "query": self._range(start_iso, end_iso),
            "aggs": {"by_index": {"terms": {"field": "_index", "size": 50}}},
        }
        try:
            resp = self._search(body)
        except ESError as e:
            if not _field_fallback_ok(e):
                raise
            log.warning("per_index_counts reduziert (Feld nicht aggregierbar?): %s", e)
            self.field_error = f"ES HTTP {e.status}"
            return {}
        buckets = resp.get("aggregations", {}).get("by_index", {}).get("buckets", [])
        return {b["key"]: b["doc_count"] for b in buckets}

    def security_window(self, start_iso: str, end_iso: str) -> dict:
        """Aggregiert HTTP-Zugriffslogs des Fensters für die Security-Heuristik.

        Scope: Dokumente mit vorhandenem Statuscode-Feld (= Zugriffslogs, vgl. `request`-Tag).
        Liefert {total_requests, suspicious:{count,ip_count,answered:{count,paths,ips,statuses}},
        by_ip:{ip:{total,c4xx,auth_fail,distinct_paths}}}; `answered` = nicht mit 404 beantwortet. Bei 400 (Feld nicht aggregierbar) leeres Ergebnis statt Zyklus-Abbruch;
        alle anderen Fehler werden weitergereicht.
        """
        from .security import DEFAULT_PATH_TOKENS
        cfg = self.cfg
        status_f, path_f, ip_f = cfg.security_status_field, cfg.security_path_field, cfg.security_ip_field
        tokens = cfg.security_path_tokens or DEFAULT_PATH_TOKENS

        suspicious_should = [
            {"wildcard": {path_f: {"value": f"*{t}*", "case_insensitive": True}}} for t in tokens
        ]
        # Abgelehnte Auth-Antworten zusätzlich auf die Auth-Endpunkte einschränken: 401 auf
        # normalen API-Pfaden ist meist nur ein abgelaufenes Token eines legitimen Clients.
        auth_scoped = {"terms": {status_f: [401, 403]}}
        if getattr(cfg, "security_auth_path_prefix", ""):
            auth_scoped = {"bool": {"must": [
                auth_scoped,
                {"prefix": {path_f: {"value": cfg.security_auth_path_prefix, "case_insensitive": True}}},
            ]}}
        aggs = {
            "by_ip": {
                "terms": {"field": ip_f, "size": max(1, cfg.security_top_ips)},
                "aggs": {
                    # Pfad-Kardinalität zusätzlich auf die 4xx gescoped: „viele Pfade" muss
                    # „viele FEHLGESCHLAGENE Pfade" heißen. Die ungescopte Zählung rechnete
                    # alle Requests der IP mit — ein legitimer Client, der 27 Endpunkte
                    # bedient und auf EINEM davon 4xx sammelt, sah wie ein Scanner aus.
                    "c4xx": {"filter": {"range": {status_f: {"gte": 400, "lt": 500}}},
                             "aggs": {"paths_4xx": {"cardinality": {"field": path_f}}}},
                    "auth_fail": {"filter": {"terms": {status_f: [401, 403]}}},
                    "auth_fail_scoped": {"filter": auth_scoped},
                    "distinct_paths": {"cardinality": {"field": path_f}},
                },
            },
        }
        if suspicious_should:
            # Alle Aufrufe auf Scanner-Pfade zählen, die NICHT mit 404 beantworteten getrennt: 404 heißt,
            # der Scanner bekam nichts (nur Tagesbericht). Jede andere Antwort ist ein Alarm.
            aggs["suspicious"] = {
                "filter": {"bool": {"should": suspicious_should, "minimum_should_match": 1}},
                "aggs": {
                    "ip_count": {"cardinality": {"field": ip_f}},
                    "answered": {
                        "filter": {"bool": {"must_not": [{"term": {status_f: 404}}]}},
                        "aggs": {
                            "paths": {"terms": {"field": path_f, "size": 10}},
                            "ips": {"terms": {"field": ip_f, "size": 10}},
                            "statuses": {"terms": {"field": status_f, "size": 10}},
                        },
                    },
                },
            }
        query = {"bool": {"filter": [self._range(start_iso, end_iso), {"exists": {"field": status_f}}]}}
        # Ausgehende HttpClient-Logs der App selbst (System.Net.Http.*) komplett aus dem
        # Scope: sie tragen den Statuscode des UPSTREAMS und erben IP + url.path des
        # umgebenden Requests — 372 tote Upstream-URLs eines einzelnen Admin-Requests
        # zählten so als „744 4xx" des Aufrufers (Fehlalarm api_scan, 09.09.2026).
        # Unmapptes Logger-Feld ist harmlos: prefix matcht dann nichts, must_not = no-op.
        prefixes = [p for p in (getattr(cfg, "security_exclude_logger_prefixes", None) or []) if p]
        if prefixes:
            logger_f = getattr(cfg, "security_logger_field", "log.logger")
            query["bool"]["must_not"] = [{"prefix": {logger_f: {"value": p}}} for p in prefixes]
        body = {
            "size": 0, "track_total_hits": True,
            "query": query,
            "aggs": aggs,
        }
        try:
            resp = self._search(body)
        except ESError as e:
            if not _field_fallback_ok(e):
                raise
            log.warning("security_window reduziert (Feld nicht aggregierbar?): %s", e)
            self.field_error = f"ES HTTP {e.status}"
            return {"total_requests": 0, "suspicious": self._parse_suspicious({}), "by_ip": {}}
        return self._parse_security(resp)

    @staticmethod
    def _parse_suspicious(agg: dict) -> dict:
        answered = agg.get("answered", {})

        def buckets(name: str) -> dict:
            return {str(b["key"]): b["doc_count"] for b in answered.get(name, {}).get("buckets", [])}

        return {
            "count": int(agg.get("doc_count", 0)),
            "ip_count": int(agg.get("ip_count", {}).get("value", 0)),
            "answered": {"count": int(answered.get("doc_count", 0)), "paths": buckets("paths"),
                         "ips": buckets("ips"), "statuses": buckets("statuses")},
        }

    @staticmethod
    def _parse_security(resp: dict) -> dict:
        aggs = resp.get("aggregations", {})
        total = resp.get("hits", {}).get("total", {})
        total_count = total.get("value", 0) if isinstance(total, dict) else (total or 0)
        suspicious = ESClient._parse_suspicious(aggs.get("suspicious", {}))
        by_ip = {}
        for b in aggs.get("by_ip", {}).get("buckets", []):
            auth_fail = int(b.get("auth_fail", {}).get("doc_count", 0))
            c4xx_agg = b.get("c4xx", {})
            entry = {
                "total": b.get("doc_count", 0),
                "c4xx": int(c4xx_agg.get("doc_count", 0)),
                "auth_fail": auth_fail,
                "distinct_paths": int(b.get("distinct_paths", {}).get("value", 0)),
            }
            # Nur setzen, wenn die Aggregation wirklich da war — fehlt der Schlüssel, fällt
            # security.py bewusst auf den ungescopten Zähler zurück (kein stilles 0).
            if "auth_fail_scoped" in b:
                entry["auth_fail_scoped"] = int(b["auth_fail_scoped"].get("doc_count", 0))
            if "paths_4xx" in c4xx_agg:
                entry["distinct_paths_4xx"] = int(c4xx_agg["paths_4xx"].get("value", 0))
            by_ip[str(b["key"])] = entry
        return {"total_requests": total_count, "suspicious": suspicious, "by_ip": by_ip}

    def linux_window(self, start_iso: str, end_iso: str, baseline_start_iso: str) -> dict:
        """Aggregiert die Linux-System-Logs (Filebeat/journald, ``linux_indices``)
        für die Linux-Heuristik.

        Liefert {hosts: {host: {total, ssh_fail, oom, disk, unit_fail}},
        baseline_hosts: {host: total_docs_im_vorfenster}}. Bei 400 (Feld nicht
        aggregierbar) leeres Ergebnis statt Zyklus-Abbruch; alle anderen Fehler (auch 404
        für einen fehlenden Index) werden weitergereicht.
        """
        from .linux import (SSH_FAIL_PHRASES, OOM_PHRASES, DISK_PHRASES,
                            DISK_KERNEL_ONLY_PHRASES, DISK_BENIGN_PHRASES,
                            UNIT_FAIL_PHRASES)
        cfg = self.cfg
        index = ",".join(cfg.linux_indices)
        host_f = cfg.linux_host_field
        msg_f = cfg.linux_message_field

        def phrase_clauses(phrases):
            return [{"match_phrase": {msg_f: p}} for p in phrases]

        def phrase_filter(phrases):
            return {"filter": {"bool": {
                "should": phrase_clauses(phrases),
                "minimum_should_match": 1,
            }}}

        # Disk-Zaehler: eindeutige Muster aus jeder Quelle; mehrdeutige (z.B. "I/O error")
        # nur vom Kernel; gutartige Signaturen (PBS-File-Restore-Treiberproben) raus.
        # Fehlt linux_kernel_ident_field in den Docs (anderer Shipper), matcht die
        # Kernel-Klausel schlicht nicht — die eindeutigen Muster tragen dann allein.
        disk_filter = {"filter": {"bool": {
            "should": phrase_clauses(DISK_PHRASES) + [
                {"bool": {
                    "must": [{"match_phrase": {msg_f: p}}],
                    "filter": [{"term": {cfg.linux_kernel_ident_field: "kernel"}}],
                }} for p in DISK_KERNEL_ONLY_PHRASES
            ],
            "minimum_should_match": 1,
            "must_not": phrase_clauses(DISK_BENIGN_PHRASES),
        }}}

        body = {
            "size": 0, "track_total_hits": False,
            "query": self._range(start_iso, end_iso),
            "aggs": {"by_host": {
                "terms": {"field": host_f, "size": max(1, cfg.linux_top_hosts)},
                "aggs": {
                    "ssh_fail": phrase_filter(SSH_FAIL_PHRASES),
                    "oom": phrase_filter(OOM_PHRASES),
                    "disk": disk_filter,
                    "unit_fail": phrase_filter(UNIT_FAIL_PHRASES),
                },
            }},
        }
        baseline_body = {
            "size": 0, "track_total_hits": False,
            "query": self._range(baseline_start_iso, start_iso),
            "aggs": {"by_host": {"terms": {"field": host_f, "size": max(1, cfg.linux_top_hosts)}}},
        }
        try:
            resp = self._search(body, index=index)
            base = self._search(baseline_body, index=index)
        except ESError as e:
            if not _field_fallback_ok(e):
                raise
            log.warning("linux_window reduziert (Index/Feld fehlt?): %s", e)
            self.field_error = f"ES HTTP {e.status}"
            return {"hosts": {}, "baseline_hosts": {}}
        return self._parse_linux(resp, base)

    @staticmethod
    def _parse_linux(resp: dict, base: dict) -> dict:
        hosts = {}
        for b in resp.get("aggregations", {}).get("by_host", {}).get("buckets", []):
            hosts[str(b["key"])] = {
                "total": b.get("doc_count", 0),
                "ssh_fail": int(b.get("ssh_fail", {}).get("doc_count", 0)),
                "oom": int(b.get("oom", {}).get("doc_count", 0)),
                "disk": int(b.get("disk", {}).get("doc_count", 0)),
                "unit_fail": int(b.get("unit_fail", {}).get("doc_count", 0)),
            }
        baseline_hosts = {
            str(b["key"]): b.get("doc_count", 0)
            for b in base.get("aggregations", {}).get("by_host", {}).get("buckets", [])
        }
        return {"hosts": hosts, "baseline_hosts": baseline_hosts}

    def ensure_alert_template(self, prefix: str) -> None:
        """Index-Template für die Alert-Indizes: replicas=0 (Single-Node bleibt green)."""
        name = f"{prefix}-template"
        body = {"index_patterns": [f"{prefix}-*"], "template": {"settings": {"number_of_replicas": 0}}}
        url = f"{self.cfg.es_url.rstrip('/')}/_index_template/{name}"
        try:
            r = requests.put(url, json=body, headers=self._headers(), timeout=30)
            r.raise_for_status()
        except requests.RequestException as e:
            raise _write_error("Alert-Index-Template fehlgeschlagen", e) from e

    def index_alert(self, doc: dict, index: str) -> None:
        """Schreibt ein Alert-Dokument (für die Kibana-Historie)."""
        url = f"{self.cfg.es_url.rstrip('/')}/{index}/_doc"
        try:
            r = requests.post(url, json=doc, headers=self._headers(), timeout=30)
            r.raise_for_status()
        except requests.RequestException as e:
            raise _write_error("Alert-Indizierung fehlgeschlagen", e) from e

    @staticmethod
    def _parse(resp: dict) -> dict:
        aggs = resp.get("aggregations", {})
        total = resp.get("hits", {}).get("total", {})
        total_count = total.get("value", 0) if isinstance(total, dict) else (total or 0)
        levels = {
            b["key"]: b["doc_count"]
            for b in aggs.get("by_level", {}).get("buckets", [])
        }
        err_msgs = {
            str(b["key"]): b["doc_count"]
            for b in aggs.get("errors", {}).get("top_messages", {}).get("buckets", [])
        }
        per_index = {
            str(b["key"]): b["doc_count"]
            for b in aggs.get("by_index", {}).get("buckets", [])
        }
        return {"total": total_count, "levels": levels, "error_messages": err_msgs, "per_index": per_index}
