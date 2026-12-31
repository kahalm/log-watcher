"""Konfiguration aus Umgebungsvariablen (12-Factor). Alles per ENV überschreibbar."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


def _str(key, default=None):
    v = os.environ.get(key)
    return v if v not in (None, "") else default


def _int(key, default):
    try:
        return int(os.environ[key])
    except (KeyError, ValueError):
        return default


def _float(key, default):
    try:
        return float(os.environ[key])
    except (KeyError, ValueError):
        return default


def _bool(key, default=False):
    v = os.environ.get(key)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _list(key, default):
    raw = os.environ.get(key)
    if raw is None:
        raw = default
    return [x.strip() for x in raw.split(",") if x.strip()]


_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off", "")


def _coerce_scalar(typ: "str | None", v):
    """YAML-Skalar auf den Feldtyp bringen wie die ENV-Leser (_bool/_int/_float) — (ok, wert).

    Vorher wurde roh gesetzt: `dry_run: "false"` ist ein nicht-leerer String, also truthy, und
    schaltete still den Trockenlauf ein (S5-020). Unlesbares → (False, v) = Typfehler, Startabbruch.
    str-Felder bleiben unverändert."""
    if typ == "bool":
        if isinstance(v, bool):
            return True, v
        if isinstance(v, int) and v in (0, 1):
            return True, bool(v)
        if isinstance(v, str):
            t = v.strip().lower()
            if t in _TRUE:
                return True, True
            if t in _FALSE:
                return True, False
        return False, v
    if typ == "int":
        if isinstance(v, bool):
            return False, v
        if isinstance(v, int):
            return True, v
        if isinstance(v, float) and v.is_integer():
            return True, int(v)
        if isinstance(v, str):
            try:
                return True, int(v.strip())
            except ValueError:
                pass
        return False, v
    if typ == "float":
        if isinstance(v, bool):
            return False, v
        if isinstance(v, (int, float)):
            return True, float(v)
        if isinstance(v, str):
            try:
                return True, float(v.strip())
            except ValueError:
                pass
        return False, v
    return True, v


@dataclass
class Config:
    # --- Identität / Baseline ---
    name: str = field(default_factory=lambda: _str("TARGET_NAME", "default"))
    # Baseline-Vergleichsfenster: previous (Vorfenster) | yesterday (-24h) | last_week (-7d)
    baseline_mode: str = field(default_factory=lambda: _str("BASELINE_MODE", "previous"))

    # --- Elasticsearch (nur lesend) ---
    es_url: str = field(default_factory=lambda: _str("ES_URL", "http://elasticsearch:9200"))
    es_indices: list = field(default_factory=lambda: _list("ES_INDICES", "rookhub-logs-*,crawler-logs-*"))
    es_api_key: "str | None" = field(default_factory=lambda: _str("ES_API_KEY"))
    es_user: "str | None" = field(default_factory=lambda: _str("ES_USER"))
    es_pass: "str | None" = field(default_factory=lambda: _str("ES_PASSWORD"))
    timestamp_field: str = field(default_factory=lambda: _str("ES_TIMESTAMP_FIELD", "@timestamp"))
    # Defaults nach dem zentralen ECS-Schema (schema/logging-schema.md). Alter
    # Serilog.Sinks.Elasticsearch-Sink: level.keyword / messageTemplate.keyword.
    level_field: str = field(default_factory=lambda: _str("ES_LEVEL_FIELD", "log.level"))
    message_field: str = field(default_factory=lambda: _str("ES_MESSAGE_FIELD", "labels.MessageTemplate"))
    error_levels: list = field(default_factory=lambda: _list("ES_ERROR_LEVELS", "Error,Fatal"))
    warn_levels: list = field(default_factory=lambda: _list("ES_WARN_LEVELS", "Warning"))
    # Alerts zur Kibana-Historie zurück nach ES schreiben:
    index_alerts: bool = field(default_factory=lambda: _bool("ES_INDEX_ALERTS", True))
    alert_index_prefix: str = field(default_factory=lambda: _str("ES_ALERT_INDEX_PREFIX", "log-watcher-alerts"))
    # Zyklus-Status je Target als ECS-Dokument nach ES (S5-017): Dauer, Signale, Ergebnis, Fehler —
    # in Kibana sichtbar, ob und wie die Zyklen laufen (nicht nur die Alerts). Vorgabe aus.
    cycle_status_enabled: bool = field(default_factory=lambda: _bool("CYCLE_STATUS_ENABLED", False))
    cycle_status_index_prefix: str = field(default_factory=lambda: _str("CYCLE_STATUS_INDEX_PREFIX", "log-watcher-cycles"))

    # --- Fenster / Intervall ---
    window_hours: float = field(default_factory=lambda: _float("WINDOW_HOURS", 6.0))
    # Eigenes (größeres) Fenster nur für die Per-Index-Stille-Prüfung. Bursty/aktivitäts-
    # getriebene Low-Volume-Indizes (z.B. crawler-logs) haben normale Leerlaufphasen — ein
    # größeres Fenster verhindert Fehlalarme. 0 = Index-Stille-Prüfung aus.
    index_silent_window_hours: float = field(default_factory=lambda: _float("INDEX_SILENT_WINDOW_HOURS", 24.0))
    # Heartbeat-Überwachung: erwartete Lebenszeichen pro Dienst als "name=index"-Paare
    # (komma-separiert). Kam in den letzten HEARTBEAT_MAX_STALENESS_MINUTES kein passender
    # Heartbeat → Signal "heartbeat_missing" (Dienst vermutlich tot). 0 min = aus.
    # Gezählt werden Zeilen mit heartbeat_service_field == name: das strukturierte Feld setzt nur
    # das Heartbeat-Template der Dienste ("Heartbeat: {HeartbeatService} …"), kein Freitext.
    # Altform "name=index=phrase" (match_phrase gegen heartbeat_field) bleibt abwärtskompatibel,
    # ist aber fälschbar: jede Zeile mit dem Text — anonymes /api/client-log, ein Request-Pfad —
    # hält einen toten Dienst „lebendig".
    heartbeat_checks: list = field(default_factory=lambda: _list(
        "HEARTBEAT_CHECKS",
        "rookhub-api=rookhub-logs-*,"
        "rookhub-crawler=crawler-logs-*,"
        "schach-bot=rookhub-logs-*"))
    # Strukturiertes Feld mit dem Dienstnamen der Heartbeat-Zeile (ECS-Sink: labels.<Property>).
    heartbeat_service_field: str = field(default_factory=lambda: _str("HEARTBEAT_SERVICE_FIELD", "labels.HeartbeatService"))
    # Status der Heartbeat-Zeile (S5-009): nur "healthy" zählt als Lebenszeichen. rookhub/Crawler
    # loggen bei toter DB weiter — mit HeartbeatStatus=degraded auf Information. Form "name=index":
    # zusätzlich term <feld> == healthy; Altform: Zeilen mit "degraded" im heartbeat_field fallen raus.
    # Leer (nur per YAML: heartbeat_status_field: "") = ohne Statusfilter (wie bisher).
    heartbeat_status_field: str = field(default_factory=lambda: _str("HEARTBEAT_STATUS_FIELD", "labels.HeartbeatStatus"))
    # Nur für die Altform "name=index=phrase": die GERENDERTE Nachricht (ECS: message). Eigenes
    # Feld, damit die LLM-Samples (sample_field) aufs Template umziehen können, ohne dass jeder
    # Dienst plötzlich heartbeat_missing meldet.
    heartbeat_field: str = field(default_factory=lambda: _str("HEARTBEAT_FIELD", "message"))
    heartbeat_max_staleness_minutes: float = field(default_factory=lambda: _float("HEARTBEAT_MAX_STALENESS_MINUTES", 5.0))
    interval_seconds: int = field(default_factory=lambda: _int("INTERVAL_SECONDS", 6 * 3600))
    run_once: bool = field(default_factory=lambda: _bool("RUN_ONCE", False))

    # --- Cheap-Rules (billiges, deterministisches Gate vor dem LLM) ---
    min_errors: int = field(default_factory=lambda: _int("MIN_ERRORS", 5))
    error_spike_factor: float = field(default_factory=lambda: _float("ERROR_SPIKE_FACTOR", 3.0))
    # Warnungen sind lauter als Fehler -> höhere Mindestmenge, eigener Faktor, abschaltbar.
    min_warnings: int = field(default_factory=lambda: _int("MIN_WARNINGS", 20))
    warn_spike_factor: float = field(default_factory=lambda: _float("WARN_SPIKE_FACTOR", 3.0))
    alert_on_warn_spike: bool = field(default_factory=lambda: _bool("ALERT_ON_WARN_SPIKE", True))
    # Warnungs-Templates, die NICHT zum warn_spike zählen: by-design-Rauschen, das als
    # Warnung geloggt wird, aber kein Vorfall ist (z.B. piratechess softFail-Retries
    # "curl exited with code …" bei wackeligem VPN-Exit). Case-insensitiver Teilstring-
    # Match gegen das Message/Template-Feld; passende Warnungen werden vom warn_spike-
    # Count (aktuell UND Vorfenster) abgezogen. Erfordert ein korrekt aggregierbares
    # message_field (bei ECS-Logs: labels.MessageTemplate). Leer = nichts ignorieren.
    warn_spike_ignore: list = field(default_factory=lambda: _list("WARN_SPIKE_IGNORE", ""))
    # Erwartete HTTP-Fehler, die weder als Fehler zählen noch als Beispielzeile ans LLM gehen:
    # "<Status> <Pfad-Präfix>", z.B. "503 /api/live-boards/" (Lichess drosselt, die API antwortet
    # absichtlich 503; Fall 31.12.2026). Status UND Präfix müssen passen. Nur pro Target setzen (Dev).
    error_ignore_requests: list = field(default_factory=lambda: _list("ERROR_IGNORE_REQUESTS", ""))
    alert_on_new_signatures: bool = field(default_factory=lambda: _bool("ALERT_ON_NEW_SIGNATURES", True))
    ingestion_drop_check: bool = field(default_factory=lambda: _bool("INGESTION_DROP_CHECK", True))

    # --- Security-Heuristik (systematisches API-Abklopfen durch Clients erkennen) ---
    # Wertet HTTP-Zugriffslogs (Requests mit Statuscode) des Fensters aus. Feuert „große
    # Warnungen" (high) bei Scanner-/Exploit-Pfaden, Pfad-Enumeration und Auth-Brute-Force.
    security_check: bool = field(default_factory=lambda: _bool("SECURITY_CHECK", True))
    # Ab so vielen Aufrufen auf verdächtige Pfade (s. security_path_tokens), die NICHT mit 404 beantwortet
    # wurden, wird gewarnt. Reine 404-Scans stehen nur im Tagesbericht.
    security_min_suspicious: int = field(default_factory=lambda: _int("SECURITY_MIN_SUSPICIOUS", 1))
    # Pfad-Enumeration: ab so vielen 4xx UND so vielen VERSCHIEDENEN Pfaden je Quell-IP.
    # (Hohe Pfad-Vielfalt unterscheidet einen Scan von legitimen, wiederholten 404 auf wenige Endpunkte.)
    security_scan_min_4xx: int = field(default_factory=lambda: _int("SECURITY_SCAN_MIN_4XX", 40))
    security_scan_min_paths: int = field(default_factory=lambda: _int("SECURITY_SCAN_MIN_PATHS", 15))
    # Quell-IPs, die NICHT auf api_scan geprüft werden — eigene Test-Werkzeuge, die absichtlich viele
    # Fehlerpfade abklopfen (UI-Sweep gegen Dev, 10./11.10.2026). Nur pro Target setzen (Dev), nie
    # für Prod; suspicious_requests und auth_bruteforce gelten für diese IPs weiter.
    security_scan_ignore_ips: list = field(default_factory=lambda: _list("SECURITY_SCAN_IGNORE_IPS", ""))
    # Auth-Brute-Force: ab so vielen abgelehnten Auth-Antworten (401/403) je Quell-IP.
    security_auth_fail_threshold: int = field(default_factory=lambda: _int("SECURITY_AUTH_FAIL_THRESHOLD", 25))
    # …aber nur auf den Auth-Endpunkten. 401/403 auf normalen API-Pfaden sind meist ein
    # legitimer Client mit abgelaufenem Token (60s-Poll = 360 Treffer/6h) — das ist kein
    # Brute-Force und darf keinen 🚨-Alarm auslösen. "/" = jeder Pfad zählt (altes Verhalten).
    security_auth_path_prefix: str = field(default_factory=lambda: _str("SECURITY_AUTH_PATH_PREFIX", "/api/auth"))
    # Felder der Zugriffslogs (Serilog/ECS-Defaults; alle direkt aggregierbar).
    security_status_field: str = field(default_factory=lambda: _str("SECURITY_STATUS_FIELD", "http.response.status_code"))
    security_path_field: str = field(default_factory=lambda: _str("SECURITY_PATH_FIELD", "url.path"))
    security_ip_field: str = field(default_factory=lambda: _str("SECURITY_IP_FIELD", "labels.IpAddress"))
    # Wie viele Quell-IPs (Top nach Request-Zahl) je Fenster auf Enumeration/Brute-Force geprüft werden.
    security_top_ips: int = field(default_factory=lambda: _int("SECURITY_TOP_IPS", 20))
    # Verdächtige Pfad-Substrings (case-insensitiv); leer = Default-Liste aus security.py.
    security_path_tokens: list = field(default_factory=lambda: _list("SECURITY_PATH_TOKENS", ""))
    # AUSGEHENDE HTTP-Aufrufe der App selbst (HttpClient-Logs) tragen den Statuscode des
    # UPSTREAMS plus IP/Pfad des umgebenden Requests — sie sind kein Client-Verhalten und
    # werden über ihr Logger-Präfix aus der Security-Wertung ausgeschlossen (Fall 09.09.2026:
    # 372 tote Upstream-URLs eines Admin-Sweeps sahen wie ein externer api_scan aus).
    security_logger_field: str = field(default_factory=lambda: _str("SECURITY_LOGGER_FIELD", "log.logger"))
    security_exclude_logger_prefixes: list = field(default_factory=lambda: _list("SECURITY_EXCLUDE_LOGGER_PREFIXES", "System.Net.Http."))

    # --- Linux-System-Heuristik (Filebeat/journald-Logs von Host + VMs) ---
    # Aktiv, sobald linux_indices gesetzt ist (z.B. [filebeat-*]). Feuert je Host bei
    # SSH-Brute-Force, OOM-Kills, Disk-/FS-Fehlern, systemd-Unit-Fehlschlägen und
    # verstummten Hosts (Filebeat/VM tot).
    linux_check: bool = field(default_factory=lambda: _bool("LINUX_CHECK", True))
    linux_indices: list = field(default_factory=lambda: _list("LINUX_INDICES", ""))
    # Fehlgeschlagene SSH-Logins je Host im Fenster, ab denen gewarnt wird.
    linux_ssh_fail_threshold: int = field(default_factory=lambda: _int("LINUX_SSH_FAIL_THRESHOLD", 20))
    # OOM-Kill- bzw. Disk-Fehler-Meldungen je Host: schon 1 ist meldenswert.
    linux_oom_threshold: int = field(default_factory=lambda: _int("LINUX_OOM_THRESHOLD", 1))
    linux_disk_error_threshold: int = field(default_factory=lambda: _int("LINUX_DISK_ERROR_THRESHOLD", 1))
    # systemd-Unit-Fehlschlag-Meldungen je Host (Restart-Schleifen erzeugen viele).
    linux_unit_fail_threshold: int = field(default_factory=lambda: _int("LINUX_UNIT_FAIL_THRESHOLD", 10))
    # Verstummte Hosts melden (im Vorfenster >= min_baseline Docs, aktuell 0).
    linux_host_silent_check: bool = field(default_factory=lambda: _bool("LINUX_HOST_SILENT_CHECK", True))
    linux_host_silent_min_baseline: int = field(default_factory=lambda: _int("LINUX_HOST_SILENT_MIN_BASELINE", 10))
    # Felder der Filebeat-Docs.
    linux_host_field: str = field(default_factory=lambda: _str("LINUX_HOST_FIELD", "host.hostname"))
    linux_message_field: str = field(default_factory=lambda: _str("LINUX_MESSAGE_FIELD", "message"))
    # Quelle einer journald-Meldung (keyword-Feld); Wert "kernel" schaltet die mehrdeutigen
    # Disk-Muster (DISK_KERNEL_ONLY_PHRASES, z.B. nacktes "I/O error") frei.
    linux_kernel_ident_field: str = field(default_factory=lambda: _str("LINUX_KERNEL_IDENT_FIELD", "syslog.identifier"))
    # Wie viele Hosts (Top nach Log-Volumen) je Fenster geprüft werden.
    linux_top_hosts: int = field(default_factory=lambda: _int("LINUX_TOP_HOSTS", 50))

    # --- LLM (Anthropic) ---
    anthropic_api_key: "str | None" = field(default_factory=lambda: _str("ANTHROPIC_API_KEY"))
    # Ausweich-Schlüssel: springt ein, wenn der erste kein Guthaben mehr hat oder abgelehnt wird
    # (analyzer._call_llm). Allein gesetzt ist er der einzige.
    anthropic_api_key_2: "str | None" = field(default_factory=lambda: _str("ANTHROPIC_API_KEY_2"))
    model: str = field(default_factory=lambda: _str("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001"))
    max_tokens: int = field(default_factory=lambda: _int("ANTHROPIC_MAX_TOKENS", 1024))
    llm_max_calls_per_day: int = field(default_factory=lambda: _int("LLM_MAX_CALLS_PER_DAY", 50))   # Budget (11)
    llm_verdict_ttl_hours: float = field(default_factory=lambda: _float("LLM_VERDICT_TTL_HOURS", 12.0))  # Cache (12)
    include_samples: bool = field(default_factory=lambda: _bool("LLM_INCLUDE_SAMPLES", True))       # (14)
    sample_size: int = field(default_factory=lambda: _int("LLM_SAMPLE_SIZE", 5))
    # Feld der Beispielzeilen, die an Anthropic gehen. Leer = das Template-Feld (message_field):
    # ohne eingesetzte Werte, also ohne Benutzernamen/IDs. "message" schickt die GERENDERTEN
    # Zeilen — SCRUB_PII entfernt E-Mails/IPs/Tokens, Namen bleiben stehen.
    sample_field: str = field(default_factory=lambda: _str("LLM_SAMPLE_FIELD", ""))
    scrub_pii: bool = field(default_factory=lambda: _bool("SCRUB_PII", True))                        # (19)

    # --- SMTP ---
    smtp_host: "str | None" = field(default_factory=lambda: _str("SMTP_HOST"))
    smtp_port: int = field(default_factory=lambda: _int("SMTP_PORT", 587))
    smtp_user: "str | None" = field(default_factory=lambda: _str("SMTP_USER"))
    smtp_pass: "str | None" = field(default_factory=lambda: _str("SMTP_PASSWORD"))
    smtp_from: "str | None" = field(default_factory=lambda: _str("SMTP_FROM"))
    smtp_to: list = field(default_factory=lambda: _list("SMTP_TO", ""))
    smtp_tls: bool = field(default_factory=lambda: _bool("SMTP_TLS", True))

    # --- Discord-Webhook (zusätzlicher/alternativer Kanal) ---
    discord_webhook_url: "str | None" = field(default_factory=lambda: _str("DISCORD_WEBHOOK_URL"))
    # Diese Discord-User-ID wird bei severity=high im Alert angepingt ("" = aus). Nur genau
    # diese ID kommt in allowed_mentions — Log-Text kann weiterhin niemanden anpingen.
    discord_mention_user_id: str = field(default_factory=lambda: _str("DISCORD_MENTION_USER_ID", ""))

    # --- State / Dedupe ---
    state_file: str = field(default_factory=lambda: _str("STATE_FILE", "/data/state.json"))
    cooldown_hours: float = field(default_factory=lambda: _float("COOLDOWN_HOURS", 12.0))

    # --- Health / Heartbeat / HTTP ---
    heartbeat_file: str = field(default_factory=lambda: _str("HEARTBEAT_FILE", "/data/heartbeat"))
    heartbeat_interval: int = field(default_factory=lambda: _int("HEARTBEAT_INTERVAL_SECONDS", 60))
    health_max_staleness: float = field(default_factory=lambda: _float("HEALTH_MAX_STALENESS_SECONDS", 180.0))
    http_port: int = field(default_factory=lambda: _int("HTTP_PORT", 0))  # 0 = aus (Features 15/16)

    # --- Replay (Feature 18) ---
    replay_from: "str | None" = field(default_factory=lambda: _str("REPLAY_FROM"))  # ISO, z.B. 2026-05-01T00:00:00
    replay_to: "str | None" = field(default_factory=lambda: _str("REPLAY_TO"))

    # --- Digest (Feature 4) ---
    digest_enabled: bool = field(default_factory=lambda: _bool("DIGEST_ENABLED", False))
    digest_hour: int = field(default_factory=lambda: _int("DIGEST_HOUR_UTC", 7))
    digest_period_days: int = field(default_factory=lambda: _int("DIGEST_PERIOD_DAYS", 1))

    # --- All-is-well (tägliche Wächter-Meldung) ---
    alliswell_enabled: bool = field(default_factory=lambda: _bool("ALLISWELL_ENABLED", True))
    alliswell_hour: int = field(default_factory=lambda: _int("ALLISWELL_HOUR_UTC", 8))
    # Abstand der Warnung, solange der LLM-Aufruf scheitert (Guthaben leer, Schlüssel abgelehnt).
    # Einmal am Tag: der Ausfall dauert, bis jemand etwas tut — jeder Zyklus (10 min) wäre Lärm,
    # und Lärm ist genau der Grund, warum eine echte Warnung übersehen wird.
    llm_outage_notice_hours: int = field(default_factory=lambda: _int("LLM_OUTAGE_NOTICE_HOURS", 24))
    # Dasselbe für Targets, deren Zyklus scheitert (ES nicht erreichbar, unerwartete Ausnahme):
    # „Wächter blind"-Warnung ab dem zweiten gescheiterten Zyklus in Folge, dann in diesem Abstand.
    es_outage_notice_hours: int = field(default_factory=lambda: _int("ES_OUTAGE_NOTICE_HOURS", 24))

    # --- Sonstiges ---
    dry_run: bool = field(default_factory=lambda: _bool("DRY_RUN", False))
    notify_on_start: bool = field(default_factory=lambda: _bool("NOTIFY_ON_START", False))
    selftest: bool = field(default_factory=lambda: _bool("SELFTEST", False))

    @property
    def window_seconds(self) -> float:
        return self.window_hours * 3600

    def _field_types(self) -> "dict[str, str]":
        """{Feldname: Annotation als String} (wegen `from __future__ import annotations`)."""
        from dataclasses import fields as _fields
        return {f.name: f.type for f in _fields(self)}

    def _list_field_names(self) -> "set[str]":
        """Namen aller Listen-Felder (Annotation ist wegen `from __future__ import annotations`
        ein String)."""
        from dataclasses import fields as _fields
        return {f.name for f in _fields(self) if f.type == "list"}

    def with_overrides(self, overrides: dict) -> "Config":
        """Setzt bekannte Felder aus einem Dict (YAML) — unbekannte Keys werden ignoriert.
        Listen werden wie bei ENV komma-gesplittet, bool/int/float koerziert (_coerce_scalar);
        Unlesbares landet in _type_errors und bricht über validate() den Start ab."""
        import logging
        list_fields = self._list_field_names()
        types = self._field_types()
        for k, v in (overrides or {}).items():
            if not hasattr(self, k):
                logging.getLogger("log-watcher").warning("Unbekannter Config-Key ignoriert: %s", k)
                continue
            if k in list_fields and not isinstance(v, list):
                # Ein String statt einer Liste (z.B. `warn_spike_ignore: "curl exited"`) würde
                # sonst zeichenweise iteriert: jede Message enthält irgendein Einzelzeichen ->
                # warn_spike/new_errors lautlos tot. Wie bei ENV komma-splitten, sonst Config-Fehler.
                if v is None:
                    v = []
                elif isinstance(v, str):
                    v = [x.strip() for x in v.split(",") if x.strip()]
                else:
                    self._type_errors.append(f"'{k}' erwartet eine Liste, bekam {type(v).__name__}: {v!r}")
                    continue
            elif k not in list_fields:
                ok, v = _coerce_scalar(types.get(k), v)
                if not ok:
                    self._type_errors.append(
                        f"'{k}' erwartet {types.get(k)}, bekam {type(v).__name__}: {v!r}")
                    continue
            setattr(self, k, v)
        return self

    @property
    def _type_errors(self) -> list:
        """Beim Laden gesammelte Typfehler — werden von validate() gemeldet (kein Dataclass-Feld,
        damit sie nicht in Vergleich/Repr der Config auftauchen)."""
        return self.__dict__.setdefault("__type_errors", [])

    def validate(self) -> "list[str]":
        errs = list(self._type_errors)
        for entry in self.error_ignore_requests:
            if parse_ignore_request(entry) is None:
                errs.append(f"error_ignore_requests: '{entry}' ist nicht '<Status> /<Pfad-Präfix>'")
        if not self.es_url:
            errs.append("ES_URL fehlt")
        if not self.es_indices:
            errs.append("ES_INDICES fehlt")
        if not self.dry_run:
            has_email = bool(self.smtp_host and self.smtp_from and self.smtp_to)
            has_discord = bool(self.discord_webhook_url)
            if not has_email and not has_discord:
                errs.append("Kein Alert-Kanal: SMTP_HOST/SMTP_FROM/SMTP_TO oder DISCORD_WEBHOOK_URL setzen (oder DRY_RUN=true).")
            elif self.smtp_host and not (self.smtp_from and self.smtp_to):
                errs.append("SMTP_HOST gesetzt, aber SMTP_FROM/SMTP_TO fehlen.")
        return errs


def parse_ignore_request(entry) -> "tuple[int, str] | None":
    """"503 /api/live-boards/" -> (503, "/api/live-boards/"); None bei falscher Form."""
    parts = str(entry).split(None, 1)
    if len(parts) != 2 or not re.fullmatch(r"[1-5][0-9]{2}", parts[0]) or not parts[1].startswith("/"):
        return None
    return int(parts[0]), parts[1].strip()


def load_targets() -> "list[Config]":
    """Eine oder mehrere Ziel-Konfigurationen (Feature 17).

    Ohne CONFIG_FILE: genau ein Target aus den ENV-Defaults.
    Mit CONFIG_FILE (YAML): `defaults` werden auf jedes Target angewandt, dann die
    target-spezifischen Keys. Jedes Target erbt zunächst die ENV-Defaults.
    """
    path = _str("CONFIG_FILE")
    if not path:
        return [Config()]
    import yaml
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f) or {}
    defaults = doc.get("defaults", {}) or {}
    targets = doc.get("targets") or [{}]
    out = []
    for t in targets:
        out.append(Config().with_overrides(defaults).with_overrides(t))
    return out



def llm_keys(cfg) -> list:
    """Gesetzte Anthropic-Schlüssel in Reihenfolge (ANTHROPIC_API_KEY, dann ANTHROPIC_API_KEY_2), ohne
    Leere und Doppelte. Leer = kein LLM, rein regelbasiert."""
    keys = []
    for k in (getattr(cfg, "anthropic_api_key", None), getattr(cfg, "anthropic_api_key_2", None)):
        k = (k or "").strip()
        if k and k not in keys:
            keys.append(k)
    return keys
