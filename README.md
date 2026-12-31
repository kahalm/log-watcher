# log-watcher

Wächter-Container, der periodisch (Default **alle 6 h**) die Elasticsearch-Logs prüft und bei
echten Auffälligkeiten eine **E-Mail** schickt. **Hybrid-Ansatz:** ein billiges, deterministisches
Regel-Gate entscheidet zuerst, ob überhaupt etwas Verdächtiges vorliegt — nur dann wird der
**Anthropic-LLM** zur Beurteilung + Klartext-Zusammenfassung bemüht. Das hält Kosten und
False-Positives niedrig.

💬 **Community / Fragen?** Komm in unseren Discord: https://discord.gg/wczc4BJtMf

```
        alle X h
           │
           ▼
   ┌──────────────────┐   Aggregate (size=0)   ┌──────────────┐
   │  ES-Aggregat-Query├───────────────────────►│ Elasticsearch│
   │  Fenster+Baseline │                        └──────────────┘
   └────────┬─────────┘
            ▼
   ┌──────────────────┐  kein Signal → fertig (kein LLM, keine Mail)
   │  Regel-Gate       │
   │  (Spike/Fatal/    │  Signal(e)
   │   neue Sig./Stop) │────────────┐
   └──────────────────┘            ▼
                          ┌──────────────────┐  anomalous=false → fertig
                          │  LLM-Beurteilung  │
                          │  (Anthropic,      │  anomalous=true
                          │  structured)      │────────────┐
                          └──────────────────┘            ▼
                                                ┌──────────────────┐
                                                │ Dedupe/Cooldown   │ neu → E-Mail (SMTP)
                                                └──────────────────┘
```

## Warum hybrid (und nicht „LLM liest alle Logs")
- **Kosten/Token:** Es werden nur **Aggregate** (Zähler je Level, Top-Message-Templates, Doc-Volumen)
  des aktuellen Fensters und des Vorfensters an den LLM gegeben, dazu bis zu `LLM_SAMPLE_SIZE`
  Beispielzeilen aus dem Template-Feld — keine Rohlogs, solange `LLM_SAMPLE_FIELD` leer bleibt.
- **Wenig False-Positives:** Der LLM läuft nur, wenn das Regel-Gate (Spike/Fatal/neue Signatur/
  Ingestion-Stopp) anschlägt — und urteilt dann konservativ.
- **Privacy:** Per Default verlassen nur Aggregate + Message-Templates (ohne eingesetzte Werte) den
  Host, Empfänger ist Anthropic. Wer `LLM_SAMPLE_FIELD=message` setzt, schickt **gerenderte**
  Fehlerzeilen: `SCRUB_PII` entfernt E-Mails/IPs/Tokens/Basic-Zugänge/`password=`-Werte, Benutzernamen und IDs bleiben stehen.
- **Degradiert sauber:** Ohne `ANTHROPIC_API_KEY` meldet der Watcher rein **regelbasiert**.

## Signale (Regel-Gate)
| Signal | Schwere | Bedeutung |
|--------|---------|-----------|
| `error_spike` | medium | `Error/Fatal`-Anzahl ≥ `MIN_ERRORS` **und** ≥ `ERROR_SPIKE_FACTOR` × Vorfenster |
| `warn_spike` | low | `Warning`-Anzahl ≥ `MIN_WARNINGS` **und** ≥ `WARN_SPIKE_FACTOR` × Vorfenster (lauter → höhere Schwelle, via `ALERT_ON_WARN_SPIKE` abschaltbar). By-design-Rausch-Templates über `WARN_SPIKE_IGNORE` (bzw. `warn_spike_ignore` je Target) aus dem Count herausrechnen — erfordert ein aggregierbares `message_field` (ECS: `labels.MessageTemplate`) |
| `fatal` | high | mind. ein `Fatal`/`Critical`-Eintrag |
| `new_errors` | medium | per Fingerprint gruppierte Fehler, die *erstmalig* (nicht nur seit Vorfenster) auftreten |
| `ingestion_stopped` | high | gesamt 0 Logs → Pipeline evtl. tot |
| `index_silent` | high | ein Index verstummt, während andere weiterloggen (Teil-Ausfall). **Familien-bewusst**: Data-Stream-Backing-Indizes (`.ds-…-000001/-000002`) UND klassische datierte Indizes (`…-2026.06` monatlich / `…-2026.06.11` täglich) werden auf ihre Familie kollabiert — ein reiner Rollover (alte Index → 0, neue aktiv) löst also KEINEN Fehlalarm mehr aus; gemeldet wird der Familien-Name |
| `heartbeat_missing` | high | ein Dienst hat in den letzten N min KEIN Lebenszeichen geschrieben (vermutlich tot/hängend) — pro Dienst, genauer als Index-Stille |
| `suspicious_requests` | high | Aufrufe auf bekannte Scanner-/Exploit-Pfade (`.env`, `wp-login`, `phpMyAdmin`, `/.git`, Pfad-Traversal, `.php` gegen die .NET-API …), die **nicht mit 404** beantwortet wurden — dort liegt womöglich etwas. Scans, die nur 404 bekommen, lösen keinen Alarm aus; ihre Zahl steht einmal am Tag im Tagesbericht (mit der Alles-in-Ordnung-Meldung, sonst allein) |
| `api_scan` | high | eine einzelne Quell-IP erzeugt viele 4xx über viele **verschiedene** Pfade → Pfad-Enumeration/Fuzzing. Die Pfadzahl zählt nur Pfade **mit** 4xx (ein legitimer Client, der viele Endpunkte bedient und nur auf einem 4xx sammelt, ist kein Scanner), und **ausgehende** HttpClient-Logs der App (`System.Net.Http.*`, tragen den Upstream-Statuscode + die IP des umgebenden Requests) sind komplett ausgeschlossen (`SECURITY_EXCLUDE_LOGGER_PREFIXES`) |
| `auth_bruteforce` | high | eine Quell-IP sammelt viele abgelehnte Auth-Antworten (401/403) → möglicher Brute-Force/Credential-Stuffing |
| `linux_ssh_bruteforce` | high | viele fehlgeschlagene SSH-Logins („Failed password"/„Invalid user") auf einem Host (Filebeat-/journald-Logs, `LINUX_INDICES`) — wird wie die Security-Signale IMMER alarmiert |
| `linux_oom` | high | der Kernel-OOM-Killer hat auf einem Host zugeschlagen |
| `linux_disk_errors` | high | Disk-/Dateisystem-Fehler auf einem Host: eindeutige Kernel-/FS-/smartd-Muster (`blk_update_request`, `Buffer I/O error`, `EXT4-fs error`, XFS-Korruption, schwebende Sektoren …) aus jeder Quelle; das mehrdeutige nackte `I/O error` zählt nur, wenn die Meldung vom Kernel stammt (`linux_kernel_ident_field` == `kernel`). Gutartige Signaturen (PBS-File-Restore-Treiberproben: `proxmox_restore_daemon`, `mount error on … EIO`) sind ausgeschlossen |
| `linux_unit_failures` | medium | auffällig viele systemd-Unit-Fehlschläge auf einem Host |
| `linux_host_silent` | high | ein Host, der im Vorfenster System-Logs lieferte, ist komplett verstummt → Filebeat/VM/Host prüfen |

Die drei **Security-Signale** sind „große Warnungen": Wird eines bestätigt, wird der Alarm
immer als `HIGH` mit 🚨-Betreff gesendet — der LLM darf einen erkannten Scan nicht zu
„nicht auffällig" herabstufen. Sie werten die HTTP-Zugriffslogs (Requests mit Statuscode)
desselben Fensters aus; abschaltbar/justierbar über `SECURITY_*` (s.u.).

Die Alarm-Mail wird als **HTML** (mit farbigen Severity-Badges + Level-Tabelle Aktuell-vs-Baseline) **plus Plaintext-Fallback** verschickt.

**Kanäle:** E-Mail (SMTP) und/oder **Discord** (`DISCORD_WEBHOOK_URL` → farbiges Embed;
`DISCORD_MENTION_USER_ID` pingt diese User-ID bei **HIGH**-Alerts an — nur genau diese ID ist in
`allowed_mentions` freigeschaltet, Log-Text kann weiterhin niemanden anpingen). Mindestens
ein Kanal muss konfiguriert sein (außer `DRY_RUN=true`); Discord reicht auch allein. Alerts, Digest
und die optionale Start-Meldung gehen an alle konfigurierten Kanäle.

### Alert-Historie in Kibana
Jeder ausgelöste Alarm wird zusätzlich als Dokument nach ES geschrieben (Index
`log-watcher-alerts-YYYY.MM`, via `ES_INDEX_ALERTS`/`ES_ALERT_INDEX_PREFIX`), sodass du in
Kibana eine durchsuchbare Historie + Dashboards bauen kannst. Felder u.a.: `@timestamp`,
`severity`, `summary`, `suspected_cause`, `recommended_action`, `llm_used`, `emailed`,
`signals[]`, `window.levels`, `window.top_error_messages[] {message,count}`, `baseline`.
Beim Start legt der Watcher ein Index-Template mit `number_of_replicas=0` an (Single-Node → green).

**Zyklus-Status** (optional, `CYCLE_STATUS_ENABLED=true` bzw. `cycle_status_enabled: true`, Vorgabe aus):
je Zyklus und Target ein ECS-Dokument in `log-watcher-cycles-YYYY.MM` (`CYCLE_STATUS_INDEX_PREFIX`) —
`@timestamp`, `event.outcome` (success/failure), `event.duration` (ns), `event.dataset=log-watcher.cycle`,
`log-watcher.target`, `log-watcher.result` (quiet/suppressed/not_anomalous/alerted/undelivered/failed),
`log-watcher.signals` + `signal_kinds`, `log-watcher.window_total`, `log-watcher.error` (Grund ohne
ES-Adresse). Keine Messages/Details (PII bleibt in den Alerts). Nie im `DRY_RUN`; ein Schreibfehler
kostet nur das Status-Dokument. Index-Template (replicas=0) legt der Watcher beim Start an; eine
Aufbewahrung (ILM/Löschen alter Monatsindizes) ist wie bei den Alert-Indizes nicht eingerichtet.
Das Kibana-Dashboard (`kibana/`) zeigt die Zyklen unter den Alerts.
Top-Fehler-Messages werden als **Array** indiziert (nicht als Objekt mit Message-Text als Feldname),
um Mapping-Explosionen zu vermeiden.

Ein fertiges **Kibana-Dashboard** (Data View + Visualisierungen + Suche + Dashboard) liegt unter
[`kibana/log-watcher-dashboard.ndjson`](kibana/) — importierbar via *Stack Management → Saved Objects → Import* (Kibana 8.17).

## Konfiguration (ENV)
Siehe `.env.example`. Wichtigste Werte:

| Variable | Default | Zweck |
|----------|---------|-------|
| `ES_URL` | `http://elasticsearch:9200` | Elasticsearch |
| `ES_INDICES` | `rookhub-logs-*,crawler-logs-*` | überwachte Index-Pattern |
| `ES_LEVEL_FIELD` / `ES_MESSAGE_FIELD` | `log.level` / `labels.MessageTemplate` | keyword-Felder für Level und Roh-Template (ECS, `schema/logging-schema.md`); alter Serilog.Sinks.Elasticsearch-Sink: `level.keyword` / `messageTemplate.keyword`. Zählt ein Fenster Fehler/Warnungen, aber keine Templates, warnt der Watcher einmal je Target im Log — dann sind `new_errors` und die Top-Fehler stumm |
| `ERROR_IGNORE_REQUESTS` | – | Erwartete HTTP-Fehler als `<Status> <Pfad-Präfix>` (z. B. `503 /api/live-boards/`); zählen nicht als Fehler und fehlen auch im Tagesbericht. Je Target: `error_ignore_requests` |
| `WINDOW_HOURS` / `INTERVAL_SECONDS` | `6` / `21600` | Fenstergröße / Prüfintervall |
| `INDEX_SILENT_WINDOW_HOURS` | `24` | eigenes (größeres) Fenster nur für die Per-Index-Stille-Prüfung; vermeidet Fehlalarme bei bursty Low-Volume-Indizes (z.B. crawler-logs). `0` = aus |
| `HEARTBEAT_CHECKS` | `rookhub-api=rookhub-logs-*,rookhub-crawler=crawler-logs-*,schach-bot=rookhub-logs-*` | erwartete Lebenszeichen als `name=index`-Paare (komma-getrennt); gezählt werden Zeilen, deren strukturiertes Feld `HEARTBEAT_SERVICE_FIELD` genau `name` ist — das setzt nur das Heartbeat-Template der Dienste (`Heartbeat: {HeartbeatService} …`). Altform `name=index=phrase` (`match_phrase` gegen das gerenderte Message-Feld `HEARTBEAT_FIELD`, Default `message`) läuft weiter, ist aber fälschbar: jede Logzeile mit dem Text (anonymes `/api/client-log`, ein Request-Pfad) hält einen toten Dienst „lebendig“; der Watcher warnt einmal je Angabe im Log. **Gilt für JEDES Target**, das in der `config.yaml` keine eigenen `heartbeat_checks` setzt — Targets ohne Heartbeat brauchen `heartbeat_checks: []` |
| `HEARTBEAT_SERVICE_FIELD` | `labels.HeartbeatService` | keyword-Feld mit dem Dienstnamen der Heartbeat-Zeile (ECS-Sink legt die Serilog-Property `HeartbeatService` unter `labels.` ab) |
| `HEARTBEAT_STATUS_FIELD` | `labels.HeartbeatStatus` | nur **gesunde** Heartbeats zählen: rookhub-api/-crawler loggen bei toter DB weiter, aber mit Status `degraded` — das ist kein Lebenszeichen. Form `name=index`: zusätzlich `<feld> == healthy`; Altform `name=index=phrase`: Zeilen mit `degraded` im Message-Feld fallen heraus. Abschalten nur per YAML (`heartbeat_status_field: ""`). **Betrieb:** Altform-Einträge (`rookhub-api=rookhub-logs-*=Heartbeat: rookhub-api`) auf `name=index` umstellen (`rookhub-api=rookhub-logs-*`) |
| `HEARTBEAT_MAX_STALENESS_MINUTES` | `5` | kein passender Heartbeat in diesem Fenster → `heartbeat_missing`. `0` = Heartbeat-Prüfung aus |
| `MIN_ERRORS` / `ERROR_SPIKE_FACTOR` | `5` / `3.0` | Spike-Schwellen |
| `SECURITY_CHECK` | `true` | Security-Heuristik (API-Abklopfen erkennen) an/aus |
| `SECURITY_MIN_SUSPICIOUS` | `1` | ab so vielen Aufrufen auf verdächtige Pfade, die nicht mit 404 beantwortet wurden → `suspicious_requests` |
| `SECURITY_SCAN_MIN_4XX` / `SECURITY_SCAN_MIN_PATHS` | `40` / `15` | `api_scan`: ab so vielen 4xx **und** so vielen verschiedenen 4xx-Pfaden je Quell-IP |
| `SECURITY_LOGGER_FIELD` / `SECURITY_EXCLUDE_LOGGER_PREFIXES` | `log.logger` / `System.Net.Http.` | Log-Einträge, deren Logger so beginnt, sind **ausgehende** HTTP-Aufrufe der App selbst und zählen in der Security-Wertung nicht als Client-Verhalten (leer = Ausschluss aus) |
| `SECURITY_AUTH_FAIL_THRESHOLD` | `25` | ab so vielen 401/403 je Quell-IP → `auth_bruteforce` |
| `SECURITY_AUTH_PATH_PREFIX` | `/api/auth` | zählt nur 401/403 auf diesem Pfad-Präfix (ein abgelaufenes Token auf normalen API-Pfaden ist kein Brute-Force); `/` = jeder Pfad |
| `SECURITY_PATH_TOKENS` | (Default-Liste) | komma-getrennte Pfad-Substrings (case-insensitiv), die als verdächtig gelten; leer = eingebaute Liste |
| `SECURITY_STATUS_FIELD` / `SECURITY_PATH_FIELD` / `SECURITY_IP_FIELD` | `http.response.status_code` / `url.path` / `labels.IpAddress` | Felder der Zugriffslogs (ECS/Serilog-Defaults) |
| `SECURITY_TOP_IPS` | `20` | wie viele Quell-IPs je Fenster auf Enumeration/Brute-Force geprüft werden |
| `LINUX_INDICES` | – (aus) | Index-Pattern der Filebeat-/journald-System-Logs (z.B. `filebeat-*`); leer = Linux-Heuristik aus |
| `LINUX_SSH_FAIL_THRESHOLD` | `20` | ab so vielen fehlgeschlagenen SSH-Logins je Host → `linux_ssh_bruteforce` |
| `LINUX_OOM_THRESHOLD` / `LINUX_DISK_ERROR_THRESHOLD` | `1` / `1` | OOM-/Disk-Fehler-Meldungen je Host, ab denen gewarnt wird |
| `LINUX_UNIT_FAIL_THRESHOLD` | `10` | systemd-Unit-Fehlschlag-Meldungen je Host |
| `LINUX_HOST_SILENT_CHECK` / `LINUX_HOST_SILENT_MIN_BASELINE` | `true` / `10` | verstummte Hosts melden (Vorfenster ≥ N Docs, aktuell 0) |
| `LINUX_HOST_FIELD` / `LINUX_MESSAGE_FIELD` | `host.hostname` / `message` | Felder der Filebeat-Docs |
| `ANTHROPIC_API_KEY` | – | optional; ohne → rein regelbasiert |
| `ANTHROPIC_API_KEY_2` | – | optional; Ausweich-Schlüssel: scheitert der erste an Guthaben/Abrechnung (400 „credit balance“, 401, 403), wird derselbe Aufruf damit wiederholt und der erste ruht 10 min. Ein ausgefallener Schlüssel steht danach einmal am Tag im Lücken-Bericht (`ALLISWELL_HOUR_UTC`), mit Variablenname und Grund, nie mit dem Wert; vorher prüft ein 1-Token-Aufruf nach. Allein gesetzt = der einzige |
| `LLM_INCLUDE_SAMPLES` / `LLM_SAMPLE_SIZE` / `LLM_SAMPLE_FIELD` | `true` / `5` / leer | Beispielzeilen der jüngsten Fehler für den LLM. Leer = Template-Feld (`ES_MESSAGE_FIELD`, ohne eingesetzte Werte); `message` = gerenderte Zeilen (nach `SCRUB_PII` bleiben Namen/IDs drin und gehen an Anthropic) |
| `ANTHROPIC_MODEL` | `claude-haiku-4-5-20251001` | günstiges Monitoring-Modell |
| `LLM_OUTAGE_NOTICE_HOURS` | `24` | Abstand der Discord-**Warnung**, solange der LLM-Aufruf scheitert (leeres Guthaben, abgelehnter Schlüssel, Drosselung). Der Zyklus läuft dabei regelbasiert weiter, und die tägliche „alles in Ordnung"-Meldung bleibt aus — sie würde behaupten, es habe jemand nachgesehen. Vor jeder fälligen Warnung prüft ein 1-Token-Probeaufruf, ob der Bewerter wieder läuft — dann endet der Ausfall mit Entwarnung statt erneuter Warnung (auch ohne Regel-Alarm). `0` = jeden Zyklus warnen |
| `ES_OUTAGE_NOTICE_HOURS` | `24` | Abstand der Discord-Warnung „Log-Wächter blind", solange der Zyklus eines Targets scheitert (ES nicht erreichbar, unerwartete Ausnahme). Gewarnt wird ab dem **zweiten** gescheiterten Zyklus in Folge, als **eine** Sammelmeldung mit einer Zeile je Elasticsearch; nach der Erholung kommt eine Entwarnung. Die Meldung nennt nur den Grund (z. B. „ES nicht erreichbar (ConnectionError)", „ES HTTP 503"), nie die ES-Adresse — die volle Fehlermeldung steht im Log. Die tägliche „alles in Ordnung"-Meldung bleibt aus, solange ein Target scheitert oder in den letzten 24 h nicht erfolgreich geprüft wurde |
| `ALLISWELL_ENABLED` / `ALLISWELL_HOUR_UTC` | `true` / `8` | tägliche „alles in Ordnung"-Meldung (Discord) ab dieser Stunde. Sie bleibt aus, solange eine Teilprüfung (Index-Stille, Heartbeat, Security, Linux) nicht läuft. Ab dem zweiten Ausfall in Folge nennt stattdessen ein Lücken-Bericht (Discord und E-Mail, höchstens einer am Tag, ab derselben Stunde, unabhängig von `ALLISWELL_ENABLED`) Target, Prüfung, Dauer und Grund |
| `SMTP_*` | – | Mailversand (Pflicht außer `DRY_RUN=true`) |
| `COOLDOWN_HOURS` | `12` | gleiche Auffälligkeit nicht öfter melden, je Signal: kommt ein weiteres Signal dazu, wird nur dieses gemeldet (Signatur über das Signal-Detail **ohne** die Fenster-Zähler; der Cooldown wird erst gestempelt, wenn mindestens ein Kanal die Zustellung geschafft hat) |
| `DRY_RUN` | `false` | keine Mail, nur loggen (zum Einrichten) |
| `SELFTEST` | `false` | einmaliger Konfig-Check (Probe + Trockenlauf), dann beenden |
| `NOTIFY_ON_START` | `false` | einmalige „gestartet"-Mail (Verkabelung testen) |
| `HEARTBEAT_INTERVAL_SECONDS` / `HEALTH_MAX_STALENESS_SECONDS` | `60` / `180` | Docker-Healthcheck |

> Hinweis rookhub: Der ES läuft mit `xpack.security.enabled=false` → **keine** `ES_API_KEY`
> nötig. Für gesicherte Cluster `ES_API_KEY` **oder** `ES_USER`/`ES_PASSWORD` setzen.

## Lokal testen
```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
PYTHONPATH=src pytest -q

# Konfig-Check gegen einen echten ES (Probe + Trockenlauf, keine Mail):
ES_URL=http://localhost:9200 SELFTEST=true PYTHONPATH=src python -m watcher.main
```

## Betrieb
- **Robustheit:** Stimmt ein Feldname nicht (z.B. `ES_MESSAGE_FIELD`), reduziert sich die
  Aggregation automatisch (volle Aggregation → nur Levels → nur Total) statt auszufallen, und
  jede Stufe loggt, was dabei wegfällt; beim Start läuft eine **Probe**, die fehlende Logs/Felder
  sofort als WARN meldet — auch Fehler/Warnungen ohne Message-Templates (falsches
  `ES_MESSAGE_FIELD`: nicht gemappt liefert ES leere Buckets statt eines Fehlers). Reduziert wird
  nur bei **400**; Auth-Fehler (401/403), fehlender Index (404), Rate-Limit (429), 5xx und eine
  bis zur Gesamtzahl gescheiterte Leiter gelten als Fehler (Aggregat: „Wächter blind“;
  Zusatzprüfungen: übersprungen mit Warnung) statt als stilles Null-Fenster.
- **Healthcheck:** Der Loop schreibt regelmäßig einen Heartbeat; der Docker-Healthcheck
  (`healthcheck.py`) meldet `unhealthy`, wenn der Heartbeat veraltet ist.
- **Sauberes Herunterfahren:** `SIGTERM`/`SIGINT` brechen den langen Schlaf sofort ab
  (kein Warten bis zum nächsten Intervall).
- **Kostentransparenz:** Bei LLM-Aufrufen wird der Token-Verbrauch geloggt.

## CI / Deploy (tag-gated, wie die übrigen Repos)
- Push auf `main` → Build `:dev`. Git-Tag `vX.Y.Z` → Build `:latest` + `:X.Y.Z` (Watchtower zieht `:latest`).
  Andere Tags (z. B. `vorher-umbau`, `v1.2.3-rc1`) lösen keinen Build aus; ein `vX.Y.Z`-Tag, dessen Commit nicht
  auf `main` liegt, bricht vor dem Push ab (kein Branch-Stand als `:latest`).
- Tests laufen via GitHub Actions (`.github/workflows/test.yml`); `docker.yml` baut und pusht erst nach grünen
  Tests (eigener `test`-Job, Python 3.15 wie das Image) — auch beim Release-Tag.
- Image: `ghcr.io/kahalm/log-watcher`.

## Deploy (Docker, Homelab — turnkey)
**Eigenständiger Stack** (eigenes Bridge-Netz, kein gemeinsames Netz mit anderen Stacks). ES wird
über den **Host** erreicht: der ES-Container publisht `:9200`, und `compose.yaml` mappt
`host.docker.internal` (host-gateway) → `ES_URL=http://host.docker.internal:9200`.

Eine fertige `.env` liegt bei (`HTTP_PORT=8080`, **`DRY_RUN=true`** für sicheren Start). Nur einen **Alert-Kanal** eintragen:
```ini
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/…   # und/oder SMTP_*
# ANTHROPIC_API_KEY=sk-ant-…   # optional; ohne -> rein regelbasiert
# ANTHROPIC_API_KEY_2=sk-ant-… # optional; Ausweich bei leerem Guthaben des ersten
```
1. **Beobachten (kein Versand):** so wie geliefert starten und Logs prüfen:
   ```bash
   docker compose up -d && docker compose logs -f
   ```
2. **Scharf schalten:** in `.env` `DRY_RUN=false` → `docker compose up -d`.

`compose.yaml` zieht das CI-gebaute Image `ghcr.io/kahalm/log-watcher:latest` (kein lokaler Build nötig;
für lokal die `build:`-Zeile einkommentieren). **Tag-gated wie die übrigen Repos:** Tag `vX.Y.Z` → CI baut
`:latest` → Watchtower deployt. Health/Metrics: `:8080/healthz`, `/status`, `/metrics`.

## Weitere Features
- **Fingerprinting (8):** variable Teile (Zahlen/GUIDs/Hex/Quotes) werden normalisiert, sodass
  „timeout 30s/45s" als eine Signatur zählen.
- **Persistente First-seen (9):** eine Signatur gilt nur beim allerersten Auftreten als „neu".
- **Per-Index-Stille (10)** und **saisonale Baseline (7):** `BASELINE_MODE=previous|yesterday|last_week`.
- **LLM-Budget (11)** `LLM_MAX_CALLS_PER_DAY` + **Verdict-Cache (12)** `LLM_VERDICT_TTL_HOURS` → spart Calls.
- **Sample-Logs (14):** einige *redigierte* Beispielzeilen gehen an den LLM für die Ursachenanalyse —
  per Default aus dem Template-Feld, also ohne eingesetzte Werte (`LLM_SAMPLE_FIELD`, s.o.).
- **PII-Scrubbing (19):** `SCRUB_PII` entfernt E-Mails/IPv4+IPv6/Tokens, `Authorization: Basic …` und kurze
  `key=value`-Geheimnisse (Schlüssel wie `password`, `secret`, `token`, `apikey`, `auth`, `key`, auch
  `db_password`/`accessToken`) vor LLM/Mail/ES — auch aus den
  Signal-Details (Security-Alarme zeigen dann `<ip>` statt der Quell-IP; wer die IP im Alarm braucht,
  setzt `SCRUB_PII=false`).
- **HTTP (15/16):** `HTTP_PORT>0` → `/healthz`, `/status` (JSON), `/metrics` (Prometheus).
- **State-Schreibprobe:** vor dem Loop muss das Verzeichnis von `STATE_FILE`/`HEARTBEAT_FILE` beschreibbar
  sein, sonst Exit 1 mit Grund im Log. Scheitert ein Schreibzugriff im Betrieb (Platte voll), kommt je
  Ausfall eine ERROR-Zeile, `log_watcher_state_write_errors_total` zählt mit. Läuft der Container einmal
  nicht als root, gehört `./data` per `chown` dem Container-User.
- **Multi-Target (17):** `CONFIG_FILE=…yaml` überwacht mehrere Index-Gruppen **und mehrere
  Elasticsearch-Instanzen** aus EINEM Container — jedes Target hat eigenes `es_url` (+ `es_api_key`
  ODER `es_user`/`es_pass`); Reads/Alert-Index/Digest laufen je Target gegen dessen ES. State/
  Alerts/Cooldown sind pro Target getrennt (siehe `config.example.yaml`, dort auch ein
  auskommentierter Dienst-Heartbeat je Target am Beispiel `piratechess-api`).
- **Replay (18):** `REPLAY_FROM`/`REPLAY_TO` testet die Regeln über einen vergangenen Zeitraum (nur Log-Ausgabe).
- **Digest (4):** `DIGEST_ENABLED=true` schickt eine periodische Zusammenfassung (`DIGEST_HOUR_UTC`, `DIGEST_PERIOD_DAYS`).

## Erweiterbar
Generisch genug, um **beliebige** Stacks zu überwachen — `ES_INDICES` (und ggf. `ES_LEVEL_FIELD`/
`ES_MESSAGE_FIELD`) anpassen, oder mehrere Targets per `CONFIG_FILE`.
