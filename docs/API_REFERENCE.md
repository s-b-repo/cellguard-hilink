# API Reference

## CellGuard Local HTTP API

Default bind: `http://127.0.0.1:8787` (never bind to `0.0.0.0` on untrusted networks; use the `waydroid0` bridge IP for Waydroid access).

### Read Endpoints (`GET`)

| Endpoint | Description |
| --- | --- |
| `GET /` | Serves the single-file offline dashboard (`dashboard.html`) |
| `GET /api/state` | Returns `snapshot_count`, `scan_in_progress`, `latest` redacted snapshot, CTI-enriched `latest_plmns`, Red Team `audit`, `rule_coverage`, and `alerts` |
| `GET /api/history?limit=120` | Time-series array (`id`, `ts`, `rscp`, `ecio`, `signal_icon`, `network_gen`, `network_type`, `work_mode`, `latency_ms`, `cell_id`, `plmn_count`) |
| `GET /api/sms/messages?box=all` | Cached/live read-only SMS messages across Local & SIM boxes (`box=1..7` or `all`), counts, SMSC carrier, encoding & URL annotations |
| `GET /api/sim/inspect` | Read-only SIM/UICC forensic report (structural IMSI/ICCID decode with PII masked, `SimStatus` diagnosis, unlocked `EF_ADN` phonebook, APN profiles, 3GPP EF map, HiLink capability matrix) |
| `GET /api/cyber` | Returns Yellow threat model, Orange playbooks/glossary, CTI PLMN directory, Purple scenarios/history, and White privacy proof + audit log |
| `GET /api/green/host` | Host kernel, Wayland session, `binder_linux`, Waydroid status, network interface counters, and SQLite DB size |
| `GET /api/sms/messages?box=1` | Returns SMS inbox/sent/draft messages with security analysis (phishing/URL/shortcode heuristics) and SMSC metadata |
| `GET /api/sim/inspect` | Returns masked structural SIM/UICC/IMSI/ICCID/IMEI decode, Luhn check, PIN/lock status, and SIM phonebook metadata |
| `GET /api/dfir/diff?a=6&b=14` | Field-by-field diff between two snapshot IDs (defaults to the latest two snapshots) plus recent snapshot IDs |
| `GET /api/export/json` | Downloadable full state JSON (`cellguard-state.json`) |
| `GET /api/export/csv` | Downloadable history CSV (`cellguard-history.csv`, up to 500 points) |
| `GET /api/export/evidence` | Downloadable canonical JSON bundle with top-level `manifest.digest` (`SHA-256`) and audit-log entry |

### Interactive Actions (`POST`)

| Endpoint | Request Body | Description |
| --- | --- | --- |
| `POST /api/scan` | *(empty)* | Starts a non-blocking read-only `/api/net/plmn-list` RF scan (`202` started, `409` already running, `503` if no live modem reader) |
| `POST /api/audit/run` | *(empty)* | Forces fresh read-only security posture reads and recalculates the Red Team hardening score |
| `POST /api/purple/simulate` | `{"scenario_id": "all"}` or specific scenario ID | Runs isolated synthetic rule validation against a fresh `AnomalyEngine` and logs pass/fail to `purple_runs` |
| `POST /api/alerts/ack` | `{"id": 1, "acked": true, "note": "..."}` | Acknowledges/reopens a Blue Team alert and saves an optional analyst note |
| `POST /api/sms/refresh` | *(empty)* | Refreshes SMS inbox/counters from the modem and updates security analysis |
| `POST /api/sim/refresh` | *(empty)* | Refreshes structural SIM/UICC inspection report (PII-masked) |
| `POST /api/sms/refresh` | `{}` or `{"boxes": [1, 5]}` | Pulls fresh read-only SMS messages from Local & SIM boxes via `/api/sms/sms-list` without modifying read flags |
| `POST /api/sim/refresh` | `{}` | Runs a fresh live read-only SIM/UICC deep inspection (IMSI/ICCID decode, `EF_ADN`, APN profiles, STK/USSD/CBS/vSIM/OTA capability probe) |

---

## Huawei E3531 HiLink Read-Only Endpoints Used

CellGuard issues **only read-only requests** to `http://192.168.8.1` (`GET`, plus HiLink's read-only parameterized query `POST`s `/api/sms/sms-list` and `/api/pb/pb-list` — never write, delete, send, or mode-switch calls):

| HiLink Endpoint | Purpose in CellGuard |
| --- | --- |
| `/api/webserver/SesTokInfo` | Acquires `SessionID` cookie and `__RequestVerificationToken` header |
| `/api/device/information` | Model (`E3531`), hardware/firmware/WebUI versions, `supportmode`, `workmode` (PII fields discarded) |
| `/api/monitoring/status` | Service/SIM/roaming status, signal icon, `CurrentNetworkType` / `CurrentNetworkTypeEx` |
| `/api/device/signal` | Hidden serving-cell metrics (`cell_id`, `sc`, `pci`, `rscp`, `ecio`, `rssi`, `sinr`, `rsrp`, `rsrq`) |
| `/api/net/signal-para` | 3G radio parameters (`Rscp`, `Ecio`) |
| `/api/net/current-plmn` | Registered operator name, numeric PLMN, state, and RAT |
| `/api/net/plmn-list` | Live over-the-air RF sweep of visible networks (~20–30s) |
| `/api/monitoring/check-notifications` | Unread SMS counter and storage-full flag |
| `/api/sms/sms-count` | Standard inbox/unread counters and Local/SIM slot capacity |
| `POST /api/sms/sms-list` | Read-only SMS message list query across Local (`1–4`) and SIM (`5–7`) boxes (never calls `set-read` or `delete-sms`) |
| `/api/pb/pb-count` & `POST /api/pb/pb-list` | Hidden SIM `EF_ADN` (`SaveType=1`) and Local (`SaveType=0`) phonebook capacity & contact reader |
| `/api/dialup/profiles` | Auto-matched carrier APN profiles loaded for the inserted SIM |
| `/api/monitoring/traffic-statistics` | Aggregate RX/TX byte counters and connect duration |
| `/api/security/firewall-switch`, `dmz`, `upnp`, `sip`, `nat` | Read-only security posture checks for Red Team audit & `config_drift` |
| `/api/dhcp/settings`, `/api/pin/status`, `/api/pin/simlock` | DHCP, SIM state, PIN lock, and SIM lock status |
| `/api/sms/config`, `/api/global/module-switch`, `/config/global/config.xml` | SMSC carrier check, enabled module flags, and WebUI login flag |

The full list of **84** `/api/` and `/config/` paths extracted from the modem's gzip-compressed WebUI JavaScript is stored in [`examples/discovered_endpoints.json`](../examples/discovered_endpoints.json).
