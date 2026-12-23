# Architecture

CellGuard is a zero-dependency Python 3 + SQLite + single-file HTML/SVG operations suite that communicates strictly **read-only** over HTTP with a Huawei HiLink USB modem (`192.168.8.1`).

## System Topology

```mermaid
flowchart LR
    TOWERS["Nearby Cell Towers<br/>(2G GSM / 3G WCDMA)"] -. RF Air Interface .-> MODEM["Huawei E3531 HiLink<br/>USB 12d1:14dc · 192.168.8.1"]
    MODEM <-- "USB CDC-Ethernet (cdc_ether)<br/>eth1 · 192.168.8.100/24<br/>never-default=yes" --> POLLER["cellguard.py<br/>HiLinkReader (Read-Only)"]
    POLLER --> ENGINE["AnomalyEngine<br/>12 Blue Team Rules"]
    POLLER --> AUDIT["cyber_intel.py<br/>Red Audit · CTI · Threat Model"]
    ENGINE --> DB[("SQLite<br/>cellguard.db")]
    AUDIT --> DB
    DB --> HTTP["ThreadingHTTPServer<br/>127.0.0.1:8787 or waydroid0"]
    HTTP --> DESKTOP["Linux Browser"]
    HTTP --> WAYDROID["Waydroid Container<br/>(waydroid0 bridge)"]
    WLAN["Host Wi-Fi (wlan0)<br/>+ CloudflareWARP"] -. Primary Internet Route .-> DESKTOP
```

## Core Components

### 1. Read-Only HiLink Collector (`HiLinkReader` in `cellguard.py`)
- Acquires session cookie and CSRF token from `GET /api/webserver/SesTokInfo` (`SesInfo` + `TokInfo`).
- Automatically handles `gzip`-compressed responses served by Huawei's embedded HTTP server.
- Polls device identity, radio status, hidden `/api/device/signal` fields, `/api/net/signal-para` (`Rscp`, `Ecio`), current PLMN, traffic stats, SMS counters, and (every 60s or on demand) security posture endpoints (`/api/security/*`, `/api/pin/*`, `/config/global/config.xml`).
- **Strict PII Redaction:** Subscriber/device identifiers (`IMEI`, `IMSI`, `ICCID`, `MSISDN`, `SerialNumber`, `MacAddress1`, `MacAddress2`) are never stored in SQLite, never sent to the dashboard, and never written to exported JSON/CSV/evidence bundles — only boolean presence flags (`has_imsi`, `has_imei`) are retained.
- **Single-Flight RF Scan Lock:** On-demand `/api/net/plmn-list` scans run in a background worker protected by a non-blocking lock (`HTTP 409` if a scan is already active) so ~25-second RF sweeps never stall the UI.

### 2. Stateful Blue Team Anomaly Engine (`AnomalyEngine`)
Evaluates consecutive snapshots against 12 defensive rules:
- Radio & cell integrity: `rat_downgrade`, `cell_id_change`, `code_mismatch_same_cell`, `operator_change`, `roaming_active`, `signal_jump` (ignoring the `-145 dBm` no-service floor).
- Over-the-air PLMN intelligence: `new_plmn_seen`, `plmn_disappeared`, `test_plmn_detected` (`001xx` / `999xx`).
- Modem security & SIM state: `config_drift`, `sim_state_change`, `sms_count_increase`.

### 3. Cyber Intelligence & Forensic Engine (`cyber_intel.py`)
- **Red Team Passive Auditor:** Scores live modem configuration against 11 security/posture checks (`0–100`, Grade `A–F`).
- **Purple Team Isolated Validator:** Instantiates a fresh `AnomalyEngine()` per synthetic scenario (`PURPLE_SCENARIOS`), guaranteeing zero contamination of live snapshots or live SOC alerts.
- **Yellow Team Threat Model:** Dynamically maps live modem/host properties onto 5 attack-surface vectors.
- **Orange Team Playbooks & CTI:** Enriches raw PLMN numeric codes (e.g., `65505` -> `Telkom SA Ltd`) and SMSC numbers (`+27831000113` -> MTN South Africa).
- **Green Team Host Health:** Reads `/sys/class/net/*`, kernel version, Wayland display, `binder_linux` module status, and Waydroid installation state.
- **White Team Evidence Packager:** Serializes canonical JSON (`sort_keys=True`) and computes a `SHA-256` manifest digest for chain-of-custody verification.

## SQLite Schema (`cellguard.db`)

| Table | Purpose |
| --- | --- |
| `snapshots` | Redacted JSON telemetry snapshots ordered by auto-increment `id` and UTC timestamp `ts` |
| `alerts` | Blue Team alerts with `severity`, `rule`, `message`, `acked` flag, and analyst `note` |
| `audits` | Red Team passive hardening audit snapshots recorded on score change or manual run |
| `purple_runs` | Isolated synthetic validation history (`scenario_id`, `expected_rule`, `passed`) |
| `audit_log` | White Team chain-of-custody log covering scans, audits, simulations, acks, and exports |

## Network & Routing Isolation

On Kali/Linux hosts running `NetworkManager` and `CloudflareWARP`:
1. The Huawei HiLink modem attaches via `cdc_ether` as `eth1` and runs a DHCP server on `192.168.8.1/24`.
2. CellGuard uses a dedicated non-default NetworkManager profile:
   ```bash
   nmcli connection add type ethernet ifname eth1 con-name huawei-e3372-hilink \
     autoconnect no ipv4.method auto ipv4.never-default yes \
     ipv4.ignore-auto-dns yes ipv6.method disabled
   nmcli connection up huawei-e3372-hilink
   ```
3. `ipv4.never-default yes` ensures `wlan0` keeps the primary internet route while `192.168.8.0/24` stays directly reachable over `eth1` (and is excluded from CloudflareWARP's policy routing table `65743`).
