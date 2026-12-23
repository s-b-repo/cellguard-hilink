# Multi-Team Cyber Operations Guide

CellGuard organizes cellular telemetry, passive modem auditing, validation, host engineering, threat modeling, playbooks, and forensics across every cybersecurity discipline inside one offline-ready dashboard (`dashboard.html`).

---

## 1. Overview & Live RF Telemetry (Cyan)

![Overview and Live RF Charts](screenshots/01-overview-rf.png)

- **KPI Scorecard Strip:** Instant status across Radio Mode, open Blue alerts, Red hardening score, Purple verified rules, nearby PLMN count, and White PII redaction status.
- **Live SVG Signal & Latency Charts:** Tracks **RSCP (dBm)**, **Ec/Io (dB)**, **API poll latency (ms)**, and **signal bars (0–5)** with zero external chart libraries.
- **Hidden HiLink Fields:** Surfaces `/api/device/signal` (`cell_id`, `sc`, `pci`, `rscp`, `ecio`, `rssi`, `sinr`) even when `/config/deviceinformation/config.xml` hides them in Huawei's stock WebUI.
- **CTI-Enriched PLMN Tower Scanner:** One-click live RF sweep (`POST /api/scan`) mapping raw numeric PLMNs to carrier names, countries, RATs, and anomaly notes.

---

## 2. Blue Team · SOC & Detection (Blue)

![Blue Team SOC Queue](screenshots/02-blue-soc.png)

- **Alert Triage Queue:** Filter by severity (`HIGH`, `MEDIUM`, `INFO`), hide acknowledged alerts, and attach persistent analyst notes (`POST /api/alerts/ack`).
- **12-Rule Coverage Matrix:** Maps every Blue Team detection rule to its HiLink API source, severity, description, and latest Purple Team verification timestamp.

---

## 3. Red Team · Passive Attack-Surface & Hardening Audit (Red)

![Red Team Passive Hardening Audit](screenshots/03-red-posture.png)

Strictly **passive and read-only** — evaluates your own modem's configuration without sending exploits or modifying device state:
- Scores the modem `0–100` (`Grade A–F`) across WebUI authentication (`login=0`), cleartext HTTP, legacy `WCDMA|GSM` radio exposure, UPnP, SIP ALG, Firewall, DMZ, SIM PIN lock (`PinOptState=0/258`), and exposed mode-switch WebUI endpoints.
- Includes a live searchable explorer of all **84 discovered HiLink `/api/` and `/config/` paths**.

---

## 4. Purple Team · Isolated Detection Validation (Purple)

![Purple Team Rule Validation](screenshots/04-purple-validation.png)

- Run any single scenario or **Run All Scenarios** (`POST /api/purple/simulate`) to validate:
  1. `rat_downgrade` (3G -> 2G forced downgrade)
  2. `code_mismatch_same_cell` (scrambling code / PCI spoof on identical Cell ID)
  3. `signal_jump` (+28 dB abrupt RSCP spike)
  4. `new_plmn_seen` (unexpected/test PLMN `00101` broadcast)
  5. `operator_change` (mid-session serving operator switch)
  6. `config_drift` (firewall disabled / DMZ enabled)
  7. `sms_count_increase` (standard SMS inbox delta)
- Runs inside a disposable `AnomalyEngine()` instance so live RF history and live SOC alerts are **never** polluted.

---

## 5. Green Team · DevSecOps, Engineering & Waydroid (Green)

![Green Team DevSecOps and Waydroid](screenshots/05-green-devsecops.png)

- Live checks for Linux kernel version, Wayland display (`WAYLAND_DISPLAY`), `binder_linux` availability/load status, Waydroid binary/image status, SQLite DB footprint, and interface packet counters (`eth1`, `wlan0`, `CloudflareWARP`, `waydroid0`).
- One-click **JSON State**, **CSV History**, and **SHA-256 Evidence** downloads plus copy-ready Waydroid bridge commands.

---

## 6. Yellow Team · Multi-Vector Threat Model (Yellow)

![Yellow Team Threat Model](screenshots/06-yellow-threat-model.png)

Maps live device and host posture across **5 concrete vectors**:
1. **RF / Air Interface (2G/3G)**
2. **SIM / UICC Boundary**
3. **USB & Host Kernel Bus**
4. **LAN / HiLink Management Plane**
5. **Host / Waydroid Container Boundary**

---

## 7. Orange Team · Playbooks, Glossary & CTI (Orange)

![Orange Team Playbooks and CTI](screenshots/07-orange-playbooks-cti.png)

- **Incident Response Playbooks (`PB-01` – `PB-04`):** Concrete triage steps for 3G -> 2G downgrades, test PLMNs, security config drift, and Type 0 SMS hardware limitations.
- **RF Metrics Field Reference:** Explains `RSCP`, `Ec/Io`, `RSRP`/`RSRQ`/`SINR`, `Cell ID`/`SC`, `PLMN`, and `RAT` ranges (including the `-145 dBm` / `-32 dB` no-service floor).
- **Searchable CTI PLMN Directory:** Offline MCC/MNC lookup table covering South African carriers (`65501`–`65538`) and 3GPP test networks (`00101`, `99999`).

---

## 8. White Team & DFIR · Governance, Diff & Forensics (White)

![White Team Governance and DFIR](screenshots/08-white-dfir-gov.png)

- **Privacy & Redaction Proof:** Verifies read-only scope and lists redacted identifier fields.
- **DFIR Snapshot-to-Snapshot Diff:** Pick any two historical snapshots (`#id -> #id`) to inspect exact changed telemetry fields side by side.
- **Chain-of-Custody Audit Log:** Timestamped record of every scan, passive audit, Purple validation, alert acknowledgement, and SHA-256 evidence export.

---

## 9. Waydroid / Mobile Responsive View

![Waydroid Mobile Viewport](screenshots/09-waydroid-mobile.png)

The dashboard adapts cleanly to mobile/Waydroid screen widths (`412x915`) with touch-friendly controls.

---

## 10. SMS · Inbox & Security Analyzer (Teal)

![SMS Inbox and Analyzer](screenshots/10-sms-inbox.png)

- Inspects modem SMS boxes (`GET /api/sms/messages`) with automated phishing/URL/shortcode risk heuristics (`analyze_sms_message`), SMSC carrier matching, and explicit disclosure that Type 0 (silent) SMS is discarded inside stock HiLink baseband.

---

## 11. SIM · UICC Lab (Pink)

![SIM and UICC Lab](screenshots/11-sim-uicc-lab.png)

- Performs structural IMSI (MCC/MNC/MSIN), ICCID (MII/CC/Issuer + Luhn check), and IMEI TAC decoding while masking subscriber identifiers (`mask_identifier`), plus registration state, PIN/PUK retry counters, and SIM phonebook inspection (`GET /api/sim/inspect`).
