# CellGuard HiLink — Cyber Operations Center for Huawei USB Modems

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-39c5cf?style=flat-square)](https://www.python.org/)
[![Dependencies: None](https://img.shields.io/badge/dependencies-stdlib%20only-3fb950?style=flat-square)](#quick-start)
[![Mode: Read-Only](https://img.shields.io/badge/modem%20mode-strict%20read--only-58a6ff?style=flat-square)](docs/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-bc8cff?style=flat-square)](LICENSE)

**Zero-brick-risk cellular anomaly monitor, live RF signal plotter, tower/PLMN scanner, and full multi-team cybersecurity operations suite** built from live read-only inspection of a Huawei HiLink USB dongle (`12d1:14dc` / Huawei **E3531** `CU1E3131IM`).

Runs completely offline with Python's standard library + SQLite + a single responsive HTML/SVG dashboard designed for both Linux desktop and **Waydroid**.

---

## Anonymous-Voiced Walkthrough Video & Narration

Watch or listen to the full narrated walkthrough covering the entire prompt-to-product journey, hardware discoveries, every cyber-team tab, and honest cellular security limits — voiced by a synthesized anonymous cyber narrator:

- **HD Walkthrough Video (1080p MP4 with prompt cards, live screenshots & captions):** [`media/cellguard-walkthrough.mp4`](media/cellguard-walkthrough.mp4)
- **Standalone Anonymous Voiceover (MP3):** [`media/cellguard-walkthrough.mp3`](media/cellguard-walkthrough.mp3)
- **Subtitles (SRT):** [`media/cellguard-walkthrough.srt`](media/cellguard-walkthrough.srt)
- **Full Timestamped Script:** [`docs/WALKTHROUGH_SCRIPT.md`](docs/WALKTHROUGH_SCRIPT.md)

---

## Live Dashboard Preview

### Overview & Live RF Charts (Cyan)
Real-time SVG signal charts (**RSCP**, **Ec/Io**, **API poll latency**, **signal bars**), unhidden `/api/device/signal` telemetry, live CTI-enriched `/api/net/plmn-list` tower scanner, and multi-team KPI scorecards:

![CellGuard Overview and Live RF Charts](docs/screenshots/01-overview-rf.png)

### Every Cybersecurity Discipline in One Console

| Team / Field | What It Does in CellGuard | Screenshot |
| --- | --- | --- |
| **SMS · Inbox** | Read-only SMS reader across all Local flash & SIM `EF_SMS` boxes (`1–7`), HTML/XML entity decode, GSM-7/UCS-2 detection, URL/shortcode flags (`--read-sms`) | Live UI tab |
| **SIM · UICC Lab** | Structural 3GPP E.212 IMSI & ITU-T E.118 ICCID decode (with PII masked), `SimStatus` diagnosis, unlocked hidden SIM `EF_ADN` phonebook, carrier APN profiles, 3GPP TS 31.102 EF map & 3-tier reverse-engineering guide (`--inspect-sim`) | Live UI tab |
| **Blue Team · SOC** | 12 stateful cellular & config-drift anomaly rules, severity filter, alert ack + analyst notes, coverage matrix | [`02-blue-soc.png`](docs/screenshots/02-blue-soc.png) |
| **Red Team · Posture** | Read-only hardening audit (`0–100`, Grade `A–F`) across auth, HTTP, legacy 2G/3G RF, UPnP, SIP ALG, Firewall, DMZ, SIM PIN + searchable 84-endpoint catalog | [`03-red-posture.png`](docs/screenshots/03-red-posture.png) |
| **Purple Team · Validation** | Isolated synthetic simulator running 7 attack/anomaly scenarios to prove Blue rules fire without polluting live RF history | [`04-purple-validation.png`](docs/screenshots/04-purple-validation.png) |
| **Green Team · DevSecOps** | Kernel, Wayland, `binder_linux`, Waydroid readiness, interface packet counters (`eth1`, `wlan0`, `CloudflareWARP`, `waydroid0`), JSON/CSV exports | [`05-green-devsecops.png`](docs/screenshots/05-green-devsecops.png) |
| **Yellow Team · Threat Model** | Live 5-vector security architecture (RF Air, SIM/UICC, USB/Host Bus, LAN/HiLink API, Host/Waydroid Boundary) | [`06-yellow-threat-model.png`](docs/screenshots/06-yellow-threat-model.png) |
| **Orange Team · Playbooks & CTI** | Incident response runbooks (`PB-01`–`PB-04`), RF metrics glossary, offline MCC/MNC PLMN directory (`655xx` + test PLMNs) | [`07-orange-playbooks-cti.png`](docs/screenshots/07-orange-playbooks-cti.png) |
| **White Team · DFIR & Gov** | PII redaction proof, snapshot-to-snapshot forensic diff viewer, chain-of-custody audit log, SHA-256 evidence bundle export | [`08-white-dfir-gov.png`](docs/screenshots/08-white-dfir-gov.png) |
| **Waydroid Mobile View** | Touch-friendly responsive viewport served over the `waydroid0` host bridge | [`09-waydroid-mobile.png`](docs/screenshots/09-waydroid-mobile.png) |
| **SMS · Inbox Analyzer** | Exposes hidden `sms_enabled=1` inbox with automated URL/phishing/shortcode security scoring & SMSC lookup | [`10-sms-inbox.png`](docs/screenshots/10-sms-inbox.png) |
| **SIM · UICC Lab** | Structural IMSI/ICCID/IMEI decode (Luhn-checked & masked), SIM registration state, PIN/PUK counters & phonebook | [`11-sim-uicc-lab.png`](docs/screenshots/11-sim-uicc-lab.png) |

<details>
<summary><strong>Click to expand all cyber-team screenshots</strong></summary>

#### Blue Team · SOC & Alert Triage
![Blue Team SOC](docs/screenshots/02-blue-soc.png)

#### Red Team · Passive Hardening Audit & 84-Endpoint Surface
![Red Team Posture](docs/screenshots/03-red-posture.png)

#### Purple Team · Isolated Rule Validation Suite
![Purple Team Validation](docs/screenshots/04-purple-validation.png)

#### Green Team · DevSecOps & Waydroid Bridge Health
![Green Team DevSecOps](docs/screenshots/05-green-devsecops.png)

#### Yellow Team · 5-Vector Threat Model
![Yellow Team Threat Model](docs/screenshots/06-yellow-threat-model.png)

#### Orange Team · Playbooks, RF Glossary & CTI Directory
![Orange Team Playbooks and CTI](docs/screenshots/07-orange-playbooks-cti.png)

#### White Team & DFIR · Governance, Diff & Chain of Custody
![White Team DFIR](docs/screenshots/08-white-dfir-gov.png)

#### Waydroid / Mobile Viewport
![Waydroid Mobile View](docs/screenshots/09-waydroid-mobile.png)

#### SMS · Inbox & Security Analyzer
![SMS Inbox](docs/screenshots/10-sms-inbox.png)

#### SIM · UICC Lab
![SIM UICC Lab](docs/screenshots/11-sim-uicc-lab.png)

</details>

---

## Real Hardware Discoveries (Huawei E3531 vs. `lsusb`)

Although Linux `lsusb` labels USB ID `12d1:14dc` as an **E3372 LTE** dongle, probing `/api/device/information` directly on `192.168.8.1` proved the hardware is actually a **Huawei E3531**:

- **Hardware / Firmware:** `CU1E3131IM` · Firmware `22.521.23.00.00` · WebUI `17.100.08.02.1232`
- **Radio Support:** `WCDMA|GSM` (**3G/2G only — no 4G LTE**)
- **Hidden Telemetry Unlocked:** Huawei's `/config/deviceinformation/config.xml` hides `cell_id`, `sc`, `pci`, `rscp`, `ecio`, `rssi`, and `sinr` in the stock WebUI (`0`), yet `/api/device/signal` and `/api/net/signal-para` return live XML values.
- **Live Over-the-Air Tower Scan:** `/api/net/plmn-list` detected 3 live 3G networks (`65501` Vodacom-SA, `65502` TelkomSA, and `65505` Telkom SA Ltd) even while `workmode` reported `NO SERVICE`.
- **Passive Posture Findings (Score `30/100 · Grade F`):** Unauthenticated WebUI (`login=0`), cleartext HTTP, legacy 2G/3G RF hardware, `UpnpStatus=1`, `SipStatus=1`, SIM PIN disabled (`PinOptState=258`), and hidden mode-switch WebUI endpoints (`/html/switchDebugMode.html` / `/js/switchmode.js`), while Firewall (`1`), DMZ (`0`), and NAT (`1`) pass.

See [`docs/HARDWARE_NOTES.md`](docs/HARDWARE_NOTES.md) and [`docs/PROMPT_JOURNEY.md`](docs/PROMPT_JOURNEY.md) for the full technical write-up.

---

## Honest Security & Hardware Limits

- **No Type 0 (Silent) SMS Detection on Stock HiLink:** Per **3GPP TS 23.040**, Type 0 SMS (`TP-PID = 0x40`) is silently acknowledged and discarded inside the modem baseband before reaching `/api/sms/sms-count` or `/api/sms/sms-list`. Because the E3531 uses a **HiSilicon Balong** chipset (not Qualcomm `DIAG`), genuine Type 0 SMS and `A5/0` L2/L3 ciphering observation require a rooted Qualcomm Android handset (SnoopSnitch / QCSuper / SCAT) or a passive SDR receiver.
- **No Waydroid Baseband/RIL Passthrough:** Waydroid shares the Linux kernel without an Android cellular RIL or `/dev/diag`. CellGuard runs collection on Linux and serves the dashboard to Waydroid cleanly over `waydroid0`.
- **Strict Read-Only & Privacy-First:** CellGuard never flashes firmware, never posts to `/api/device/mode`, never sends SMS, and strips `IMEI`, `IMSI`, `ICCID`, `MSISDN`, `SerialNumber`, and `MAC` addresses before storing or exporting data.

---

## Quick Start

### 1. Connect to the Huawei HiLink Modem Without Hijacking Your Default Route
```bash
nmcli connection add type ethernet ifname eth1 con-name huawei-e3372-hilink \
  autoconnect no ipv4.method auto ipv4.never-default yes \
  ipv4.ignore-auto-dns yes ipv6.method disabled
nmcli connection up huawei-e3372-hilink
```

### 2. Run the Test Suite
```bash
python3 -m unittest discover -p 'test_*.py' -v
```

### 3. Launch the Cyber Operations Center
```bash
python3 cellguard.py \
  --serve --bind 127.0.0.1 --port 8787 \
  --db cellguard.db \
  --interval 10 --scan-once --scan-every 30
```
Open **`http://127.0.0.1:8787/`** in your browser.

### 3b. Read SMS & Inspect SIM/UICC Directly from CLI (Read-Only)
```bash
# Read all Local & SIM SMS boxes without altering unread status
python3 cellguard.py --read-sms --db cellguard.db

# Run full SIM/UICC structural decode, EF_ADN phonebook dump, APN profiles & EF visibility audit
python3 cellguard.py --inspect-sim --db cellguard.db
```

### 4. Optional: Probe a New HiLink Modem (Read-Only)
```bash
python3 probe_hilink.py --base-url http://192.168.8.1 --out-dir probe_out --dump-webui
```

### 5. Optional: Open Inside Waydroid
```bash
./setup_waydroid.sh
# Then bind CellGuard to your waydroid0 bridge IP (typically 192.168.240.1):
python3 cellguard.py --serve --bind 192.168.240.1 --port 8787 --scan-once --scan-every 30
waydroid app intent android.intent.action.VIEW http://192.168.240.1:8787/
```

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System topology, SQLite schema, PII redaction, and WARP/NetworkManager routing
- [`docs/CYBER_TEAMS.md`](docs/CYBER_TEAMS.md) — Visual guide to every cyber discipline tab and feature
- [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) — Complete CellGuard REST API and Huawei HiLink read-only endpoints
- [`docs/HARDWARE_NOTES.md`](docs/HARDWARE_NOTES.md) — E3531 vs. E3372 analysis, hidden metrics, and Type 0 SMS limits
- [`docs/WAYDROID_SETUP.md`](docs/WAYDROID_SETUP.md) — Waydroid installation, `waydroid0` bridge, and RIL limits
- [`docs/PROMPT_JOURNEY.md`](docs/PROMPT_JOURNEY.md) — Full prompt-by-prompt evolution of the project
- [`docs/WALKTHROUGH_SCRIPT.md`](docs/WALKTHROUGH_SCRIPT.md) — Full narration script for the anonymous-voiced walkthrough

## Repository Layout

```text
.
├── cellguard.py                  # Poller, 12-rule Blue engine, Purple simulator, HTTP server
├── cyber_intel.py                # CTI directory, Red auditor, Yellow threat model, Orange playbooks, White SHA-256 bundler
├── dashboard.html                # Offline-ready responsive multi-team cyber dashboard
├── probe_hilink.py               # Read-only HiLink API & gzip WebUI asset enumerator
├── setup_waydroid.sh             # Interactive Waydroid + binder_linux setup helper
├── test_cellguard.py             # Unit & end-to-end HTTP integration tests
├── examples/
│   └── discovered_endpoints.json # Sanitized list of 84 E3531 HiLink endpoints
├── docs/                         # Detailed guides + 9 high-res screenshots
└── media/                        # Anonymous-voiced 1080p walkthrough video, MP3, and SRT captions
```
