# Anonymous-Voiced Walkthrough Script

Full narration transcript and chapter timeline for [`media/cellguard-walkthrough.mp4`](../media/cellguard-walkthrough.mp4) and [`media/cellguard-walkthrough.mp3`](../media/cellguard-walkthrough.mp3).

> **Voice profile:** Synthesized neural narration processed through an offline formant/pitch-masked anonymous voice DSP chain (no human voice recording) over a subtle procedural dark ambient bed.

## CHAPTER 01 · ORIGIN — From One USB Question to a Cyber Operations Center (`00:00`)
- **Prompt / Context:** `Prompt 1 & 2: "can my dongle connect to cell towers" / "its in usb connected to nothing"`

> Welcome to the CellGuard HiLink briefing. Everything you are about to see started with one simple question: can this USB dongle connect to cell towers when it is plugged into nothing else? On Linux, lsusb reported Huawei device 12d1 colon 14dc bound to the cdc_ether driver as interface eth1. No external cable was needed because cellular modems use built-in internal antennas, and eth1 is a virtual USB network link. The only reason Linux could not talk to the modem was that NetworkManager had auto-applied an existing static profile on 10.77.0.1. By adding a separate non-default DHCP profile, we reached the modem at 192.168.8.1 while keeping Wi-Fi as the primary route.

## CHAPTER 02 · DISCOVERY — Read-Only API Inspection & The E3531 Plot Twist (`00:51`)
- **Prompt / Context:** `Prompt 3: "/goal reverse its and do stringray detection type 0 sms and connect to waydroid"`

> The next prompt launched an autonomous goal: reverse-inspect the dongle, build Stingray and Type 0 SMS detection, and connect it to Waydroid. The moment we queried api device information, we hit a major discovery. Even though lsusb labeled the shared USB ID as an E3372 LTE modem, the actual hardware is a Huawei E3531 running 3G WCDMA and 2G GSM only, with no 4G LTE radio. Next, we noticed the modem served its WebUI JavaScript gzip-compressed. Decompressing those assets uncovered 84 API and configuration endpoints, including signal metrics hidden by the stock interface. A live over-the-air PLMN scan confirmed the radio is alive, detecting three nearby 3G towers: Vodacom 65501, Telkom 65502, and Telkom 65505.

## CHAPTER 03 · HONESTY & PIVOT — Honest Type 0 SMS Limits & The Full-Cyber GUI Pivot (`01:50`)
- **Prompt / Context:** `Prompt 4 & 5: "can we modify it the gui..." -> "do 1 and add every part of cyber... red blue green and other fields"`

> Good security engineering means being honest about hardware limits. Under 3GPP specification 23.040, Type 0 silent SMS messages are acknowledged and discarded inside the modem baseband before reaching the HiLink HTTP layer. Because the E3531 uses a HiSilicon chipset instead of Qualcomm DIAG, stock firmware cannot expose silent SMS or A5/0 ciphering frames. Rather than risking a bricked modem with custom firmware flashes, the user chose Option 1: a completely custom host-side GUI expanded to cover every discipline of cybersecurity — Red, Blue, Purple, Green, Yellow, Orange, White, CTI, and DFIR — all strictly read-only.

## CHAPTER 04 · OVERVIEW & RF — Overview Dashboard, Live SVG RF Charts & Tower Scanner (`02:38`)
- **Prompt / Context:** `Tab 1 · Overview & RF Telemetry (Zero External Dependencies)`
- **Visual:** [`docs/screenshots/01-overview-rf.png`](screenshots/01-overview-rf.png)

> Here is the live CellGuard Cyber Operations Center. At the top, six live KPI scorecards summarize radio mode, open Blue Team alerts, Red Team hardening score, Purple Team verification coverage, nearby PLMNs, and White Team PII redaction. Below that, native SVG charts plot RSCP and Ec/Io signal strength alongside API poll latency and signal bars with zero external libraries. The middle cards unlock the hidden signal fields that Huawei's stock interface hides, while the bottom table enriches live PLMN scans with carrier intelligence.

## CHAPTER 05 · BLUE TEAM — Blue Team SOC · 12 Anomaly Rules & Alert Triage (`03:15`)
- **Prompt / Context:** `Tab 2 · Blue Team Detection Engine & Analyst Queue`
- **Visual:** [`docs/screenshots/02-blue-soc.png`](screenshots/02-blue-soc.png)

> Switching to the Blue Team SOC view. CellGuard runs twelve stateful heuristic rules on every polling cycle: 3G to 2G downgrade alerts, scrambling code mismatches on identical Cell IDs, abrupt twenty-decibel signal spikes that safely ignore the minus 145 dBm floor, non-public test PLMN detection, SIM state transitions, and modem security configuration drift. Analysts can filter by severity, acknowledge events, attach investigation notes, and inspect live coverage across every rule.

## CHAPTER 06 · RED TEAM — Red Team · Passive Attack-Surface & Hardening Audit (`03:50`)
- **Prompt / Context:** `Tab 3 · Strictly Read-Only Posture Scoring (Live Score: 30/100 · Grade F)`
- **Visual:** [`docs/screenshots/03-red-posture.png`](screenshots/03-red-posture.png)

> In the Red Team tab, CellGuard performs a passive, non-destructive attack-surface audit of the dongle itself. Against our live E3531, it scores thirty out of one hundred, Grade F — flagging unauthenticated WebUI access where login equals zero, cleartext HTTP management, legacy 2G and 3G radio exposure, enabled UPnP and SIP ALG, disabled SIM PIN lock, and hidden USB mode-switch endpoints — while confirming the main firewall, DMZ, and NAT checks pass. Beside the score sits a live searchable catalog of all 84 discovered endpoints.

## CHAPTER 07 · PURPLE TEAM — Purple Team · Isolated Synthetic Rule Validation (`04:30`)
- **Prompt / Context:** `Tab 4 · 1-Click Detection Assurance Without Polluting Live Telemetry`
- **Visual:** [`docs/screenshots/04-purple-validation.png`](screenshots/04-purple-validation.png)

> How do you know your cellular anomaly alerts actually work before an incident happens? That is Purple Team's job. With one click, CellGuard runs seven synthetic scenarios — including a forced 3G to 2G downgrade, a scrambling-code mismatch, a 28-decibel signal spike, a rogue 00101 test network broadcast, and a sudden firewall disable — inside a completely isolated engine instance. Every scenario passes and logs to the validation history without polluting a single real RF snapshot.

## CHAPTER 08 · GREEN TEAM & WAYDROID — Green Team · DevSecOps, Host Health & Waydroid Bridge (`05:05`)
- **Prompt / Context:** `Tab 5 · Kernel, Wayland, WARP Routing, Exports & Mobile Waydroid UI`
- **Visual:** [`docs/screenshots/05-green-devsecops.png`](screenshots/05-green-devsecops.png)

> The Green Team DevSecOps tab monitors the host pipeline itself: Linux kernel version, Wayland session, binder_linux availability, SQLite footprint, and live packet counters across eth1, wlan0, CloudflareWARP, and waydroid0. Because Waydroid has no native hardware cellular RIL or Qualcomm DIAG passthrough, CellGuard collects telemetry on Linux and renders a responsive mobile interface directly inside Waydroid's browser over the host bridge, shown on the right, alongside one-click JSON and CSV exports.

## CHAPTER 09 · YELLOW TEAM — Yellow Team · 5-Vector Security Architecture (`05:40`)
- **Prompt / Context:** `Tab 6 · Live Threat Model Across Every Hardware & Network Boundary`
- **Visual:** [`docs/screenshots/06-yellow-threat-model.png`](screenshots/06-yellow-threat-model.png)

> The Yellow Team tab turns live device state into a living five-vector threat model. It maps threats and active mitigations across the RF air interface, the SIM and UICC boundary, the USB CDC-Ethernet host bus, the HiLink HTTP management plane, and the Waydroid container boundary — keeping architecture and runtime reality permanently aligned.

## CHAPTER 10 · ORANGE TEAM & CTI — Orange Team · Incident Playbooks, RF Glossary & CTI (`06:03`)
- **Prompt / Context:** `Tab 7 · Actionable Runbooks & Offline PLMN Intelligence Directory`
- **Visual:** [`docs/screenshots/07-orange-playbooks-cti.png`](screenshots/07-orange-playbooks-cti.png)

> The Orange Team view bridges telemetry and human understanding. It pairs four concrete response playbooks with a cellular RF metrics glossary explaining RSCP, Ec/Io, and modem floor values, plus an offline Cyber Threat Intelligence directory that maps raw numeric PLMNs like 65505 to Telkom South Africa and flags test codes like 00101 immediately.

## CHAPTER 11 · WHITE TEAM & DFIR — White Team & DFIR · Governance, Diff & SHA-256 Evidence (`06:29`)
- **Prompt / Context:** `Tab 8 · Privacy Proof, Forensic Snapshot Diff & Chain-of-Custody Log`
- **Visual:** [`docs/screenshots/08-white-dfir-gov.png`](screenshots/08-white-dfir-gov.png)

> Finally, the White Team and DFIR view delivers governance and forensic rigor. It proves read-only scope and automatic redaction of IMEI, IMSI, ICCID, serial numbers, and MAC addresses. Investigators can diff any two historical snapshots field by field, inspect the chain-of-custody audit log, and export a canonical JSON evidence bundle stamped with a SHA-256 integrity digest.

## CHAPTER 12 · OPEN SOURCE — Zero Dependencies · Verified Tests · Ready on GitHub (`06:57`)
- **Prompt / Context:** `Prompt 6: "make this a github repo and detailed docs with screen shots and... anonymous voice"`

> The entire CellGuard HiLink suite runs on Python's standard library with zero external runtime dependencies, backed by eight passing automated unit and HTTP integration tests, detailed Markdown documentation, nine high-resolution screenshots, and an interactive Waydroid setup script. Clone the repository, bring up eth1 without touching your default route, launch cellguard dot py with dash-dash serve, and take control of your cellular visibility. Stay defensive.
