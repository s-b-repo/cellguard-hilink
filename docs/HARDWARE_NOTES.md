# Hardware & RF Notes (Huawei E3531 vs. E3372)

## Why `lsusb` Said "E3372"

Huawei reuses USB ID `12d1:14dc` across multiple HiLink CDC-Ethernet dongles after `usb_modeswitch` transitions them out of initial mass-storage ID `12d1:1f01`. The Linux `usb.ids` database labels `12d1:14dc` generically as `Huawei Technologies Co., Ltd. E3372 LTE/UMTS/GSM HiLink Modem/Networkcard`.

Querying `/api/device/information` directly on `192.168.8.1` revealed the actual hardware:

| Property | Observed Value | Significance |
| --- | --- | --- |
| `DeviceName` | `E3531` | 3G/HSPA+ HiLink USB stick (not LTE E3372) |
| `HardwareVersion` | `CU1E3131IM` | HiSilicon Balong 3G/2G platform |
| `SoftwareVersion` | `22.521.23.00.00` | `22.xxx` = HiLink router firmware branch |
| `WebUIVersion` | `17.100.08.02.1232` | `17.xxx` = HiLink WebUI package |
| `AutorunVersion` | `22.001.26.01.03` | Virtual CD/autorun revision |
| `supportmode` | `WCDMA\|GSM` | **Strictly 3G/2G** — no 4G LTE / 5G hardware |
| `Classify` | `hilink` | Exposes USB CDC-Ethernet (`cdc_ether`) rather than `/dev/ttyUSB*` |

## Hidden Capabilities Discovered in Read-Only Inspection

1. **Hidden signal API:** `/config/deviceinformation/config.xml` sets display flags `pci`, `sc`, `cell_id`, `rsrq`, `rsrp`, `rssi`, `sinr`, `rscp`, and `ecio` to `0` so the stock WebUI hides them — yet `GET /api/device/signal` and `GET /api/net/signal-para` return live XML values.
2. **Hidden SMS menu:** `/api/global/module-switch` sets `sms_enabled=1`, while `/config/global/config.xml` leaves `<sms></sms>` blank in the menu tree.
3. **Gzip-compressed WebUI JS:** Huawei's embedded HTTP server returns gzip-compressed `.js` files even when a client does not request compression; both `probe_hilink.py` and `cellguard.py` detect `\x1f\x8b` headers and decompress cleanly.
4. **Live over-the-air PLMN scan:** `GET /api/net/plmn-list` triggers an RF sweep (~20–30 seconds) and returned three live 3G networks (`65501` VodaCom-SA, `65502` TelkomSA, and `65505` Telkom SA Ltd) even while the inserted SIM reported `NO SERVICE`.
5. **Mode-switch WebUI endpoints:** `/html/switchDebugMode.html` and `/html/switchProjectMode.html` load `/js/switchmode.js`, which posts `mode=1` or `mode=0` to `/api/device/mode`. CellGuard never calls this endpoint so the dongle stays untouched and brick-free.

## Honest Limitations: Base-Station Detection & Type 0 SMS

| Capability | Huawei E3531 (HiLink) | Rooted Qualcomm Android (`DIAG`) | Passive SDR (`gr-gsm` / `srsRAN`) |
| --- | --- | --- | --- |
| Live PLMN tower list | Yes (`/api/net/plmn-list`) | Yes | Yes (passive RF) |
| Serving Cell ID / SC / RSCP / Ec/Io | Yes (when camped/in service) | Yes | Yes (downlink) |
| 3G -> 2G downgrade heuristic | Yes (`cellguard.py`) | Yes | Yes |
| Raw L2/L3 RRC/NAS & `A5/0` ciphering | **No** (hidden by HiLink) | **Yes** (SnoopSnitch / QCSuper / SCAT) | **Yes** (2G / unencrypted control) |
| **Type 0 (Silent) SMS detection** | **No** (discarded in baseband per 3GPP TS 23.040) | **Yes** (via `/dev/diag` baseband frames) | Partial (paging/control anomalies) |
| 4G LTE / 5G coverage | **No** (`WCDMA\|GSM` only) | Depends on handset | Depends on SDR bandwidth |

### Why Type 0 SMS Is Invisible on Stock HiLink
Per **3GPP TS 23.040**, a Short Message Type 0 (`TP-PID = 0x40`) must be acknowledged by the mobile equipment and discarded without storing it in SIM/device memory or notifying the user. Because the E3531 runs HiSilicon Balong HiLink firmware (with no Qualcomm `/dev/diag` interface), Type 0 messages never reach `/api/sms/sms-count` or `/api/sms/sms-list`. CellGuard explicitly surfaces this limitation in both the dashboard banner and JSON API rather than pretending to detect silent SMS.
