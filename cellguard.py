#!/usr/bin/env python3
"""CellGuard Cyber Operations Center for Huawei HiLink modems (read-only/defensive).

Collects read-only Huawei HiLink XML telemetry, runs Blue Team cellular anomaly
rules, Red Team passive hardening audits, Purple Team isolated rule simulations,
Green Team host/Waydroid health checks, Yellow Team threat modeling, Orange Team
playbooks/CTI, and White Team / DFIR forensic diffing & SHA-256 evidence exports.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import gzip
import html
import http.cookiejar
import io
import json
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cyber_intel import (
    ORANGE_METRICS_GLOSSARY,
    ORANGE_PLAYBOOKS,
    PLMN_DIRECTORY,
    PURPLE_SCENARIOS,
    SIM_STATUS_MAP,
    SMS_BOX_TYPES,
    analyze_sms_message,
    build_evidence_bundle,
    build_sim_inspection_report,
    build_threat_model,
    collect_host_health,
    compute_snapshot_diff,
    decode_iccid_structure,
    decode_imsi_structure,
    enrich_plmn,
    enrich_smsc,
    evaluate_red_team_audit,
    utc_now,
)

NETWORK_TYPE_MAP = {
    "0": ("NO_SERVICE", 0),
    "1": ("GSM", 2),
    "2": ("GPRS", 2),
    "3": ("EDGE", 2),
    "4": ("WCDMA", 3),
    "5": ("HSDPA", 3),
    "6": ("HSUPA", 3),
    "7": ("HSPA", 3),
    "8": ("TDSCDMA", 3),
    "9": ("HSPA+", 3),
    "10": ("EVDO_REV_0", 3),
    "11": ("EVDO_REV_A", 3),
    "12": ("EVDO_REV_B", 3),
    "13": ("1xRTT", 2),
    "14": ("UMB", 3),
    "15": ("1xEVDV", 2),
    "16": ("3xRTT", 2),
    "17": ("HSPA+_64QAM", 3),
    "18": ("HSPA+_MIMO", 3),
    "19": ("LTE", 4),
    "41": ("WCDMA", 3),
    "44": ("HSPA", 3),
    "45": ("HSPA+", 3),
    "46": ("DC-HSPA+", 3),
    "101": ("LTE", 4),
}

PLMN_RAT_MAP = {
    "0": "GSM (2G)",
    "2": "UMTS/WCDMA (3G)",
    "7": "LTE (4G)",
}

PLMN_STATE_MAP = {
    "0": "unknown",
    "1": "available",
    "2": "current",
    "3": "forbidden",
}

DETECTION_RULES_CATALOG = [
    {"rule": "rat_downgrade", "severity": "HIGH", "source": "/api/monitoring/status", "description": "Active service downgraded to lower cellular generation (e.g., 3G -> 2G)."},
    {"rule": "cell_id_change", "severity": "MEDIUM", "source": "/api/device/signal", "description": "Serving Cell ID changed between consecutive polls."},
    {"rule": "code_mismatch_same_cell", "severity": "HIGH", "source": "/api/device/signal", "description": "Scrambling code / PCI changed while Cell ID stayed identical."},
    {"rule": "operator_change", "severity": "HIGH", "source": "/api/net/current-plmn", "description": "Serving operator PLMN switched unexpectedly."},
    {"rule": "roaming_active", "severity": "MEDIUM", "source": "/api/monitoring/status", "description": "Modem transitioned into roaming while in service."},
    {"rule": "signal_jump", "severity": "MEDIUM", "source": "/api/net/signal-para", "description": "Abrupt RSCP/RSRP shift >= 20 dB (ignoring -145 dBm floor)."},
    {"rule": "new_plmn_seen", "severity": "MEDIUM", "source": "/api/net/plmn-list", "description": "Previously unseen PLMN/RAT broadcast detected during RF scan."},
    {"rule": "test_plmn_detected", "severity": "HIGH", "source": "/api/net/plmn-list", "description": "Non-public 3GPP test PLMN (001xx / 999xx) detected over the air."},
    {"rule": "plmn_disappeared", "severity": "INFO", "source": "/api/net/plmn-list", "description": "Previously visible PLMN disappeared on subsequent RF scan."},
    {"rule": "config_drift", "severity": "HIGH", "source": "/api/security/*", "description": "Modem security control (firewall, DMZ, UPnP, SIP, SIM lock) changed."},
    {"rule": "sim_state_change", "severity": "MEDIUM", "source": "/api/pin/status", "description": "SIM presence or PIN/lock state changed unexpectedly."},
    {"rule": "sms_count_increase", "severity": "INFO", "source": "/api/sms/sms-count", "description": "Standard inbox SMS counter increased (Type 0 SMS not exposed by HiLink)."},
]

FORBIDDEN_PII_KEYS = {"Imei", "Imsi", "Iccid", "Msisdn", "SerialNumber", "MacAddress1", "MacAddress2"}


def parse_db_value(raw: str | None) -> float | None:
    if raw is None or raw == "":
        return None
    text = str(raw).strip().lower()
    for suffix in ("dbm", "db"):
        if text.endswith(suffix):
            text = text[: -len(suffix)].strip()
    if text.startswith(">=") or text.startswith("<="):
        text = text[2:].strip()
    try:
        return float(text)
    except ValueError:
        return None


def clean_xml_control_chars(body: str) -> str:
    """Strip illegal XML 1.0 control chars (mirrors Huawei WebUI smsContentDeleteWrongChar)."""
    if not body:
        return ""
    body = body.lstrip("\ufeff")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", body)


def parse_xml_flat(body: str) -> dict[str, Any]:
    if not body:
        return {}
    try:
        root = ET.fromstring(clean_xml_control_chars(body))
    except ET.ParseError:
        return {}
    if root.tag == "error":
        return {"__error__": root.findtext("code") or "unknown"}
    out: dict[str, Any] = {}
    for child in root:
        if len(list(child)) == 0:
            out[child.tag] = (child.text or "").strip()
        elif child.tag == "Networks":
            nets = []
            for net in child.findall("Network"):
                nets.append({s.tag: (s.text or "").strip() for s in net})
            out["Networks"] = nets
        else:
            out[child.tag] = {s.tag: (s.text or "").strip() for s in child}
    return out


def parse_sms_list_xml(body: str, box_type: int) -> tuple[list[dict[str, Any]], str | None]:
    """Parse Huawei /api/sms/sms-list XML response into normalized, analyzed SMS dicts."""
    if not body:
        return [], None
    try:
        root = ET.fromstring(clean_xml_control_chars(body))
    except ET.ParseError:
        return [], "xml_parse_error"
    if root.tag == "error":
        return [], root.findtext("code") or "unknown"
    messages: list[dict[str, Any]] = []
    container = root.find("Messages")
    if container is None:
        return [], None
    for elem in container.findall("Message"):
        raw_msg = {
            "index": (elem.findtext("Index") or "").strip(),
            "box_type": box_type,
            "smstat": (elem.findtext("Smstat") or "").strip(),
            "phone": (elem.findtext("Phone") or "").strip(),
            "content": (elem.findtext("Content") or ""),
            "date": (elem.findtext("Date") or "").strip(),
            "sca": (elem.findtext("Sca") or "").strip(),
            "save_type": (elem.findtext("SaveType") or "").strip(),
            "priority": (elem.findtext("Priority") or "").strip(),
            "sms_type": (elem.findtext("SmsType") or "").strip(),
        }
        messages.append(analyze_sms_message(raw_msg))
    return messages, None


def parse_phonebook_xml(body: str) -> tuple[list[dict[str, Any]], str | None]:
    """Parse Huawei /api/pb/pb-list XML response (Local or SIM EF_ADN contacts)."""
    if not body:
        return [], None
    try:
        root = ET.fromstring(clean_xml_control_chars(body))
    except ET.ParseError:
        return [], "xml_parse_error"
    if root.tag == "error":
        return [], root.findtext("code") or "unknown"
    entries: list[dict[str, Any]] = []
    container = root.find("Phonebooks")
    if container is None:
        return [], None
    for pb in container.findall("Phonebook"):
        fields: dict[str, str] = {}
        for f in pb.findall("Field"):
            name = (f.findtext("Name") or "").strip()
            val = html.unescape((f.findtext("Value") or "").strip())
            if name:
                fields[name] = val
        entries.append(
            {
                "index": (pb.findtext("Index") or "").strip(),
                "group_id": (pb.findtext("GroupID") or "").strip(),
                "name": fields.get("FormattedName", ""),
                "mobile": fields.get("MobilePhone", ""),
                "home_phone": fields.get("HomePhone", ""),
                "work_phone": fields.get("WorkPhone", ""),
                "email": fields.get("WorkEmail", ""),
            }
        )
    return entries, None


def parse_profiles_xml(body: str) -> dict[str, Any]:
    """Parse Huawei /api/dialup/profiles XML response."""
    if not body:
        return {"current_profile": "", "profiles": []}
    try:
        root = ET.fromstring(clean_xml_control_chars(body))
    except ET.ParseError:
        return {"current_profile": "", "profiles": []}
    if root.tag == "error":
        return {"current_profile": "", "profiles": [], "__error__": root.findtext("code") or "unknown"}
    cur = (root.findtext("CurrentProfile") or "").strip()
    profs: list[dict[str, str]] = []
    container = root.find("Profiles")
    if container is not None:
        for p in container.findall("Profile"):
            profs.append({c.tag: (c.text or "").strip() for c in p})
    return {"current_profile": cur, "profiles": profs}


class HiLinkReader:
    def __init__(self, base_url: str = "http://192.168.8.1", timeout: float = 6.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.session_info: str | None = None
        self.token: str | None = None
        self.lock = threading.Lock()
        self._cached_static_sec: dict[str, Any] = {}
        self._last_static_fetch = 0.0

    def _raw_request(
        self,
        method: str,
        path: str,
        body: str | None = None,
        timeout: float | None = None,
    ) -> tuple[str | None, str | None]:
        headers = {
            "User-Agent": "CellGuard/2.1",
            "Accept": "*/*",
            "X-Requested-With": "XMLHttpRequest",
        }
        if self.token:
            headers["__RequestVerificationToken"] = self.token
        if self.session_info and not any(c.name == "SessionID" for c in self.jar):
            headers["Cookie"] = self.session_info
        data = None
        if body is not None:
            data = body.encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding", "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                # Capture rotated CSRF token header returned by HiLink firmware
                for hdr_key in ("__RequestVerificationTokenone", "__RequestVerificationToken"):
                    tok_val = resp.headers.get(hdr_key)
                    if tok_val:
                        self.token = tok_val.strip()
                        break
                return raw.decode("utf-8", errors="replace"), None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return None, str(exc)

    def _get(self, path: str, timeout: float | None = None) -> dict[str, Any]:
        text, err = self._raw_request("GET", path, timeout=timeout)
        if err is not None:
            return {"__transport_error__": err}
        return parse_xml_flat(text or "")

    def _get_raw(self, path: str, timeout: float | None = None) -> tuple[str | None, str | None]:
        return self._raw_request("GET", path, timeout=timeout)

    def _post_raw(self, path: str, xml_body: str, timeout: float | None = None) -> tuple[str | None, str | None]:
        """Read-only HiLink query POST (e.g., sms-list, pb-list) with CSRF token retry."""
        if not self.token:
            self.refresh_session()
        text, err = self._raw_request("POST", path, body=xml_body, timeout=timeout)
        if err is not None:
            return None, err
        parsed_err = parse_xml_flat(text or "").get("__error__")
        if parsed_err in {"125002", "125003"}:
            self.refresh_session()
            text, err = self._raw_request("POST", path, body=xml_body, timeout=timeout)
        return text, err

    def refresh_session(self) -> bool:
        data = self._get("/api/webserver/SesTokInfo")
        if "__transport_error__" in data or "__error__" in data:
            return False
        self.session_info = data.get("SesInfo")
        self.token = data.get("TokInfo")
        return bool(self.session_info and self.token)

    def _collect_security_posture(self, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if not force and self._cached_static_sec and (now - self._last_static_fetch) < 60.0:
            return dict(self._cached_static_sec)
        fw = self._get("/api/security/firewall-switch")
        dmz = self._get("/api/security/dmz")
        upnp = self._get("/api/security/upnp")
        sip = self._get("/api/security/sip")
        nat = self._get("/api/security/nat")
        dhcp = self._get("/api/dhcp/settings")
        pin = self._get("/api/pin/status")
        simlock = self._get("/api/pin/simlock")
        sms_cfg = self._get("/api/sms/config")
        glob_cfg = self._get("/config/global/config.xml")
        mod_sw = self._get("/api/global/module-switch")

        sec = {
            "webui_login_required": glob_cfg.get("login", ""),
            "firewall_main": fw.get("FirewallMainSwitch", ""),
            "firewall_ip_filter": fw.get("FirewallIPFilterSwitch", ""),
            "firewall_wan_ping": fw.get("FirewallWanPortPingSwitch", ""),
            "dmz_status": dmz.get("DmzStatus", ""),
            "dmz_ip": dmz.get("DmzIPAddress", ""),
            "upnp_status": upnp.get("UpnpStatus", ""),
            "sip_status": sip.get("SipStatus", ""),
            "sip_port": sip.get("SipPort", ""),
            "nat_type": nat.get("NATType", ""),
            "dhcp_ip": dhcp.get("DhcpIPAddress", ""),
            "dhcp_status": dhcp.get("DhcpStatus", ""),
            "sim_state": pin.get("SimState", ""),
            "pin_opt_state": pin.get("PinOptState", ""),
            "sim_pin_times": pin.get("SimPinTimes", ""),
            "sim_lock_enable": simlock.get("SimLockEnable", ""),
            "smsc": sms_cfg.get("Sca", ""),
            "smsc_carrier": enrich_smsc(sms_cfg.get("Sca", "")),
            "ussd_enabled": mod_sw.get("ussd_enabled", ""),
            "sms_enabled": mod_sw.get("sms_enabled", ""),
            "cbs_enabled": mod_sw.get("cbs_enabled", ""),
            "ota_enabled": mod_sw.get("ota_enabled", ""),
            "stk_enabled": mod_sw.get("stk_enabled", ""),
        }
        self._cached_static_sec = sec
        self._last_static_fetch = now
        return dict(sec)

    def collect_snapshot(self, scan_plmns: bool = False, force_security: bool = False) -> dict[str, Any]:
        with self.lock:
            t0 = time.monotonic()
            if not self.token:
                self.refresh_session()

            dev = self._get("/api/device/information")
            if dev.get("__error__") in {"125002", "125003"}:
                self.refresh_session()
                dev = self._get("/api/device/information")

            status = self._get("/api/monitoring/status")
            signal = self._get("/api/device/signal")
            sig_para = self._get("/api/net/signal-para", timeout=15.0)
            plmn = self._get("/api/net/current-plmn")
            notif = self._get("/api/monitoring/check-notifications")
            sms_cnt = self._get("/api/sms/sms-count")
            traffic = self._get("/api/monitoring/traffic-statistics")
            sec = self._collect_security_posture(force=force_security)

            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)

            net_type_code = str(status.get("CurrentNetworkTypeEx") or status.get("CurrentNetworkType") or "0")
            net_label, net_gen = NETWORK_TYPE_MAP.get(net_type_code, (f"UNKNOWN({net_type_code})", 0))

            imsi_struct = decode_imsi_structure(dev.get("Imsi", ""))
            iccid_struct = decode_iccid_structure(dev.get("Iccid", ""))
            sim_status_code = str(status.get("SimStatus", ""))
            sim_status_name, _ = SIM_STATUS_MAP.get(sim_status_code, (sim_status_code or "UNKNOWN", ""))

            snapshot: dict[str, Any] = {
                "ts": utc_now(),
                "latency_ms": latency_ms,
                "device": {
                    "name": dev.get("DeviceName", ""),
                    "hardware_version": dev.get("HardwareVersion", ""),
                    "software_version": dev.get("SoftwareVersion", ""),
                    "webui_version": dev.get("WebUIVersion", ""),
                    "support_mode": dev.get("supportmode", ""),
                    "work_mode": dev.get("workmode", ""),
                    "classify": dev.get("Classify", ""),
                    "has_imsi": bool(dev.get("Imsi")),
                    "has_imei": bool(dev.get("Imei")),
                    "pii_redacted": True,
                    "error": dev.get("__transport_error__") or dev.get("__error__"),
                },
                "sim_summary": {
                    "present": bool(imsi_struct.get("present") or iccid_struct.get("present")),
                    "sim_status_code": sim_status_code,
                    "sim_status_name": sim_status_name,
                    "imsi_plmn": imsi_struct.get("plmn", ""),
                    "imsi_carrier": imsi_struct.get("carrier", ""),
                    "imsi_country": imsi_struct.get("country", ""),
                    "imsi_masked": imsi_struct.get("masked", ""),
                    "iccid_issuer": iccid_struct.get("issuer_name", ""),
                    "iccid_luhn_valid": iccid_struct.get("luhn_valid"),
                    "iccid_masked": iccid_struct.get("masked", ""),
                },
                "status": {
                    "connection_status": status.get("ConnectionStatus", ""),
                    "service_status": status.get("ServiceStatus", ""),
                    "sim_status": status.get("SimStatus", ""),
                    "roaming_status": status.get("RoamingStatus", ""),
                    "signal_icon": status.get("SignalIcon", ""),
                    "signal_strength": status.get("SignalStrength", ""),
                    "network_type_code": net_type_code,
                    "network_type": net_label,
                    "network_gen": net_gen,
                    "flymode": status.get("flymode", ""),
                },
                "cell": {
                    "cell_id": signal.get("cell_id", ""),
                    "pci": signal.get("pci", ""),
                    "sc": signal.get("sc", ""),
                    "rsrp": signal.get("rsrp", ""),
                    "rsrq": signal.get("rsrq", ""),
                    "rssi": signal.get("rssi", ""),
                    "sinr": signal.get("sinr", ""),
                    "rscp": signal.get("rscp") or sig_para.get("Rscp", ""),
                    "ecio": signal.get("ecio") or sig_para.get("Ecio", ""),
                    "mode": signal.get("mode", ""),
                    "operator_name": plmn.get("FullName", ""),
                    "operator_numeric": plmn.get("Numeric", ""),
                    "plmn_state": plmn.get("State", ""),
                    "plmn_rat": plmn.get("Rat", ""),
                },
                "traffic": {
                    "total_download": traffic.get("TotalDownload", ""),
                    "total_upload": traffic.get("TotalUpload", ""),
                    "connect_time": traffic.get("TotalConnectTime", ""),
                },
                "security": sec,
                "sms": {
                    "unread_notification": notif.get("UnreadMessage", ""),
                    "local_unread": sms_cnt.get("LocalUnread", ""),
                    "local_inbox": sms_cnt.get("LocalInbox", ""),
                    "sim_unread": sms_cnt.get("SimUnread", ""),
                    "sim_inbox": sms_cnt.get("SimInbox", ""),
                    "new_msg": sms_cnt.get("NewMsg", ""),
                    "type0_supported": False,
                    "type0_note": (
                        "Standard HiLink firmware handles Type 0 SMS internally per "
                        "3GPP TS 23.040 without exposing PDUs to the HTTP API."
                    ),
                },
                "nearby_plmns": None,
            }

            if scan_plmns:
                plmn_scan = self._get("/api/net/plmn-list", timeout=60.0)
                nets = plmn_scan.get("Networks")
                if isinstance(nets, list):
                    enriched = []
                    for n in nets:
                        num = n.get("Numeric", "")
                        cti = enrich_plmn(num, n.get("FullName", ""))
                        enriched.append(
                            {
                                "numeric": num,
                                "full_name": n.get("FullName", ""),
                                "short_name": n.get("ShortName", ""),
                                "rat_code": n.get("Rat", ""),
                                "rat": PLMN_RAT_MAP.get(n.get("Rat", ""), n.get("Rat", "")),
                                "state_code": n.get("State", ""),
                                "state": PLMN_STATE_MAP.get(n.get("State", ""), n.get("State", "")),
                                "cti_operator": cti["operator"],
                                "cti_country": cti["country"],
                                "cti_known": cti["known"],
                                "cti_is_test": cti["is_test_plmn"],
                                "cti_notes": cti["notes"],
                            }
                        )
                    snapshot["nearby_plmns"] = enriched
                else:
                    snapshot["nearby_plmns"] = []

            return snapshot

    def fetch_sms_messages(
        self,
        box_types: list[int] | None = None,
        read_count: int = 20,
        max_pages: int = 10,
    ) -> dict[str, Any]:
        """Read-only SMS fetcher across Local & SIM HiLink boxes (never alters read state)."""
        boxes = box_types or [1, 2, 3, 4, 5, 6, 7]
        with self.lock:
            self.refresh_session()
            sms_cnt = self._get("/api/sms/sms-count")
            sms_cfg = self._get("/api/sms/config")
            count_key_map = {
                1: "LocalInbox",
                2: "LocalOutbox",
                3: "LocalDraft",
                4: "LocalDeleted",
                5: "SimInbox",
                6: "SimOutbox",
                7: "SimDraft",
            }
            all_messages: list[dict[str, Any]] = []
            box_errors: dict[str, str] = {}

            for box_id in boxes:
                expected_str = str(sms_cnt.get(count_key_map.get(box_id, ""), ""))
                # Always probe Local Inbox (1) & SIM Inbox (5); skip other empty boxes when count is explicitly 0
                if box_id not in (1, 5) and expected_str == "0":
                    continue
                for page in range(1, max_pages + 1):
                    # Huawei HiLink consumes CSRF tokens on POST; ensure fresh token if needed
                    if not self.token:
                        self.refresh_session()
                    req_xml = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        f"<request><PageIndex>{page}</PageIndex><ReadCount>{read_count}</ReadCount>"
                        f"<BoxType>{box_id}</BoxType><SortType>0</SortType>"
                        f"<Ascending>0</Ascending><UnreadPreferred>0</UnreadPreferred></request>"
                    )
                    text, err = self._post_raw("/api/sms/sms-list", req_xml, timeout=10.0)
                    if err is not None:
                        box_errors[str(box_id)] = err
                        break
                    msgs, api_err = parse_sms_list_xml(text or "", box_id)
                    if api_err:
                        box_errors[str(box_id)] = api_err
                        break
                    all_messages.extend(msgs)
                    if len(msgs) < read_count:
                        break

            # Sort newest date first
            all_messages.sort(key=lambda m: (m.get("date", ""), m.get("index", "")), reverse=True)
            smsc = str(sms_cfg.get("Sca", ""))
            return {
                "ts": utc_now(),
                "counts": {
                    "local_unread": str(sms_cnt.get("LocalUnread", "0")),
                    "local_inbox": str(sms_cnt.get("LocalInbox", "0")),
                    "local_outbox": str(sms_cnt.get("LocalOutbox", "0")),
                    "local_draft": str(sms_cnt.get("LocalDraft", "0")),
                    "local_deleted": str(sms_cnt.get("LocalDeleted", "0")),
                    "local_max": str(sms_cnt.get("LocalMax", "0")),
                    "sim_unread": str(sms_cnt.get("SimUnread", "0")),
                    "sim_inbox": str(sms_cnt.get("SimInbox", "0")),
                    "sim_outbox": str(sms_cnt.get("SimOutbox", "0")),
                    "sim_draft": str(sms_cnt.get("SimDraft", "0")),
                    "sim_used": str(sms_cnt.get("SimUsed", "0")),
                    "sim_max": str(sms_cnt.get("SimMax", "0")),
                },
                "smsc": smsc,
                "smsc_carrier": enrich_smsc(smsc),
                "save_mode": str(sms_cfg.get("SaveMode", "")),
                "validity_min": str(sms_cfg.get("Validity", "")),
                "messages": all_messages,
                "box_errors": box_errors,
                "read_only": True,
                "type0_supported": False,
                "type0_note": (
                    "Standard Huawei HiLink firmware acknowledges & discards Type 0 (silent) SMS "
                    "inside the baseband per 3GPP TS 23.040 without exposing them to /api/sms/sms-list."
                ),
            }

    def inspect_sim(self) -> dict[str, Any]:
        """Read-only deep SIM/UICC forensic inspection across all available HiLink endpoints."""
        with self.lock:
            self.refresh_session()
            dev = self._get("/api/device/information")
            status = self._get("/api/monitoring/status")
            pin_status = self._get("/api/pin/status")
            simlock = self._get("/api/pin/simlock")
            sms_cnt = self._get("/api/sms/sms-count")
            sms_cfg = self._get("/api/sms/config")
            pb_cnt = self._get("/api/pb/pb-count")
            mod_sw = self._get("/api/global/module-switch")
            dev_cfg = self._get("/config/device/config.xml")

            prof_raw, _ = self._get_raw("/api/dialup/profiles")
            profiles = parse_profiles_xml(prof_raw or "")

            def _fetch_pb(save_type: int) -> list[dict[str, Any]]:
                self.refresh_session()
                pb_xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    f"<request><GroupID>0</GroupID><PageIndex>1</PageIndex><ReadCount>50</ReadCount>"
                    f"<SaveType>{save_type}</SaveType><SortType>1</SortType><Ascending>1</Ascending>"
                    f"<KeyWord></KeyWord></request>"
                )
                txt, err = self._post_raw("/api/pb/pb-list", pb_xml, timeout=10.0)
                if err or not txt:
                    return []
                entries, _ = parse_phonebook_xml(txt)
                return entries

            pb_sim = _fetch_pb(1)
            pb_local = _fetch_pb(0)

            cap_probes = {
                "stk": self._get("/api/stk/stk-query"),
                "ussd": self._get("/api/ussd/get"),
                "cbs": self._get("/api/sms/get-cbsnewslist"),
                "vsim": self._get("/api/vsim/operateswitch-vsim"),
                "ota": self._get("/api/ota/status"),
            }

            return build_sim_inspection_report(
                {
                    "device": dev,
                    "status": status,
                    "pin_status": pin_status,
                    "simlock": simlock,
                    "sms_count": sms_cnt,
                    "sms_config": sms_cfg,
                    "pb_count": pb_cnt,
                    "pb_sim": pb_sim,
                    "pb_local": pb_local,
                    "profiles": profiles,
                    "module_switch": mod_sw,
                    "device_config": dev_cfg,
                    "capability_probes": cap_probes,
                }
            )


@dataclasses.dataclass
class Alert:
    ts: str
    severity: str
    rule: str
    message: str


class AnomalyEngine:
    """Blue Team stateful heuristic detector over sequential HiLink snapshots."""

    def __init__(self, rscp_jump_db: float = 20.0):
        self.rscp_jump_db = rscp_jump_db
        self.prev: dict[str, Any] | None = None
        self.known_plmns: set[tuple[str, str]] | None = None

    def evaluate(self, snap: dict[str, Any]) -> list[Alert]:
        alerts: list[Alert] = []
        ts = snap["ts"]
        prev = self.prev

        if prev is not None:
            # 1. RAT generation downgrade
            prev_gen = prev["status"]["network_gen"]
            curr_gen = snap["status"]["network_gen"]
            prev_svc = prev["status"]["service_status"]
            curr_svc = snap["status"]["service_status"]
            if prev_gen > curr_gen > 0 and prev_svc == "2" and curr_svc == "2":
                alerts.append(
                    Alert(
                        ts=ts,
                        severity="HIGH",
                        rule="rat_downgrade",
                        message=(
                            f"Network downgraded from {prev['status']['network_type']} "
                            f"({prev_gen}G) to {snap['status']['network_type']} ({curr_gen}G)."
                        ),
                    )
                )

            # 2. Serving Cell ID change
            prev_cid = prev["cell"]["cell_id"]
            curr_cid = snap["cell"]["cell_id"]
            if prev_cid and curr_cid and prev_cid != curr_cid:
                alerts.append(
                    Alert(
                        ts=ts,
                        severity="MEDIUM",
                        rule="cell_id_change",
                        message=f"Serving Cell ID changed: {prev_cid} -> {curr_cid}.",
                    )
                )

            # 3. Scrambling code / PCI change on same Cell ID
            prev_sc = prev["cell"].get("sc") or prev["cell"].get("pci")
            curr_sc = snap["cell"].get("sc") or snap["cell"].get("pci")
            if prev_cid and curr_cid and prev_cid == curr_cid and prev_sc and curr_sc and prev_sc != curr_sc:
                alerts.append(
                    Alert(
                        ts=ts,
                        severity="HIGH",
                        rule="code_mismatch_same_cell",
                        message=f"PCI/SC changed on same Cell ID {curr_cid}: {prev_sc} -> {curr_sc}.",
                    )
                )

            # 4. Unexpected operator PLMN change
            prev_plmn = prev["cell"]["operator_numeric"]
            curr_plmn = snap["cell"]["operator_numeric"]
            if prev_plmn and curr_plmn and prev_plmn != curr_plmn:
                alerts.append(
                    Alert(
                        ts=ts,
                        severity="HIGH",
                        rule="operator_change",
                        message=f"Serving operator changed: {prev_plmn} -> {curr_plmn}.",
                    )
                )

            # 5. Roaming transition
            prev_roam = prev["status"]["roaming_status"]
            curr_roam = snap["status"]["roaming_status"]
            if prev_roam != curr_roam and curr_roam == "1" and curr_svc == "2":
                alerts.append(
                    Alert(
                        ts=ts,
                        severity="MEDIUM",
                        rule="roaming_active",
                        message="Device transitioned into roaming state while in service.",
                    )
                )

            # 6. Sudden RSCP / RSRP spike
            for field in ("rscp", "rsrp"):
                old_v = parse_db_value(prev["cell"].get(field))
                new_v = parse_db_value(snap["cell"].get(field))
                if old_v is not None and new_v is not None and old_v > -140 and new_v > -140:
                    delta = new_v - old_v
                    if abs(delta) >= self.rscp_jump_db:
                        alerts.append(
                            Alert(
                                ts=ts,
                                severity="MEDIUM",
                                rule="signal_jump",
                                message=f"Abrupt {field.upper()} shift: {old_v:.1f} -> {new_v:.1f} dBm ({delta:+.1f} dB).",
                            )
                        )

            # 7. Security configuration drift
            prev_sec = prev.get("security") or {}
            curr_sec = snap.get("security") or {}
            for sec_key in ("firewall_main", "dmz_status", "upnp_status", "sip_status", "webui_login_required"):
                old_val = prev_sec.get(sec_key)
                new_val = curr_sec.get(sec_key)
                if old_val and new_val and old_val != new_val:
                    alerts.append(
                        Alert(
                            ts=ts,
                            severity="HIGH",
                            rule="config_drift",
                            message=f"Modem security setting {sec_key} changed: {old_val} -> {new_val}.",
                        )
                    )

            # 8. SIM / PIN state transition
            old_sim = prev_sec.get("sim_state")
            new_sim = curr_sec.get("sim_state")
            if old_sim and new_sim and old_sim != new_sim:
                alerts.append(
                    Alert(
                        ts=ts,
                        severity="MEDIUM",
                        rule="sim_state_change",
                        message=f"SIM state changed: {old_sim} -> {new_sim}.",
                    )
                )

            # 9. SMS counter delta
            for key in ("local_inbox", "sim_inbox", "local_unread", "sim_unread"):
                old_s = prev["sms"].get(key)
                new_s = snap["sms"].get(key)
                if str(old_s).isdigit() and str(new_s).isdigit() and int(new_s) > int(old_s):
                    alerts.append(
                        Alert(
                            ts=ts,
                            severity="INFO",
                            rule="sms_count_increase",
                            message=f"SMS counter {key} increased: {old_s} -> {new_s} (standard SMS only).",
                        )
                    )

        # 10. Nearby PLMN scan diff & test PLMN check
        if snap.get("nearby_plmns") is not None:
            curr_set = {(n["numeric"], n["rat_code"]) for n in snap["nearby_plmns"]}
            for n in snap["nearby_plmns"]:
                num = n.get("numeric", "")
                if num.startswith(("001", "999")):
                    alerts.append(
                        Alert(
                            ts=ts,
                            severity="HIGH",
                            rule="test_plmn_detected",
                            message=f"Non-public test PLMN detected over air: {num} ({PLMN_RAT_MAP.get(n.get('rat_code', ''), n.get('rat_code', ''))}).",
                        )
                    )
            if self.known_plmns is not None:
                added = sorted(curr_set - self.known_plmns)
                removed = sorted(self.known_plmns - curr_set)
                for numeric, rat_code in added:
                    alerts.append(
                        Alert(
                            ts=ts,
                            severity="MEDIUM",
                            rule="new_plmn_seen",
                            message=f"New nearby PLMN detected: {numeric} ({PLMN_RAT_MAP.get(rat_code, rat_code)}).",
                        )
                    )
                for numeric, rat_code in removed:
                    alerts.append(
                        Alert(
                            ts=ts,
                            severity="INFO",
                            rule="plmn_disappeared",
                            message=f"Previously seen PLMN disappeared: {numeric} ({PLMN_RAT_MAP.get(rat_code, rat_code)}).",
                        )
                    )
            self.known_plmns = curr_set

        self.prev = snap
        return alerts


def run_purple_simulation(scenario_id: str) -> dict[str, Any]:
    """Isolated Purple Team validation: never mutates live engine or real snapshots."""
    if scenario_id not in PURPLE_SCENARIOS:
        raise KeyError(f"Unknown scenario: {scenario_id}")
    spec = PURPLE_SCENARIOS[scenario_id]

    def build_synth(vals: dict[str, Any], ts: str) -> dict[str, Any]:
        return {
            "ts": ts,
            "device": {"name": "E3531-SIMULATED"},
            "status": {
                "network_type": vals.get("net_type", "WCDMA"),
                "network_gen": vals.get("net_gen", 3),
                "service_status": vals.get("svc", "2"),
                "roaming_status": vals.get("roam", "0"),
            },
            "cell": {
                "cell_id": vals.get("cell_id", "20401"),
                "pci": "",
                "sc": vals.get("sc", "114"),
                "operator_numeric": vals.get("plmn", "65510"),
                "rscp": vals.get("rscp", "-85dBm"),
                "rsrp": "",
            },
            "security": {
                "firewall_main": vals.get("firewall_main", "1"),
                "dmz_status": vals.get("dmz_status", "0"),
                "upnp_status": vals.get("upnp_status", "1"),
                "sip_status": vals.get("sip_status", "1"),
                "webui_login_required": vals.get("webui_login_required", "0"),
                "sim_state": vals.get("sim_state", "257"),
            },
            "sms": {
                "local_inbox": vals.get("local_inbox", "1"),
                "sim_inbox": "0",
                "local_unread": vals.get("local_unread", "1"),
                "sim_unread": "0",
            },
            "nearby_plmns": vals.get("nearby_plmns"),
        }

    isolated = AnomalyEngine()
    ts = utc_now()
    isolated.evaluate(build_synth(spec["baseline"], ts))
    fired = isolated.evaluate(build_synth(spec["event"], ts))
    fired_rules = [a.rule for a in fired]
    passed = spec["expected_rule"] in fired_rules
    return {
        "ts": ts,
        "scenario_id": scenario_id,
        "name": spec["name"],
        "expected_rule": spec["expected_rule"],
        "passed": passed,
        "fired_alerts": [dataclasses.asdict(a) for a in fired],
        "simulated": True,
    }


class Store:
    def __init__(self, db_path: Path, discovered_endpoints: list[str] | None = None):
        self.db_path = db_path
        self.discovered_endpoints = discovered_endpoints or []
        self.lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._init_schema()
        self.latest: dict[str, Any] | None = None
        self.latest_plmns: list[dict[str, Any]] = []
        self.latest_audit: dict[str, Any] | None = None
        self.latest_sms_meta: dict[str, Any] | None = None
        self.latest_sim: dict[str, Any] | None = None
        self._hydrate_from_db()

    def _init_schema(self) -> None:
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, payload TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS alerts ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, severity TEXT, rule TEXT, message TEXT, "
            "acked INTEGER DEFAULT 0, note TEXT DEFAULT '')"
        )
        # Migrate older alerts table if created by v1
        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if "acked" not in cols:
            self.conn.execute("ALTER TABLE alerts ADD COLUMN acked INTEGER DEFAULT 0")
        if "note" not in cols:
            self.conn.execute("ALTER TABLE alerts ADD COLUMN note TEXT DEFAULT ''")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS audits (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, score INTEGER, payload TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS purple_runs ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, scenario_id TEXT, expected_rule TEXT, passed INTEGER, payload TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_log ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, action TEXT, details TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS sms_messages ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, box_type INTEGER, msg_index TEXT, "
            "fetched_ts TEXT, msg_date TEXT, phone TEXT, payload TEXT, "
            "UNIQUE(box_type, msg_index))"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS sms_sync_meta ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, payload TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS sim_inspections ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, payload TEXT)"
        )
        self.conn.commit()

    def _hydrate_from_db(self) -> None:
        row = self.conn.execute("SELECT payload FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            try:
                self.latest = json.loads(row[0])
            except json.JSONDecodeError:
                self.latest = None
        for (payload_str,) in self.conn.execute(
            "SELECT payload FROM snapshots ORDER BY id DESC LIMIT 50"
        ).fetchall():
            try:
                p = json.loads(payload_str)
                if p.get("nearby_plmns"):
                    self.latest_plmns = p["nearby_plmns"]
                    break
            except json.JSONDecodeError:
                continue
        arow = self.conn.execute("SELECT payload FROM audits ORDER BY id DESC LIMIT 1").fetchone()
        if arow:
            try:
                self.latest_audit = json.loads(arow[0])
            except json.JSONDecodeError:
                self.latest_audit = None
        srow = self.conn.execute("SELECT payload FROM sms_sync_meta ORDER BY id DESC LIMIT 1").fetchone()
        if srow:
            try:
                self.latest_sms_meta = json.loads(srow[0])
            except json.JSONDecodeError:
                self.latest_sms_meta = None
        simrow = self.conn.execute("SELECT payload FROM sim_inspections ORDER BY id DESC LIMIT 1").fetchone()
        if simrow:
            try:
                self.latest_sim = json.loads(simrow[0])
            except json.JSONDecodeError:
                self.latest_sim = None

    def log_event(self, actor: str, action: str, details: str) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
                (utc_now(), actor, action, details),
            )
            self.conn.commit()

    def record(self, snap: dict[str, Any], alerts: list[Alert]) -> dict[str, Any]:
        audit = evaluate_red_team_audit(snap, self.discovered_endpoints)
        with self.lock:
            self.latest = snap
            if snap.get("nearby_plmns") is not None:
                self.latest_plmns = snap["nearby_plmns"]
            self.latest_audit = audit
            self.conn.execute(
                "INSERT INTO snapshots (ts, payload) VALUES (?, ?)",
                (snap["ts"], json.dumps(snap)),
            )
            for a in alerts:
                self.conn.execute(
                    "INSERT INTO alerts (ts, severity, rule, message, acked, note) VALUES (?, ?, ?, ?, 0, '')",
                    (a.ts, a.severity, a.rule, a.message),
                )
            # Store audit row on first run or when score changes
            last_score = self.conn.execute("SELECT score FROM audits ORDER BY id DESC LIMIT 1").fetchone()
            if last_score is None or last_score[0] != audit["score"]:
                self.conn.execute(
                    "INSERT INTO audits (ts, score, payload) VALUES (?, ?, ?)",
                    (audit["ts"], audit["score"], json.dumps(audit)),
                )
            self.conn.commit()
        return audit

    def record_audit(self, audit: dict[str, Any]) -> None:
        with self.lock:
            self.latest_audit = audit
            self.conn.execute(
                "INSERT INTO audits (ts, score, payload) VALUES (?, ?, ?)",
                (audit["ts"], audit["score"], json.dumps(audit)),
            )
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
                (utc_now(), "red-team", "passive_audit", audit.get("summary", "")),
            )
            self.conn.commit()

    def record_purple(self, res: dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO purple_runs (ts, scenario_id, expected_rule, passed, payload) VALUES (?, ?, ?, ?, ?)",
                (res["ts"], res["scenario_id"], res["expected_rule"], 1 if res["passed"] else 0, json.dumps(res)),
            )
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
                (
                    res["ts"],
                    "purple-team",
                    "simulate_rule",
                    f"{res['scenario_id']} -> {'PASS' if res['passed'] else 'FAIL'}",
                ),
            )
            self.conn.commit()

    def record_sms(self, sms_bundle: dict[str, Any]) -> None:
        meta = {k: v for k, v in sms_bundle.items() if k != "messages"}
        msgs = sms_bundle.get("messages") or []
        with self.lock:
            self.latest_sms_meta = meta
            self.conn.execute(
                "INSERT INTO sms_sync_meta (ts, payload) VALUES (?, ?)",
                (sms_bundle.get("ts", utc_now()), json.dumps(meta)),
            )
            for m in msgs:
                self.conn.execute(
                    "INSERT INTO sms_messages (box_type, msg_index, fetched_ts, msg_date, phone, payload) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(box_type, msg_index) DO UPDATE SET fetched_ts=excluded.fetched_ts, "
                    "msg_date=excluded.msg_date, phone=excluded.phone, payload=excluded.payload",
                    (
                        int(m.get("box_type") or 1),
                        str(m.get("index", "")),
                        sms_bundle.get("ts", utc_now()),
                        str(m.get("date", "")),
                        str(m.get("phone", "")),
                        json.dumps(m),
                    ),
                )
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
                (utc_now(), "sms-reader", "sms_sync", f"fetched={len(msgs)} read_only=true"),
            )
            self.conn.commit()

    def get_sms_state(self, box_type: int | None = None) -> dict[str, Any]:
        with self.lock:
            if box_type is not None:
                rows = self.conn.execute(
                    "SELECT payload FROM sms_messages WHERE box_type = ? ORDER BY msg_date DESC, id DESC LIMIT 200",
                    (box_type,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT payload FROM sms_messages ORDER BY msg_date DESC, id DESC LIMIT 200"
                ).fetchall()
            meta = dict(self.latest_sms_meta or {})
        messages = []
        for (raw,) in rows:
            try:
                messages.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return {
            "ts": meta.get("ts"),
            "counts": meta.get("counts") or {},
            "smsc": meta.get("smsc", ""),
            "smsc_carrier": meta.get("smsc_carrier", ""),
            "save_mode": meta.get("save_mode", ""),
            "validity_min": meta.get("validity_min", ""),
            "box_errors": meta.get("box_errors") or {},
            "box_types": {str(k): v for k, v in SMS_BOX_TYPES.items()},
            "read_only": True,
            "type0_supported": False,
            "type0_note": meta.get(
                "type0_note",
                "Standard Huawei HiLink firmware acknowledges & discards Type 0 (silent) SMS inside the baseband per 3GPP TS 23.040.",
            ),
            "messages": messages,
        }

    def record_sim_inspection(self, report: dict[str, Any]) -> None:
        with self.lock:
            self.latest_sim = report
            self.conn.execute(
                "INSERT INTO sim_inspections (ts, payload) VALUES (?, ?)",
                (report.get("ts", utc_now()), json.dumps(report)),
            )
            reg = report.get("registration") or {}
            imsi = report.get("imsi") or {}
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
                (
                    utc_now(),
                    "sim-inspector",
                    "sim_inspect",
                    f"plmn={imsi.get('plmn', '-')} status={reg.get('sim_status_name', '-')} sim_pb={len(report.get('phonebook_sim') or [])}",
                ),
            )
            self.conn.commit()

    def get_sim_inspection(self) -> dict[str, Any] | None:
        with self.lock:
            return dict(self.latest_sim) if self.latest_sim else None

    def ack_alert(self, alert_id: int, acked: bool, note: str) -> bool:
        with self.lock:
            cur = self.conn.execute(
                "UPDATE alerts SET acked = ?, note = ? WHERE id = ?",
                (1 if acked else 0, note[:300], alert_id),
            )
            if cur.rowcount:
                self.conn.execute(
                    "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
                    (utc_now(), "blue-team", "ack_alert", f"alert#{alert_id} acked={acked}"),
                )
            self.conn.commit()
            return cur.rowcount > 0

    def history(self, limit: int = 120) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 500))
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, ts, payload FROM snapshots ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        points = []
        for sid, ts, raw in reversed(rows):
            try:
                p = json.loads(raw)
            except json.JSONDecodeError:
                continue
            points.append(
                {
                    "id": sid,
                    "ts": ts,
                    "rscp": parse_db_value((p.get("cell") or {}).get("rscp")),
                    "ecio": parse_db_value((p.get("cell") or {}).get("ecio")),
                    "signal_icon": int((p.get("status") or {}).get("signal_icon") or 0),
                    "network_gen": int((p.get("status") or {}).get("network_gen") or 0),
                    "network_type": (p.get("status") or {}).get("network_type", ""),
                    "work_mode": (p.get("device") or {}).get("work_mode", ""),
                    "latency_ms": p.get("latency_ms", 0.0),
                    "cell_id": (p.get("cell") or {}).get("cell_id", ""),
                    "plmn_count": len(p["nearby_plmns"]) if isinstance(p.get("nearby_plmns"), list) else None,
                }
            )
        return points

    def dfir_diff(self, older_id: int | None = None, newer_id: int | None = None) -> dict[str, Any]:
        with self.lock:
            recent = self.conn.execute(
                "SELECT id, ts FROM snapshots ORDER BY id DESC LIMIT 30"
            ).fetchall()
            if older_id is None or newer_id is None:
                pair = self.conn.execute(
                    "SELECT id, ts, payload FROM snapshots ORDER BY id DESC LIMIT 2"
                ).fetchall()
                if len(pair) < 2:
                    return {
                        "recent_snapshots": [{"id": r[0], "ts": r[1]} for r in recent],
                        "older_id": pair[0][0] if pair else None,
                        "newer_id": None,
                        "changes": [],
                        "note": "Need at least 2 snapshots to compute a diff.",
                    }
                newer_row, older_row = pair[0], pair[1]
            else:
                older_row = self.conn.execute(
                    "SELECT id, ts, payload FROM snapshots WHERE id = ?", (older_id,)
                ).fetchone()
                newer_row = self.conn.execute(
                    "SELECT id, ts, payload FROM snapshots WHERE id = ?", (newer_id,)
                ).fetchone()
                if not older_row or not newer_row:
                    return {
                        "recent_snapshots": [{"id": r[0], "ts": r[1]} for r in recent],
                        "older_id": older_id,
                        "newer_id": newer_id,
                        "changes": [],
                        "note": "Requested snapshot ID not found.",
                    }
        older_obj = json.loads(older_row[2])
        newer_obj = json.loads(newer_row[2])
        return {
            "recent_snapshots": [{"id": r[0], "ts": r[1]} for r in recent],
            "older_id": older_row[0],
            "older_ts": older_row[1],
            "newer_id": newer_row[0],
            "newer_ts": newer_row[1],
            "changes": compute_snapshot_diff(older_obj, newer_obj),
        }

    def audit_log_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, ts, actor, action, details FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {"id": r[0], "ts": r[1], "actor": r[2], "action": r[3], "details": r[4]}
            for r in rows
        ]

    def purple_history(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, ts, scenario_id, expected_rule, passed, payload FROM purple_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            try:
                p = json.loads(r[5])
            except json.JSONDecodeError:
                p = {}
            out.append(
                {
                    "id": r[0],
                    "ts": r[1],
                    "scenario_id": r[2],
                    "expected_rule": r[3],
                    "passed": bool(r[4]),
                    "name": p.get("name", r[2]),
                    "fired_count": len(p.get("fired_alerts", [])),
                }
            )
        return out

    def state(self, scan_in_progress: bool = False) -> dict[str, Any]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, ts, severity, rule, message, acked, note FROM alerts ORDER BY id DESC LIMIT 100"
            ).fetchall()
            count = self.conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
            purple_rows = self.conn.execute(
                "SELECT expected_rule, MAX(ts), passed FROM purple_runs GROUP BY expected_rule"
            ).fetchall()
            latest = self.latest
            latest_plmns = list(self.latest_plmns)
            latest_audit = self.latest_audit or evaluate_red_team_audit(latest, self.discovered_endpoints)

        purple_map = {r[0]: {"last_verified": r[1], "passed": bool(r[2])} for r in purple_rows}
        coverage = []
        for item in DETECTION_RULES_CATALOG:
            v = purple_map.get(item["rule"])
            coverage.append(
                {
                    **item,
                    "verified": v["passed"] if v else None,
                    "last_verified": v["last_verified"] if v else None,
                }
            )
        # Ensure nearby PLMNs have CTI enrichment even if loaded from an older v1 DB row
        enriched_plmns = []
        for n in latest_plmns:
            if "cti_operator" not in n:
                cti = enrich_plmn(n.get("numeric", ""), n.get("full_name", ""))
                n = {
                    **n,
                    "cti_operator": cti["operator"],
                    "cti_country": cti["country"],
                    "cti_known": cti["known"],
                    "cti_is_test": cti["is_test_plmn"],
                    "cti_notes": cti["notes"],
                }
            enriched_plmns.append(n)

        return {
            "snapshot_count": count,
            "scan_in_progress": scan_in_progress,
            "latest": latest,
            "latest_plmns": enriched_plmns,
            "audit": latest_audit,
            "rule_coverage": coverage,
            "alerts": [
                {
                    "id": r[0],
                    "ts": r[1],
                    "severity": r[2],
                    "rule": r[3],
                    "message": r[4],
                    "acked": bool(r[5]),
                    "note": r[6] or "",
                }
                for r in rows
            ],
        }


def load_discovered_endpoints(base_dir: Path) -> list[str]:
    for ep_file in (
        base_dir / "probe_out" / "discovered_endpoints.json",
        base_dir / "examples" / "discovered_endpoints.json",
    ):
        if ep_file.exists():
            try:
                data = json.loads(ep_file.read_text(encoding="utf-8"))
                return list(data.get("endpoints") or [])
            except Exception:
                continue
    return []


def make_handler(
    store: Store,
    reader: HiLinkReader | None = None,
    engine: AnomalyEngine | None = None,
    dashboard_path: Path | None = None,
    bind_addr: str = "127.0.0.1",
    port: int = 8787,
):
    scan_lock = threading.Lock()
    scan_flag = {"running": False}
    html_file = dashboard_path or (Path(__file__).resolve().parent / "dashboard.html")

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, obj: Any, status: int = 200, download_name: str | None = None) -> None:
            body = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            if download_name:
                self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > 65536:
                return {}
            raw = self.rfile.read(length)
            try:
                return json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                return {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                if html_file.exists():
                    body = html_file.read_bytes()
                else:
                    body = b"<h1>CellGuard dashboard.html missing</h1>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/state":
                self._send_json(store.state(scan_in_progress=scan_flag["running"]))
                return

            if path == "/api/history":
                lim = int((qs.get("limit") or ["120"])[0])
                self._send_json({"points": store.history(limit=lim)})
                return

            if path == "/api/green/host":
                self._send_json(collect_host_health(store.db_path, bind_addr, port))
                return

            if path == "/api/cyber":
                host = collect_host_health(store.db_path, bind_addr, port)
                self._send_json(
                    {
                        "yellow_threat_model": build_threat_model(store.latest, host),
                        "orange_playbooks": ORANGE_PLAYBOOKS,
                        "orange_glossary": ORANGE_METRICS_GLOSSARY,
                        "cti_plmn_directory": PLMN_DIRECTORY,
                        "purple_scenarios": PURPLE_SCENARIOS,
                        "purple_history": store.purple_history(),
                        "white_audit_log": store.audit_log_entries(),
                        "white_privacy": {
                            "redacted_fields": sorted(FORBIDDEN_PII_KEYS),
                            "read_only_mode": True,
                            "scope": "Owned local Huawei HiLink dongle (192.168.8.1) - defensive telemetry only",
                        },
                    }
                )
                return

            if path == "/api/sms/messages":
                box_param = (qs.get("box") or ["all"])[0].strip().lower()
                box_id = int(box_param) if box_param.isdigit() else None
                sms_data = store.get_sms_state(box_type=box_id)
                if not sms_data.get("ts") and reader is not None:
                    live = reader.fetch_sms_messages()
                    store.record_sms(live)
                    sms_data = store.get_sms_state(box_type=box_id)
                self._send_json(sms_data)
                return

            if path == "/api/sim/inspect":
                sim_data = store.get_sim_inspection()
                if sim_data is None and reader is not None:
                    sim_data = reader.inspect_sim()
                    store.record_sim_inspection(sim_data)
                self._send_json(sim_data or {"present": False, "note": "No SIM inspection recorded yet."})
                return

            if path == "/api/dfir/diff":
                a_id = int(qs["a"][0]) if "a" in qs and qs["a"][0].isdigit() else None
                b_id = int(qs["b"][0]) if "b" in qs and qs["b"][0].isdigit() else None
                self._send_json(store.dfir_diff(a_id, b_id))
                return

            if path == "/api/export/json":
                st = store.state()
                store.log_event("green-team", "export_json", f"snapshots={st['snapshot_count']}")
                self._send_json(st, download_name="cellguard-state.json")
                return

            if path == "/api/export/csv":
                pts = store.history(limit=500)
                buf = io.StringIO()
                writer = csv.DictWriter(
                    buf,
                    fieldnames=["id", "ts", "work_mode", "network_type", "network_gen", "rscp", "ecio", "signal_icon", "cell_id", "latency_ms", "plmn_count"],
                )
                writer.writeheader()
                writer.writerows(pts)
                body = buf.getvalue().encode("utf-8")
                store.log_event("green-team", "export_csv", f"rows={len(pts)}")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="cellguard-history.csv"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/export/evidence":
                st = store.state()
                host = collect_host_health(store.db_path, bind_addr, port)
                audit = st["audit"]
                bundle = build_evidence_bundle(st, audit, host, store.audit_log_entries(limit=100))
                store.log_event(
                    "white-team",
                    "export_evidence",
                    f"sha256={bundle['manifest']['digest'][:16]}... bytes={bundle['manifest']['payload_bytes']}",
                )
                self._send_json(bundle, download_name="cellguard-evidence-bundle.json")
                return

            self.send_error(404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            if path == "/api/purple/simulate":
                scenario_id = body.get("scenario_id", "all")
                if scenario_id == "all":
                    results = []
                    for sid in PURPLE_SCENARIOS:
                        res = run_purple_simulation(sid)
                        store.record_purple(res)
                        results.append(res)
                    self._send_json({"results": results, "all_passed": all(r["passed"] for r in results)})
                    return
                if scenario_id not in PURPLE_SCENARIOS:
                    self._send_json({"error": f"Unknown scenario '{scenario_id}'"}, status=400)
                    return
                res = run_purple_simulation(scenario_id)
                store.record_purple(res)
                self._send_json({"result": res})
                return

            if path == "/api/alerts/ack":
                aid = body.get("id")
                if not isinstance(aid, int):
                    self._send_json({"error": "integer 'id' required"}, status=400)
                    return
                ok = store.ack_alert(aid, bool(body.get("acked", True)), str(body.get("note", "")))
                self._send_json({"ok": ok}, status=200 if ok else 404)
                return

            if path == "/api/audit/run":
                if reader is not None:
                    snap = reader.collect_snapshot(scan_plmns=False, force_security=True)
                    alerts = engine.evaluate(snap) if engine is not None else []
                    audit = store.record(snap, alerts)
                    store.log_event("red-team", "passive_audit", audit.get("summary", ""))
                else:
                    audit = evaluate_red_team_audit(store.latest, store.discovered_endpoints)
                    store.record_audit(audit)
                self._send_json({"audit": audit})
                return

            if path == "/api/sms/refresh":
                if reader is None:
                    self._send_json({"error": "No live modem reader configured"}, status=503)
                    return
                boxes_raw = body.get("boxes")
                box_types = [int(b) for b in boxes_raw if str(b).isdigit()] if isinstance(boxes_raw, list) else None
                live = reader.fetch_sms_messages(box_types=box_types)
                store.record_sms(live)
                self._send_json(store.get_sms_state())
                return

            if path == "/api/sim/refresh":
                if reader is None:
                    self._send_json({"error": "No live modem reader configured"}, status=503)
                    return
                report = reader.inspect_sim()
                store.record_sim_inspection(report)
                self._send_json(report)
                return

            if path == "/api/scan":
                if reader is None or engine is None:
                    self._send_json({"error": "No live modem reader configured"}, status=503)
                    return
                if not scan_lock.acquire(blocking=False):
                    self._send_json({"status": "already_running"}, status=409)
                    return
                scan_flag["running"] = True

                def _worker():
                    try:
                        store.log_event("blue-team", "plmn_scan_start", "Live /api/net/plmn-list RF scan triggered")
                        snap = reader.collect_snapshot(scan_plmns=True, force_security=False)
                        alerts = engine.evaluate(snap)
                        store.record(snap, alerts)
                        cnt = len(snap.get("nearby_plmns") or [])
                        store.log_event("blue-team", "plmn_scan_complete", f"Detected {cnt} nearby PLMNs")
                    finally:
                        scan_flag["running"] = False
                        scan_lock.release()

                threading.Thread(target=_worker, daemon=True).start()
                self._send_json({"status": "started"}, status=202)
                return

            self.send_error(404)

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="CellGuard Cyber Operations Center (read-only Huawei HiLink).")
    parser.add_argument("--base-url", default="http://192.168.8.1")
    parser.add_argument("--db", default="cellguard.db")
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--scan-every", type=int, default=0, help="Run /api/net/plmn-list every N polls (0 disables periodic scan).")
    parser.add_argument("--scan-once", action="store_true", help="Run a PLMN scan on the first poll.")
    parser.add_argument("--once", action="store_true", help="Collect one snapshot and exit.")
    parser.add_argument("--read-sms", action="store_true", help="Read all Local and SIM SMS boxes (read-only) and exit.")
    parser.add_argument("--inspect-sim", action="store_true", help="Run read-only SIM/UICC forensic inspection and exit.")
    parser.add_argument("--bind", default="127.0.0.1", help="HTTP dashboard bind address (use waydroid0 IP for Waydroid access).")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--serve", action="store_true", help="Start HTTP dashboard server while polling.")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    endpoints = load_discovered_endpoints(base_dir)
    reader = HiLinkReader(args.base_url)
    engine = AnomalyEngine()
    store = Store(Path(args.db), discovered_endpoints=endpoints)

    if args.read_sms:
        sms_bundle = reader.fetch_sms_messages()
        store.record_sms(sms_bundle)
        print(json.dumps(sms_bundle, indent=2))
        return

    if args.inspect_sim:
        report = reader.inspect_sim()
        store.record_sim_inspection(report)
        print(json.dumps(report, indent=2))
        return

    if args.once:
        snap = reader.collect_snapshot(scan_plmns=args.scan_once, force_security=True)
        alerts = engine.evaluate(snap)
        audit = store.record(snap, alerts)
        store.log_event("green-team", "single_poll", f"work_mode={snap['device']['work_mode']} score={audit['score']}")
        print(
            json.dumps(
                {
                    "snapshot": snap,
                    "alerts": [dataclasses.asdict(a) for a in alerts],
                    "audit": audit,
                },
                indent=2,
            )
        )
        return

    server = None
    if args.serve:
        handler = make_handler(
            store=store,
            reader=reader,
            engine=engine,
            dashboard_path=base_dir / "dashboard.html",
            bind_addr=args.bind,
            port=args.port,
        )
        server = ThreadingHTTPServer((args.bind, args.port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        store.log_event("green-team", "server_start", f"http://{args.bind}:{args.port}")
        print(f"[*] CellGuard Cyber Operations Center listening on http://{args.bind}:{args.port}", flush=True)

    poll_idx = 0
    try:
        while True:
            do_scan = (poll_idx == 0 and args.scan_once) or (
                args.scan_every > 0 and poll_idx > 0 and poll_idx % args.scan_every == 0
            )
            snap = reader.collect_snapshot(scan_plmns=do_scan, force_security=(poll_idx == 0))
            alerts = engine.evaluate(snap)
            audit = store.record(snap, alerts)
            if poll_idx == 0 or any(a.rule == "sms_count_increase" for a in alerts):
                try:
                    store.record_sms(reader.fetch_sms_messages())
                except Exception:
                    pass
            if poll_idx == 0 or any(a.rule == "sim_state_change" for a in alerts):
                try:
                    store.record_sim_inspection(reader.inspect_sim())
                except Exception:
                    pass
            print(
                f"[{snap['ts']}] dev={snap['device']['name']} mode={snap['device']['work_mode']} "
                f"net={snap['status']['network_type']} rscp={snap['cell']['rscp']} ecio={snap['cell']['ecio']} "
                f"score={audit['score']} alerts={len(alerts)} ({snap['latency_ms']}ms)",
                flush=True,
            )
            for a in alerts:
                print(f"  [{a.severity}] {a.rule}: {a.message}", flush=True)
            poll_idx += 1
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[*] Stopping CellGuard.")
    finally:
        if server is not None:
            server.shutdown()


if __name__ == "__main__":
    main()
