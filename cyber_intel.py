#!/usr/bin/env python3
"""Cyber intelligence, passive posture auditing, threat modeling, playbooks,
purple-team rule simulation, and forensic packaging for CellGuard.

Strictly read-only / defensive: analyzes telemetry from the user's own Huawei
HiLink modem without issuing offensive payloads or altering device firmware.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

# South Africa (MCC 655) and common global MCC reference for CTI enrichment.
PLMN_DIRECTORY: dict[str, dict[str, str]] = {
    "65501": {"operator": "Vodacom (Pty) Ltd", "country": "South Africa", "mcc": "655", "mnc": "01", "notes": "Major MNO"},
    "65502": {"operator": "Telkom SA Ltd (8ta / Telkom Mobile)", "country": "South Africa", "mcc": "655", "mnc": "02", "notes": "Major MNO"},
    "65505": {"operator": "Telkom SA Ltd", "country": "South Africa", "mcc": "655", "mnc": "05", "notes": "Secondary Telkom SA MNC"},
    "65506": {"operator": "Sentech", "country": "South Africa", "mcc": "655", "mnc": "06", "notes": "Broadband / legacy"},
    "65507": {"operator": "Cell C (Pty) Ltd", "country": "South Africa", "mcc": "655", "mnc": "07", "notes": "Major MNO"},
    "65510": {"operator": "MTN Group", "country": "South Africa", "mcc": "655", "mnc": "10", "notes": "Major MNO"},
    "65511": {"operator": "SAPS Gauteng", "country": "South Africa", "mcc": "655", "mnc": "11", "notes": "Public safety"},
    "65512": {"operator": "MTN (legacy/secondary)", "country": "South Africa", "mcc": "655", "mnc": "12", "notes": "MNO"},
    "65513": {"operator": "Neotel / Liquid Telecom", "country": "South Africa", "mcc": "655", "mnc": "13", "notes": "Fixed/wireless"},
    "65514": {"operator": "Neotel", "country": "South Africa", "mcc": "655", "mnc": "14", "notes": "Fixed/wireless"},
    "65519": {"operator": "Rain (Wireless Business Solutions)", "country": "South Africa", "mcc": "655", "mnc": "19", "notes": "4G/5G data-only MNO"},
    "65521": {"operator": "Cape Town Metropolitan Council", "country": "South Africa", "mcc": "655", "mnc": "21", "notes": "Municipal"},
    "65530": {"operator": "Bokamoso Consortium", "country": "South Africa", "mcc": "655", "mnc": "30", "notes": "Regional"},
    "65538": {"operator": "Rain / WBS", "country": "South Africa", "mcc": "655", "mnc": "38", "notes": "Data MNO"},
    "00101": {"operator": "3GPP Test Network", "country": "Test", "mcc": "001", "mnc": "01", "notes": "Lab/test PLMN - high anomaly indicator if seen in the wild"},
    "99999": {"operator": "Internal / Test PLMN", "country": "Test", "mcc": "999", "mnc": "99", "notes": "Non-public test PLMN"},
}

MCC_COUNTRY: dict[str, str] = {
    "001": "Test Network",
    "234": "United Kingdom",
    "262": "Germany",
    "310": "United States",
    "311": "United States",
    "655": "South Africa",
    "999": "Internal/Test",
}

SMSC_DIRECTORY: dict[str, str] = {
    "+27831000113": "MTN South Africa SMSC",
    "+27829119": "Vodacom South Africa SMSC",
    "+27841000000": "Cell C South Africa SMSC",
    "+2781191": "Telkom Mobile South Africa SMSC",
}

ICCID_COUNTRY_CODES: dict[str, str] = {
    "1": "United States / Canada",
    "20": "Egypt",
    "27": "South Africa",
    "31": "Netherlands",
    "33": "France",
    "34": "Spain",
    "39": "Italy",
    "44": "United Kingdom",
    "49": "Germany",
    "61": "Australia",
    "81": "Japan",
    "86": "China",
    "91": "India",
    "234": "Nigeria",
    "254": "Kenya",
}

ICCID_ISSUER_DIRECTORY: dict[str, str] = {
    "892700": "MTN South Africa",
    "892701": "Vodacom South Africa",
    "892702": "Telkom Mobile South Africa",
    "892707": "Cell C South Africa",
    "892710": "MTN South Africa",
}

SIM_STATE_MAP: dict[str, str] = {
    "255": "NO_SIM_CARD",
    "256": "CPIN_FAIL",
    "257": "PIN_READY",
    "258": "PIN_DISABLED",
    "259": "PIN_VALIDATED",
    "260": "PIN_REQUIRED",
    "261": "PUK_REQUIRED",
}

PIN_OPT_STATE_MAP: dict[str, str] = {
    "0": "PIN_DISABLED",
    "258": "PIN_DISABLED",
    "259": "PIN_ENABLED_VERIFIED",
    "260": "PIN_REQUIRED",
    "261": "PUK_REQUIRED",
}

# Reverse-engineered from Huawei HiLink WebUI js/main.js (MACRO_SIM_STATUS_*)
SIM_STATUS_MAP: dict[str, tuple[str, str]] = {
    "0": ("USIM_INVALID", "SIM/USIM card reported invalid or unreadable by baseband."),
    "1": ("USIM_VALID_CS_PS", "USIM valid for both CS (voice/SMS) and PS (mobile data) services."),
    "2": ("USIM_CS_INVALID", "USIM rejected/invalid for Circuit-Switched (voice/SMS) services."),
    "3": ("USIM_PS_INVALID", "USIM rejected/invalid for Packet-Switched (mobile data) services."),
    "4": (
        "USIM_PS_CS_INVALID",
        "USIM is physically readable (IMSI/ICCID/EF_ADN accessible), but rejected/invalid for both CS and PS "
        "network registration (un-recharged starter SIM, suspended/expired line, or outside home carrier coverage).",
    ),
    "240": ("ROMSIM", "Embedded ROM-SIM / virtual carrier profile."),
    "255": ("USIM_NOT_PRESENT", "No SIM/USIM card detected in slot."),
}

SMS_BOX_TYPES: dict[int, str] = {
    1: "LOCAL_INBOX",
    2: "LOCAL_SENT",
    3: "LOCAL_DRAFT",
    4: "LOCAL_TRASH",
    5: "SIM_INBOX",
    6: "SIM_SENT",
    7: "SIM_DRAFT",
    8: "MIX_INBOX",
}

SMS_STAT_MAP: dict[str, str] = {
    "0": "UNREAD",
    "1": "READ",
    "2": "UNSENT",
    "3": "SENT",
}

SMS_TYPE_MAP: dict[str, str] = {
    "1": "STANDARD",
    "2": "MULTIPART",
    "7": "DELIVERY_REPORT_OK",
    "8": "DELIVERY_REPORT_FAIL",
}

# Standard GSM-7 basic character set (3GPP TS 23.038)
_GSM7_CHARS = set(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ ÆæßÉ !\"#¤%&'()*+,-./"
    "0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿"
    "abcdefghijklmnopqrstuvwxyzäöñüà"
    "^{}\\[~]|€"
)


def luhn_is_valid(digits: str) -> bool:
    """Validate ISO/IEC 7812 Luhn check digit (used by ICCID and IMEI)."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def mask_identifier(value: str, keep_prefix: int = 5, keep_suffix: int = 2) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) <= keep_prefix + keep_suffix:
        return "*" * len(value)
    return f"{value[:keep_prefix]}{'*' * (len(value) - keep_prefix - keep_suffix)}{value[-keep_suffix:]}"


def decode_imsi_structure(imsi: str) -> dict[str, Any]:
    """Decode 3GPP TS 23.003 / ITU-T E.212 IMSI structure without retaining raw IMSI."""
    raw = (imsi or "").strip()
    digits = re.sub(r"[^0-9]", "", raw)
    if not digits:
        return {"present": False, "standard": "3GPP TS 23.003 / ITU-T E.212"}

    mcc = digits[:3]
    # Prefer exact 2-digit or 3-digit MNC match against PLMN directory; default to 2-digit for non-North-American MCCs
    if len(digits) >= 6 and digits[:6] in PLMN_DIRECTORY:
        mnc = digits[3:6]
    elif len(digits) >= 5 and digits[:5] in PLMN_DIRECTORY:
        mnc = digits[3:5]
    elif mcc in ("310", "311", "312", "313", "316", "302"):
        mnc = digits[3:6]
    else:
        mnc = digits[3:5]

    plmn = mcc + mnc
    cti = enrich_plmn(plmn)
    msin_len = max(0, len(digits) - len(plmn))
    return {
        "present": True,
        "standard": "3GPP TS 23.003 / ITU-T E.212",
        "length": len(digits),
        "valid_length": len(digits) in (14, 15),
        "mcc": mcc,
        "mnc": mnc,
        "plmn": plmn,
        "carrier": cti["operator"],
        "country": cti["country"],
        "carrier_known": cti["known"],
        "msin_length": msin_len,
        "masked": mask_identifier(digits, keep_prefix=len(plmn), keep_suffix=2),
    }


def decode_iccid_structure(iccid: str) -> dict[str, Any]:
    """Decode ITU-T E.118 / ISO 7812 / 3GPP TS 31.102 EF_ICCID structure without retaining raw ICCID."""
    raw = (iccid or "").strip().upper()
    if not raw:
        return {"present": False, "standard": "ITU-T E.118 / ISO 7812 / EF_ICCID (2FE2)"}

    has_f_pad = raw.endswith("F")
    digits = re.sub(r"[^0-9]", "", raw)
    mii = digits[:2]
    # Match ITU-T E.164 country code (1, 2, or 3 digits after MII 89)
    cc = ""
    country = "Unknown"
    for length in (3, 2, 1):
        cand = digits[2 : 2 + length]
        if cand in ICCID_COUNTRY_CODES:
            cc = cand
            country = ICCID_COUNTRY_CODES[cand]
            break
    if not cc and len(digits) >= 4:
        cc = digits[2:4]

    issuer_name = "Unknown Issuer"
    issuer_prefix = digits[: 2 + len(cc) + 2] if len(digits) >= 2 + len(cc) + 2 else digits
    for pref_len in (7, 6):
        pref = digits[:pref_len]
        if pref in ICCID_ISSUER_DIRECTORY:
            issuer_prefix = pref
            issuer_name = ICCID_ISSUER_DIRECTORY[pref]
            break

    iin = digits[2 + len(cc) : 2 + len(cc) + 2] if len(digits) >= 2 + len(cc) + 2 else ""
    luhn_ok = luhn_is_valid(digits) or (len(digits) == 20 and luhn_is_valid(digits[:19]))
    return {
        "present": True,
        "standard": "ITU-T E.118 / ISO 7812 / EF_ICCID (2FE2)",
        "raw_length": len(raw),
        "digit_length": len(digits),
        "has_bcd_f_padding": has_f_pad,
        "mii": mii,
        "mii_meaning": "Telecommunications (ISO 7812)" if mii == "89" else "Non-standard MII",
        "country_code": cc,
        "country": country,
        "iin": iin,
        "issuer_prefix": issuer_prefix,
        "issuer_name": issuer_name,
        "luhn_valid": luhn_ok,
        "masked": mask_identifier(raw, keep_prefix=min(7, len(raw)), keep_suffix=2),
    }


def decode_imei_structure(imei: str) -> dict[str, Any]:
    """Decode modem ME IMEI TAC & Luhn validity without retaining full IMEI."""
    digits = re.sub(r"[^0-9]", "", (imei or "").strip())
    if not digits:
        return {"present": False}
    return {
        "present": True,
        "length": len(digits),
        "tac": digits[:8],
        "luhn_valid": luhn_is_valid(digits),
        "masked": mask_identifier(digits, keep_prefix=8, keep_suffix=2),
    }


def analyze_sms_message(msg: dict[str, Any]) -> dict[str, Any]:
    """Normalize and annotate a decoded HiLink SMS record."""
    content_raw = str(msg.get("content", ""))
    content = html.unescape(content_raw).strip()
    phone = html.unescape(str(msg.get("phone", ""))).strip()
    smstat = str(msg.get("smstat", ""))
    sms_type = str(msg.get("sms_type", ""))
    box_type = int(msg.get("box_type") or 1)

    if sms_type == "7" and not content:
        content = "[Delivery Report: Success]"
    elif sms_type == "8" and not content:
        content = "[Delivery Report: Failed]"

    encoding = "GSM-7" if all(ch in _GSM7_CHARS for ch in content) else "UCS-2/UTF-16"
    urls = re.findall(r"https?://[^\s<>\"']+", content, flags=re.IGNORECASE)
    otp_hits = re.findall(r"\b\d{4,8}\b", content)
    digits_phone = re.sub(r"[^0-9]", "", phone)
    is_shortcode = bool(phone) and (not phone.startswith("+") and (len(digits_phone) <= 6 or not digits_phone))
    flags: list[str] = []
    if smstat == "0":
        flags.append("UNREAD")
    if urls:
        flags.append("CONTAINS_URL")
    if is_shortcode:
        flags.append("SHORTCODE_OR_ALPHA_SENDER")
    if sms_type in ("7", "8"):
        flags.append("DELIVERY_REPORT")
    if box_type in (5, 6, 7):
        flags.append("STORED_ON_SIM")
    else:
        flags.append("STORED_ON_MODEM")

    return {
        "index": str(msg.get("index", "")),
        "box_type": box_type,
        "box_name": SMS_BOX_TYPES.get(box_type, f"BOX_{box_type}"),
        "smstat": smstat,
        "status_label": SMS_STAT_MAP.get(smstat, smstat or "UNKNOWN"),
        "phone": phone,
        "content": content,
        "date": str(msg.get("date", "")),
        "sca": str(msg.get("sca", "")),
        "save_type": str(msg.get("save_type", "")),
        "priority": str(msg.get("priority", "")),
        "sms_type": sms_type,
        "sms_type_label": SMS_TYPE_MAP.get(sms_type, sms_type or "UNKNOWN"),
        "char_count": len(content),
        "encoding_guess": encoding,
        "urls": urls,
        "numeric_tokens_count": len(otp_hits),
        "flags": flags,
    }


def build_sim_inspection_report(raw: dict[str, Any]) -> dict[str, Any]:
    """Assemble a forensic, PII-safe SIM/UICC inspection report from live HiLink telemetry."""
    dev = raw.get("device") or {}
    status = raw.get("status") or {}
    pin = raw.get("pin_status") or {}
    simlock = raw.get("simlock") or {}
    sms_cnt = raw.get("sms_count") or {}
    sms_cfg = raw.get("sms_config") or {}
    pb_cnt = raw.get("pb_count") or {}
    pb_sim = list(raw.get("pb_sim") or [])
    pb_local = list(raw.get("pb_local") or [])
    profiles_data = raw.get("profiles") or {}
    mod_sw = raw.get("module_switch") or {}
    dev_cfg = raw.get("device_config") or {}
    cap_probes = raw.get("capability_probes") or {}

    imsi_info = decode_imsi_structure(dev.get("Imsi", ""))
    iccid_info = decode_iccid_structure(dev.get("Iccid", ""))
    imei_info = decode_imei_structure(dev.get("Imei", ""))

    sim_status_code = str(status.get("SimStatus", ""))
    sim_status_name, sim_status_detail = SIM_STATUS_MAP.get(
        sim_status_code, (f"UNKNOWN({sim_status_code})", "Unmapped Huawei SimStatus code.")
    )
    sim_state_code = str(pin.get("SimState", ""))
    sim_state_name = SIM_STATE_MAP.get(sim_state_code, f"UNKNOWN({sim_state_code})")
    pin_opt_code = str(pin.get("PinOptState", ""))
    pin_opt_name = PIN_OPT_STATE_MAP.get(pin_opt_code, f"UNKNOWN({pin_opt_code})")
    work_mode = str(dev.get("workmode", ""))
    service_status = str(status.get("ServiceStatus", ""))

    # Build plain-English diagnosis
    if not imsi_info.get("present") and sim_state_code == "255":
        diagnosis = "No SIM/USIM card detected in the modem slot."
    elif sim_status_code == "4":
        carrier = imsi_info.get("carrier") or "carrier"
        diagnosis = (
            f"SIM card is electrically healthy and unlocked ({sim_state_name}, {carrier} PLMN "
            f"{imsi_info.get('plmn', '?')}), but SimStatus=4 (USIM_PS_CS_INVALID) means the cellular "
            f"network rejected both CS (voice/SMS) and PS (data) registration. Common causes: "
            f"un-recharged starter SIM, inactive/deactivated SIM, or no home-carrier 2G/3G coverage at this location."
        )
    elif sim_status_code == "1":
        diagnosis = (
            f"SIM card is active and accepted for both CS and PS services "
            f"({imsi_info.get('carrier', 'Unknown')} / workmode={work_mode or 'unknown'})."
        )
    else:
        diagnosis = f"{sim_status_name}: {sim_status_detail}"

    smsc = str(sms_cfg.get("Sca", ""))
    smsc_carrier = enrich_smsc(smsc)
    profiles = profiles_data.get("profiles") or []
    current_prof = str(profiles_data.get("current_profile", ""))
    clean_profiles = []
    for p in profiles:
        clean_profiles.append(
            {
                "index": str(p.get("Index", "")),
                "is_active": str(p.get("Index", "")) == current_prof,
                "name": str(p.get("Name", "")),
                "apn": str(p.get("ApnName", "")),
                "dial_num": str(p.get("DialupNum", "")),
                "username": str(p.get("Username", "")),
                "has_password": bool(p.get("Password")),
                "auth_mode": str(p.get("AuthMode", "")),
                "ip_type": str(p.get("iptype", "")),
                "read_only": str(p.get("ReadOnly", "")),
            }
        )

    savepin_cfg = dev_cfg.get("savepin") if isinstance(dev_cfg.get("savepin"), dict) else {}

    # 3GPP TS 31.102 / GSM 11.11 Elementary File visibility map
    elementary_files = [
        {
            "ef": "EF_ICCID",
            "file_id": "3F00/2FE2",
            "purpose": "Integrated Circuit Card Identifier (10-byte swapped-nibble BCD)",
            "hilink_access": "READABLE" if iccid_info.get("present") else "UNAVAILABLE",
            "observed": (
                f"{iccid_info.get('masked')} · MII={iccid_info.get('mii')}, CC={iccid_info.get('country_code')} "
                f"({iccid_info.get('country')}), Issuer={iccid_info.get('issuer_name')}, "
                f"Luhn={'PASS' if iccid_info.get('luhn_valid') else 'FAIL'}"
                + (", BCD F-padded" if iccid_info.get("has_bcd_f_padding") else "")
                if iccid_info.get("present")
                else "Not present"
            ),
            "tier": "Tier 1 (HiLink HTTP)",
        },
        {
            "ef": "EF_IMSI",
            "file_id": "7FFF/6F07",
            "purpose": "International Mobile Subscriber Identity (MCC + MNC + MSIN)",
            "hilink_access": "READABLE" if imsi_info.get("present") else "UNAVAILABLE",
            "observed": (
                f"{imsi_info.get('masked')} · MCC={imsi_info.get('mcc')} MNC={imsi_info.get('mnc')} "
                f"({imsi_info.get('carrier')}, {imsi_info.get('country')})"
                if imsi_info.get("present")
                else "Not present"
            ),
            "tier": "Tier 1 (HiLink HTTP)",
        },
        {
            "ef": "EF_MSISDN",
            "file_id": "7FFF/6F40",
            "purpose": "Subscriber own phone number stored on SIM",
            "hilink_access": "READABLE",
            "observed": "Populated in /api/device/information" if dev.get("Msisdn") else "Empty on SIM EF_MSISDN (check EF_ADN / Welcome SMS)",
            "tier": "Tier 1 (HiLink HTTP)",
        },
        {
            "ef": "EF_ADN",
            "file_id": "7F10/6F3A",
            "purpose": "SIM Abbreviated Dialing Numbers (SIM Phonebook)",
            "hilink_access": "READABLE_HIDDEN_API" if pb_cnt.get("SimMax") else "UNAVAILABLE",
            "observed": (
                f"{pb_cnt.get('SimUsed', len(pb_sim))}/{pb_cnt.get('SimMax', '?')} slots used "
                f"(API active despite pb_enabled={mod_sw.get('pb_enabled', '?')} hiding stock WebUI menu)"
            ),
            "tier": "Tier 1 (HiLink HTTP — POST /api/pb/pb-list SaveType=1)",
        },
        {
            "ef": "EF_SMS",
            "file_id": "7F10/6F3C",
            "purpose": "Short Messages stored directly in SIM EEPROM",
            "hilink_access": "READABLE",
            "observed": f"{sms_cnt.get('SimUsed', '0')}/{sms_cnt.get('SimMax', '?')} SIM slots used (Local flash: {sms_cnt.get('LocalInbox', '0')}/{sms_cnt.get('LocalMax', '?')})",
            "tier": "Tier 1 (HiLink HTTP — POST /api/sms/sms-list BoxType=5..7)",
        },
        {
            "ef": "EF_SMSP",
            "file_id": "7F10/6F42",
            "purpose": "SMS Parameters (SMSC Service Center Address & Validity)",
            "hilink_access": "READABLE",
            "observed": f"{smsc_carrier} · Validity={sms_cfg.get('Validity', '?')} min · SaveMode={sms_cfg.get('SaveMode', '?')}",
            "tier": "Tier 1 (HiLink HTTP — GET /api/sms/config)",
        },
        {
            "ef": "EF_DIR",
            "file_id": "3F00/2F00",
            "purpose": "Application Directory (USIM / ISIM / Java Card Applet AIDs)",
            "hilink_access": "HIDDEN_BY_HILINK",
            "observed": "Not exposed over HiLink XML HTTP API",
            "tier": "Tier 2 (AT+CRSM=178,12032) or Tier 3 (PC/SC pySim-shell)",
        },
        {
            "ef": "EF_UST / EF_SST",
            "file_id": "7FFF/6F38",
            "purpose": "USIM Service Table (feature bitmask: 5G/SUCI, GBA, STK, Call Control, FDN, etc.)",
            "hilink_access": "HIDDEN_BY_HILINK",
            "observed": "Not exposed over HiLink XML HTTP API",
            "tier": "Tier 2 (AT+CRSM=176,28472) or Tier 3 (PC/SC pySim-shell)",
        },
        {
            "ef": "EF_FPLMN",
            "file_id": "7FFF/6F7B",
            "purpose": "Forbidden PLMNs cached by baseband after network rejects",
            "hilink_access": "INFERRED_VIA_PLMN_SCAN",
            "observed": "Raw EF bytes hidden; forbidden status visible per network in /api/net/plmn-list",
            "tier": "Tier 2 (AT+CRSM=176,28539) or Tier 3 (PC/SC pySim-shell)",
        },
        {
            "ef": "EF_LOCI",
            "file_id": "7FFF/6F7E",
            "purpose": "Location Information (last TMSI, LAI, update status)",
            "hilink_access": "HIDDEN_BY_HILINK",
            "observed": "Not exposed over HiLink XML HTTP API",
            "tier": "Tier 2 (AT+CRSM=176,28542) or Tier 3 (PC/SC pySim-shell)",
        },
        {
            "ef": "EF_SPN / EF_PLMNwAcT",
            "file_id": "7FFF/6F46, 6F60",
            "purpose": "Service Provider Name & User/Operator Preferred Network Lists",
            "hilink_access": "HIDDEN_BY_HILINK",
            "observed": "Not exposed over HiLink XML HTTP API",
            "tier": "Tier 2 (AT+CRSM) or Tier 3 (PC/SC pySim-shell)",
        },
        {
            "ef": "ATR / Silicon OS",
            "file_id": "ISO 7816-3",
            "purpose": "Smartcard Answer-To-Reset (identifies chip vendor & Java Card OS)",
            "hilink_access": "HIDDEN_BY_HILINK",
            "observed": "Baseband terminates ISO 7816-3 directly; ATR not surfaced over HiLink",
            "tier": "Tier 3 (USB CCID PC/SC Reader + pcsc_scan / pySim)",
        },
        {
            "ef": "Ki / OPc / ADM1 Keys",
            "file_id": "Secure Element",
            "purpose": "3GPP Milenage / TUAK root authentication & operator admin keys",
            "hilink_access": "HW_PROTECTED",
            "observed": "Write-only / hardware-isolated inside commercial UICC secure element; non-readable on modern USIMs",
            "tier": "Non-extractable by design (use programmable test SIMs like sysmoISIM for lab testing)",
        },
    ]

    def _cap_status(ep_key: str, default_note: str) -> dict[str, str]:
        res = cap_probes.get(ep_key) or {}
        err = res.get("__error__")
        if err == "100002":
            return {"status": "UNSUPPORTED_100002", "detail": f"Firmware returned 100002 (not supported). {default_note}"}
        if err:
            return {"status": f"ERROR_{err}", "detail": f"Firmware returned error {err}. {default_note}"}
        if res.get("__transport_error__"):
            return {"status": "UNREACHABLE", "detail": str(res["__transport_error__"])}
        if res:
            return {"status": "SUPPORTED", "detail": default_note}
        return {"status": "NOT_TESTED", "detail": default_note}

    sms_reachable = not sms_cnt.get("__transport_error__") and bool(sms_cnt)
    dev_reachable = not dev.get("__transport_error__") and bool(dev)
    hilink_capabilities = [
        {
            "feature": "SMS Read (Local + SIM Boxes 1–7)",
            "endpoint": "POST /api/sms/sms-list",
            "webui_flag": f"sms_enabled={mod_sw.get('sms_enabled', '?')}",
            "status": "SUPPORTED" if sms_reachable else "UNREACHABLE",
            "detail": "Active even though stock WebUI leaves <sms></sms> blank in top menu.",
        },
        {
            "feature": "SIM Phonebook (EF_ADN Read)",
            "endpoint": "POST /api/pb/pb-list (SaveType=1)",
            "webui_flag": f"pb_enabled={mod_sw.get('pb_enabled', '?')}",
            "status": "SUPPORTED" if pb_cnt.get("SimMax") else "UNAVAILABLE",
            "detail": f"Hidden in stock WebUI (pb_enabled={mod_sw.get('pb_enabled', '?')}), yet API returns {len(pb_sim)} SIM records ({pb_cnt.get('SimMax', '?')} max).",
        },
        {
            "feature": "SIM Identity & Lock Status",
            "endpoint": "GET /api/device/information, /api/pin/*",
            "webui_flag": "always on",
            "status": "SUPPORTED" if dev_reachable else "UNREACHABLE",
            "detail": "Exposes IMSI/ICCID/SimState/PIN/PUK/SimLock (CellGuard redacts raw subscriber IDs).",
        },
        {
            "feature": "Auto-Matched Carrier APN Profiles",
            "endpoint": "GET /api/dialup/profiles",
            "webui_flag": f"dataswitch_enabled={mod_sw.get('dataswitch_enabled', '?')}",
            "status": "SUPPORTED" if clean_profiles else "EMPTY",
            "detail": f"Modem auto-loaded {len(clean_profiles)} carrier APN profile(s) matched to SIM PLMN.",
        },
        {
            "feature": "SIM Application Toolkit (STK Applets)",
            "endpoint": "POST /api/stk/stk-get-main, GET /api/stk/stk-query",
            "webui_flag": f"stk_enabled={mod_sw.get('stk_enabled', '?')}",
            **_cap_status("stk", "WebUI bundles /js/stk.js, but E3531 HiLink firmware disables STK daemon."),
        },
        {
            "feature": "USSD Interactive Codes",
            "endpoint": "GET /api/ussd/get, POST /api/ussd/send",
            "webui_flag": f"ussd_enabled={mod_sw.get('ussd_enabled', '?')}",
            **_cap_status("ussd", "WebUI bundles /js/ussd.js, but firmware disables USSD endpoint."),
        },
        {
            "feature": "Cell Broadcast (CBS)",
            "endpoint": "GET /api/sms/get-cbsnewslist",
            "webui_flag": f"cbs_enabled={mod_sw.get('cbs_enabled', '?')}",
            **_cap_status("cbs", "Cell Broadcast news list disabled in firmware."),
        },
        {
            "feature": "Virtual SIM (vSIM)",
            "endpoint": "GET /api/vsim/operateswitch-vsim",
            "webui_flag": "n/a",
            **_cap_status("vsim", "vSIM switch not supported on E3531 hardware."),
        },
        {
            "feature": "SIM OTA Status",
            "endpoint": "GET /api/ota/status",
            "webui_flag": f"ota_enabled={mod_sw.get('ota_enabled', '?')}",
            **_cap_status("ota", "OTA status endpoint not exposed on this firmware."),
        },
    ]

    reverse_engineering_tiers = [
        {
            "tier": "Tier 1 · HiLink HTTP API (Active Now — Zero Risk)",
            "access": "USB CDC-Ethernet (192.168.8.1) via CellGuard",
            "what_you_can_do": [
                "Read all Local & SIM SMS boxes (Inbox, Sent, Draft, Trash) with full metadata & URL/encoding inspection.",
                "Dump SIM Phonebook (EF_ADN) even though Huawei's stock WebUI hides the phonebook menu.",
                "Decode IMSI (MCC/MNC/carrier), ICCID (MII/CC/IIN/Luhn/BCD padding), SimStatus rejection reason, PIN/PUK/SimLock counters, SMSC, and carrier APN profiles.",
                "Monitor RF signal floor, nearby PLMNs, and SIM state changes continuously.",
            ],
            "limits": "No raw ISO 7816 APDU passthrough; STK/USSD/CBS disabled by firmware (error 100002).",
        },
        {
            "tier": "Tier 2 · Serial AT Modem Mode (Temporary Debug Mode — Moderate Caution)",
            "access": "Huawei PCUI/AT serial port (/dev/ttyUSB*) via usb_modeswitch or switchDebugMode (resets on unplug)",
            "what_you_can_do": [
                "Read raw SIM Elementary Files via 3GPP TS 27.007 AT+CRSM: EF_DIR (2F00 applet AIDs), EF_UST (6F38 enabled USIM services), EF_FPLMN (6F7B forbidden networks), EF_LOCI (6F7E last TMSI/LAI), EF_SPN (6F46), EF_ECC (6FB7).",
                "Send raw ISO 7816-4 APDUs with AT+CSIM / AT+CCHO (Logical Channels) to inspect GlobalPlatform / ETSI TS 102 221 card structure.",
                "Query baseband diagnostics (AT^SYSINFOEX, AT^MONSC, AT^MONNC, AT+COPS=?, AT+CPIN?).",
            ],
            "limits": "CellGuard never switches USB mode automatically to stay zero-brick-risk. Baseband still filters some sensitive APDUs.",
        },
        {
            "tier": "Tier 3 · Direct USB PC/SC Smart Card Reader (Full Standards Inspection)",
            "access": "Standard ~$10 USB CCID smartcard reader + pcsc-lite + Osmocom pySim-shell / opensc-tool",
            "what_you_can_do": [
                "Read raw ISO 7816-3 ATR (Answer-To-Reset) to fingerprint exact smartcard silicon & Java Card OS vendor.",
                "Walk the full MF (3F00) -> DF_TELECOM (7F10) / ADF_USIM (7FFF) filesystem tree and parse EF_ARR access control rules.",
                "Enumerate AIDs in EF_DIR, inspect proactive STK menu profiles, and inspect non-protected EFs directly.",
                "With programmable lab SIMs (e.g., sysmoISIM-SJA2 where you own ADM1), test custom applets, EF edits, and 5G/LTE lab auth.",
            ],
            "limits": "Commercial operator USIMs keep Ki, OPc, OTA keys, and ADM1 inside hardware-isolated secure element memory; they cannot be extracted.",
        },
    ]

    return {
        "ts": utc_now(),
        "present": bool(imsi_info.get("present") or iccid_info.get("present")),
        "imsi": imsi_info,
        "iccid": iccid_info,
        "me_imei": imei_info,
        "msisdn_in_ef": bool(dev.get("Msisdn")),
        "registration": {
            "sim_status_code": sim_status_code,
            "sim_status_name": sim_status_name,
            "sim_status_detail": sim_status_detail,
            "sim_state_code": sim_state_code,
            "sim_state_name": sim_state_name,
            "pin_opt_state_code": pin_opt_code,
            "pin_opt_state_name": pin_opt_name,
            "pin_retries": str(pin.get("SimPinTimes", "")),
            "puk_retries": str(pin.get("SimPukTimes", "")),
            "simlock_enabled": str(simlock.get("SimLockEnable", "")),
            "simlock_retries": str(simlock.get("SimLockRemainTimes", "")),
            "work_mode": work_mode,
            "service_status": service_status,
            "roaming_status": str(status.get("RoamingStatus", "")),
            "savepin_enabled": str(savepin_cfg.get("simsavepinenable", "")),
            "savepin_encrypt_method": str(savepin_cfg.get("encryptmethod", "")),
            "diagnosis": diagnosis,
        },
        "storage": {
            "sim_sms_used": str(sms_cnt.get("SimUsed", "0")),
            "sim_sms_max": str(sms_cnt.get("SimMax", "0")),
            "local_sms_inbox": str(sms_cnt.get("LocalInbox", "0")),
            "local_sms_unread": str(sms_cnt.get("LocalUnread", "0")),
            "local_sms_max": str(sms_cnt.get("LocalMax", "0")),
            "sim_pb_used": str(pb_cnt.get("SimUsed", str(len(pb_sim)))),
            "sim_pb_max": str(pb_cnt.get("SimMax", "0")),
            "local_pb_used": str(pb_cnt.get("LocalUsed", str(len(pb_local)))),
            "local_pb_max": str(pb_cnt.get("LocalMax", "0")),
            "smsc": smsc,
            "smsc_carrier": smsc_carrier,
            "sms_validity_min": str(sms_cfg.get("Validity", "")),
            "sms_save_mode": str(sms_cfg.get("SaveMode", "")),
        },
        "apn_profiles": clean_profiles,
        "phonebook_sim": pb_sim,
        "phonebook_local": pb_local,
        "elementary_files": elementary_files,
        "hilink_capabilities": hilink_capabilities,
        "reverse_engineering_tiers": reverse_engineering_tiers,
    }


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def enrich_plmn(numeric: str, fallback_name: str = "") -> dict[str, Any]:
    numeric = (numeric or "").strip()
    if numeric in PLMN_DIRECTORY:
        info = dict(PLMN_DIRECTORY[numeric])
        info["numeric"] = numeric
        info["known"] = True
        info["is_test_plmn"] = numeric.startswith(("001", "999"))
        return info
    mcc = numeric[:3] if len(numeric) >= 3 else ""
    mnc = numeric[3:] if len(numeric) > 3 else ""
    return {
        "numeric": numeric,
        "operator": fallback_name or "Unknown Operator",
        "country": MCC_COUNTRY.get(mcc, "Unknown"),
        "mcc": mcc,
        "mnc": mnc,
        "notes": "Not in local directory; verify against ITU/GSMA PLMN allocation.",
        "known": False,
        "is_test_plmn": mcc in ("001", "999"),
    }


def enrich_smsc(sca: str) -> str:
    sca = (sca or "").strip()
    if not sca:
        return "Not configured"
    for prefix, label in SMSC_DIRECTORY.items():
        if sca.startswith(prefix):
            return f"{label} ({sca})"
    return f"Unlisted SMSC ({sca})"


def evaluate_red_team_audit(
    snap: dict[str, Any] | None,
    discovered_endpoints: list[str] | None = None,
) -> dict[str, Any]:
    """Passive, read-only attack-surface & hardening audit of the attached HiLink modem."""
    findings: list[dict[str, Any]] = []
    score = 100

    def add_finding(
        fid: str,
        severity: str,
        vector: str,
        title: str,
        evidence: str,
        remediation: str,
        penalty: int,
        status: str = "FAIL",
    ) -> None:
        nonlocal score
        if status == "FAIL":
            score = max(0, score - penalty)
        findings.append(
            {
                "id": fid,
                "severity": severity,
                "vector": vector,
                "status": status,
                "title": title,
                "evidence": evidence,
                "remediation": remediation,
                "penalty": penalty if status == "FAIL" else 0,
            }
        )

    if not snap:
        return {
            "ts": utc_now(),
            "score": None,
            "grade": "N/A",
            "findings": [],
            "endpoint_count": len(discovered_endpoints or []),
            "summary": "No modem snapshot collected yet.",
        }

    sec = snap.get("security") or {}
    dev = snap.get("device") or {}
    status = snap.get("status") or {}

    # 1. Unauthenticated HiLink WebUI / API
    login_req = sec.get("webui_login_required")
    if login_req == "0":
        add_finding(
            "RED-001",
            "HIGH",
            "LAN / HiLink API",
            "HiLink WebUI authentication disabled (login=0)",
            "/config/global/config.xml reports <login>0</login>; any local process on the host can invoke modem APIs without credentials.",
            "Keep eth1 isolated to localhost/trusted host only, do not bridge eth1 directly to untrusted networks, and restrict host firewall access to 192.168.8.1.",
            18,
        )
    elif login_req == "1":
        add_finding(
            "RED-001",
            "INFO",
            "LAN / HiLink API",
            "HiLink WebUI authentication enabled",
            "/config/global/config.xml reports <login>1</login>.",
            "Ensure default admin credentials are changed.",
            0,
            status="PASS",
        )

    # 2. Cleartext HTTP management plane
    add_finding(
        "RED-002",
        "MEDIUM",
        "LAN / HiLink API",
        "Management API uses cleartext HTTP (192.168.8.1)",
        "Huawei E3531 HiLink firmware serves /api/* over unencrypted HTTP over USB CDC-Ethernet.",
        "Acceptable only across local USB link; never expose 192.168.8.1 via port-forwarding or LAN routing.",
        8,
    )

    # 3. Legacy 2G/3G-only RF hardware exposure
    support_mode = dev.get("support_mode", "")
    if "LTE" not in support_mode.upper() and support_mode:
        add_finding(
            "RED-003",
            "HIGH",
            "RF / Air Interface",
            "Legacy 2G/3G-only radio (no 4G LTE / 5G)",
            f"Device supportmode='{support_mode}' (Huawei {dev.get('name', 'unknown')} / {dev.get('hardware_version', '')}). Lacks LTE/5G security enhancements and is vulnerable to GSM/UMTS downgrade risks.",
            "Avoid carrying sensitive unencrypted traffic; lock to 3G-only (WCDMA) when carrier allows, and layer end-to-end TLS/VPN (e.g., WireGuard/WARP).",
            15,
        )

    # 4. UPnP enabled
    if sec.get("upnp_status") == "1":
        add_finding(
            "RED-004",
            "MEDIUM",
            "LAN / HiLink API",
            "UPnP enabled on modem router",
            "/api/security/upnp reports UpnpStatus=1, allowing automatic port-mapping requests.",
            "Disable UPnP in HiLink security settings if not needed.",
            10,
        )
    elif sec.get("upnp_status") == "0":
        add_finding(
            "RED-004",
            "INFO",
            "LAN / HiLink API",
            "UPnP disabled",
            "/api/security/upnp reports UpnpStatus=0.",
            "Keep disabled.",
            0,
            status="PASS",
        )

    # 5. SIP ALG enabled
    if sec.get("sip_status") == "1":
        add_finding(
            "RED-005",
            "LOW",
            "LAN / HiLink API",
            "SIP ALG active on port 5060",
            f"/api/security/sip reports SipStatus=1, SipPort={sec.get('sip_port', '5060')}. SIP ALGs expand router parser attack surface and can break encrypted VoIP.",
            "Disable SIP ALG if VoIP via the modem is unused.",
            5,
        )

    # 6. Firewall status
    if sec.get("firewall_main") == "0":
        add_finding(
            "RED-006",
            "HIGH",
            "LAN / HiLink API",
            "Modem main firewall disabled",
            "/api/security/firewall-switch reports FirewallMainSwitch=0.",
            "Enable FirewallMainSwitch and keep WAN ping disabled.",
            20,
        )
    elif sec.get("firewall_main") == "1":
        add_finding(
            "RED-006",
            "INFO",
            "LAN / HiLink API",
            "Modem main firewall active",
            f"FirewallMainSwitch=1, IPFilter={sec.get('firewall_ip_filter')}, WanPing={sec.get('firewall_wan_ping')}.",
            "Keep enabled.",
            0,
            status="PASS",
        )

    # 7. DMZ enabled
    if sec.get("dmz_status") == "1":
        add_finding(
            "RED-007",
            "HIGH",
            "LAN / HiLink API",
            "DMZ host exposure enabled",
            f"/api/security/dmz reports DmzStatus=1 targeting {sec.get('dmz_ip', 'unknown')}.",
            "Disable DMZ unless explicitly required for an isolated honeypot.",
            18,
        )
    elif sec.get("dmz_status") == "0":
        add_finding(
            "RED-007",
            "INFO",
            "LAN / HiLink API",
            "DMZ disabled",
            "/api/security/dmz reports DmzStatus=0.",
            "Keep disabled.",
            0,
            status="PASS",
        )

    # 8. Mode-switch debug pages present
    eps = discovered_endpoints or []
    if "/api/device/mode" in eps:
        add_finding(
            "RED-008",
            "MEDIUM",
            "USB / Firmware Surface",
            "Hidden USB mode-switch endpoints present in WebUI",
            "WebUI serves /html/switchDebugMode.html, /html/switchProjectMode.html, and /js/switchmode.js targeting /api/device/mode.",
            "Restrict local browser/host access to 192.168.8.1 so untrusted web pages cannot attempt CSRF/mode toggles (HiLink CSRF token mitigates cross-origin calls).",
            8,
        )

    # 9. SIM PIN protection check (0 or Huawei 258 = PIN disabled)
    pin_opt = sec.get("pin_opt_state")
    if dev.get("has_imsi") and pin_opt in ("0", "258"):
        add_finding(
            "RED-009",
            "LOW",
            "SIM / UICC",
            f"SIM PIN lock disabled (PinOptState={pin_opt})",
            "Inserted SIM boots without a PIN prompt; physical removal allows immediate use in another device.",
            "Enable SIM PIN if the modem is used unattended or travels with an active SIM.",
            6,
        )

    # 10. Baseband telemetry blindspot (Type 0 / L3)
    add_finding(
        "RED-010",
        "INFO",
        "RF / Baseband Telemetry",
        "No raw L2/L3 DIAG tap (Type 0 SMS & A5/0 ciphering invisible)",
        "HiSilicon HiLink API exposes high-level XML counters only; Type 0 SMS is silently discarded in baseband per 3GPP TS 23.040.",
        "Pair with a rooted Qualcomm DIAG handset (SnoopSnitch/QCSuper/SCAT) or passive SDR when full L3/silent-SMS detection is required.",
        0,
        status="LIMITATION",
    )

    # 11. NAT type note
    if sec.get("nat_type") == "1":
        add_finding(
            "RED-011",
            "INFO",
            "LAN / HiLink API",
            "Symmetric/Cone NAT active",
            f"/api/security/nat reports NATType={sec.get('nat_type')} (standard HiLink NAT).",
            "Review NAT rules if hosting inbound services.",
            0,
            status="PASS",
        )

    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 45 else "F"
    fail_counts = {
        sev: sum(1 for f in findings if f["status"] == "FAIL" and f["severity"] == sev)
        for sev in ("HIGH", "MEDIUM", "LOW")
    }
    return {
        "ts": utc_now(),
        "score": score,
        "grade": grade,
        "fail_counts": fail_counts,
        "findings": findings,
        "endpoint_count": len(eps),
        "endpoints": eps,
        "summary": (
            f"Hardening score {score}/100 (Grade {grade}) — "
            f"{fail_counts['HIGH']} high, {fail_counts['MEDIUM']} medium, {fail_counts['LOW']} low passive findings."
        ),
    }


def build_threat_model(snap: dict[str, Any] | None, host_info: dict[str, Any]) -> list[dict[str, Any]]:
    """Yellow Team multi-vector threat model with live posture indicators."""
    dev = (snap or {}).get("device") or {}
    sec = (snap or {}).get("security") or {}
    status = (snap or {}).get("status") or {}

    return [
        {
            "vector": "RF / Air Interface (2G/3G)",
            "exposure": "HIGH",
            "surface": f"Mode={dev.get('support_mode') or 'WCDMA|GSM'}, WorkMode={dev.get('work_mode') or 'unknown'}",
            "threats": [
                "IMSI-catcher / rogue base station forcing 3G -> 2G downgrade",
                "Weak/disabled GSM ciphering (A5/0) undetectable via HiLink HTTP API",
                "Type 0 (silent) SMS silently acknowledged inside baseband (blindspot)",
                "Unrecognized/test PLMN broadcasting (e.g., 00101 / 99999)",
            ],
            "controls": [
                "CellGuard RAT downgrade, Cell ID/SC mismatch, signal jump & PLMN diff rules",
                "End-to-end encryption (TLS + VPN/WARP) above cellular layer",
                "Use Qualcomm DIAG or passive SDR when L3/Type 0 assurance is mandatory",
            ],
        },
        {
            "vector": "SIM / UICC Boundary",
            "exposure": "MEDIUM" if dev.get("has_imsi") else "LOW",
            "surface": f"SIM present={dev.get('has_imsi')}, SimState={sec.get('sim_state', '-')}, PinOpt={sec.get('pin_opt_state', '-')}",
            "threats": [
                "Physical SIM extraction when SIM PIN is disabled",
                "SIM toolkit (STK) / OTA binary SMS provisioning risks",
                "Identifier leakage (IMSI/ICCID/IMEI) in logs or screenshots",
            ],
            "controls": [
                "CellGuard automatically redacts IMEI/IMSI/ICCID/Serial/MAC before DB/UI output",
                "Module flags show stk_enabled=0 and ota_enabled=0 in HiLink UI",
                "Enable SIM PIN for field deployments",
            ],
        },
        {
            "vector": "USB & Host Kernel Bus",
            "exposure": "MEDIUM",
            "surface": "USB 12d1:14dc (cdc_ether -> eth1 + usb-storage -> sdb)",
            "threats": [
                "USB mode-switch / BadUSB-style descriptor changes",
                "Accidental default-route hijack by USB Ethernet DHCP",
                "NetworkManager auto-binding wrong profile (observed with Wired connection 1)",
            ],
            "controls": [
                "Dedicated NetworkManager profile with ipv4.never-default=yes and ipv4.ignore-auto-dns=yes",
                "Keep Wired connection 1 untouched; wlan0 remains primary default route",
                "Read-only telemetry scripts never invoke /api/device/mode or firmware flashers",
            ],
        },
        {
            "vector": "LAN / HiLink Management Plane",
            "exposure": "HIGH" if sec.get("webui_login_required") == "0" else "MEDIUM",
            "surface": f"HTTP 192.168.8.1 (login={sec.get('webui_login_required', '?')}, FW={sec.get('firewall_main', '?')}, UPnP={sec.get('upnp_status', '?')})",
            "threats": [
                "Unauthenticated local API access (login=0)",
                "UPnP / SIP ALG unnecessary attack surface on modem router",
                "Cross-origin CSRF attempts against 192.168.8.1 from browser tabs",
            ],
            "controls": [
                "HiLink SesTokInfo + __RequestVerificationToken header protection",
                "CellGuard dashboard binds to 127.0.0.1 by default (or explicit waydroid0 IP)",
                "Disable UPnP/SIP ALG and keep DMZ off",
            ],
        },
        {
            "vector": "Host / Waydroid Container Boundary",
            "exposure": "LOW" if not host_info.get("waydroid_installed") else "MEDIUM",
            "surface": f"Wayland={host_info.get('wayland_display') or 'no'}, binder_linux={host_info.get('binder_available')}, Waydroid={host_info.get('waydroid_installed')}",
            "threats": [
                "Exposing host dashboard on 0.0.0.0 leaks telemetry to untrusted Wi-Fi peers",
                "Android apps inside Waydroid cannot verify baseband integrity (no RIL / /dev/diag)",
            ],
            "controls": [
                "Bind CellGuard strictly to 127.0.0.1 or waydroid0 bridge IP (never 0.0.0.0 on public Wi-Fi)",
                "Use Waydroid solely as a viewer/bridge while keeping collection & SQLite storage on Linux",
            ],
        },
    ]


PURPLE_SCENARIOS: dict[str, dict[str, Any]] = {
    "rat_downgrade": {
        "name": "3G -> 2G Downgrade Simulation",
        "expected_rule": "rat_downgrade",
        "severity": "HIGH",
        "description": "Simulates an active WCDMA (3G) session forced down to GSM (2G) while remaining in service.",
        "baseline": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "20401", "sc": "114", "rscp": "-82dBm", "plmn": "65510"},
        "event": {"net_type": "GSM", "net_gen": 2, "svc": "2", "cell_id": "20401", "sc": "114", "rscp": "-80dBm", "plmn": "65510"},
    },
    "code_mismatch_same_cell": {
        "name": "Scrambling Code / PCI Spoof Check",
        "expected_rule": "code_mismatch_same_cell",
        "severity": "HIGH",
        "description": "Simulates a scrambling-code change while reporting the exact same Cell ID.",
        "baseline": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "20401", "sc": "114", "rscp": "-86dBm", "plmn": "65510"},
        "event": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "20401", "sc": "412", "rscp": "-84dBm", "plmn": "65510"},
    },
    "signal_jump": {
        "name": "Abrupt Signal Spike (+28 dB)",
        "expected_rule": "signal_jump",
        "severity": "MEDIUM",
        "description": "Simulates a sudden +28 dB RSCP jump typical of a nearby high-power transmitter.",
        "baseline": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "20401", "sc": "114", "rscp": "-96dBm", "plmn": "65510"},
        "event": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "20401", "sc": "114", "rscp": "-68dBm", "plmn": "65510"},
    },
    "new_plmn_seen": {
        "name": "Unexpected / Test PLMN Broadcast (00101)",
        "expected_rule": "new_plmn_seen",
        "severity": "MEDIUM",
        "description": "Simulates a test PLMN (00101) appearing in /api/net/plmn-list between scans.",
        "baseline": {"nearby_plmns": [{"numeric": "65501", "rat_code": "2"}, {"numeric": "65502", "rat_code": "2"}]},
        "event": {"nearby_plmns": [{"numeric": "65501", "rat_code": "2"}, {"numeric": "65502", "rat_code": "2"}, {"numeric": "00101", "rat_code": "0"}]},
    },
    "operator_change": {
        "name": "Unexpected Serving Operator Switch",
        "expected_rule": "operator_change",
        "severity": "HIGH",
        "description": "Simulates serving operator switching mid-session from 65510 to 00101.",
        "baseline": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "20401", "sc": "114", "rscp": "-84dBm", "plmn": "65510"},
        "event": {"net_type": "WCDMA", "net_gen": 3, "svc": "2", "cell_id": "99901", "sc": "12", "rscp": "-72dBm", "plmn": "00101"},
    },
    "config_drift": {
        "name": "Security Config Drift (Firewall Disabled)",
        "expected_rule": "config_drift",
        "severity": "HIGH",
        "description": "Simulates modem FirewallMainSwitch flipping from 1 to 0 or DMZ activating unexpectedly.",
        "baseline": {"firewall_main": "1", "dmz_status": "0", "upnp_status": "1"},
        "event": {"firewall_main": "0", "dmz_status": "1", "upnp_status": "1"},
    },
    "sms_count_increase": {
        "name": "Standard SMS Counter Delta",
        "expected_rule": "sms_count_increase",
        "severity": "INFO",
        "description": "Verifies Blue Team detects standard inbox counter increments (not Type 0 SMS).",
        "baseline": {"local_inbox": "1", "local_unread": "1"},
        "event": {"local_inbox": "2", "local_unread": "2"},
    },
}


ORANGE_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "id": "PB-01",
        "rule": "rat_downgrade",
        "title": "Handling 3G -> 2G Downgrade Alerts",
        "steps": [
            "Check if you moved indoors/underground where 3G coverage naturally drops.",
            "Trigger a live PLMN scan and compare nearby networks against your baseline.",
            "Check RSCP/signal charts: a downgrade accompanied by an unusually strong signal (+20 dB jump) warrants heightened scrutiny.",
            "Avoid unencrypted calls/SMS; rely on end-to-end encrypted apps over VPN/Wi-Fi.",
        ],
    },
    {
        "id": "PB-02",
        "rule": "new_plmn_seen / operator_change",
        "title": "Investigating Unknown or Test PLMNs",
        "steps": [
            "Check the CTI PLMN Directory tab to confirm whether the MCC/MNC belongs to a legitimate local carrier (e.g., 65501/65502/65505/65507/65510 in South Africa).",
            "Treat test PLMNs (00101 / 99999) outside an authorized RF lab as high-priority anomalies.",
            "Export a White Team Forensic Evidence Bundle (JSON + SHA-256) immediately to preserve timestamped observations.",
        ],
    },
    {
        "id": "PB-03",
        "rule": "config_drift",
        "title": "Responding to Modem Security Config Drift",
        "steps": [
            "Review the DFIR Snapshot Diff tab to see which security field changed (Firewall, DMZ, UPnP, SIP, SIM lock).",
            "Inspect local processes that have network access to 192.168.8.1.",
            "Restore desired firewall/DMZ settings and verify no unwanted port forwarding exists.",
        ],
    },
    {
        "id": "PB-04",
        "rule": "type0_sms_limitation",
        "title": "Understanding Type 0 (Silent) SMS & Hardware Limits",
        "steps": [
            "3GPP TS 23.040 specifies that Type 0 SMS (TP-PID=0x40) is acknowledged and discarded by the modem baseband without notifying the OS/UI.",
            "The Huawei E3531 runs HiSilicon HiLink firmware — it does not expose Qualcomm DIAG (/dev/diag) or raw RRC/NAS frames.",
            "For genuine Type 0 SMS & A5/0 ciphering detection, use a rooted Qualcomm Android phone (SnoopSnitch / QCSuper / SCAT) or a passive SDR receiver.",
        ],
    },
]

ORANGE_METRICS_GLOSSARY: list[dict[str, str]] = [
    {"metric": "RSCP", "meaning": "Received Signal Code Power (3G WCDMA)", "range": "-60 dBm (strong) to -115 dBm (weak); -145 dBm = modem floor / no signal"},
    {"metric": "Ec/Io", "meaning": "Pilot Energy-to-Interference Ratio (3G)", "range": "-3 dB (clean) to -18 dB (noisy); -32 dB = modem floor"},
    {"metric": "RSRP / RSRQ / SINR", "meaning": "4G LTE signal metrics", "range": "Always blank on Huawei E3531 (WCDMA|GSM hardware only)"},
    {"metric": "Cell ID & SC / PCI", "meaning": "Serving cell identifier & scrambling code", "range": "Sudden SC change on identical Cell ID can indicate tower reconfig or spoofing"},
    {"metric": "PLMN (MCC+MNC)", "meaning": "Public Land Mobile Network code", "range": "Example: 655 (South Africa) + 01 (Vodacom) = 65501"},
    {"metric": "RAT", "meaning": "Radio Access Technology", "range": "0 = GSM (2G), 2 = UMTS/WCDMA (3G), 7 = LTE (4G)"},
]


def compute_snapshot_diff(older: dict[str, Any] | None, newer: dict[str, Any] | None) -> list[dict[str, Any]]:
    """DFIR helper: flatten two snapshots and list changed fields."""
    if not older or not newer:
        return []

    def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
        out: dict[str, Any] = {}
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "ts":
                    continue
                path = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict):
                    out.update(flatten(v, path))
                elif isinstance(v, list):
                    out[path] = json.dumps(v, sort_keys=True)
                else:
                    out[path] = v
        return out

    a = flatten(older)
    b = flatten(newer)
    changes = []
    for k in sorted(set(a.keys()) | set(b.keys())):
        if a.get(k) != b.get(k):
            changes.append({"field": k, "before": a.get(k), "after": b.get(k)})
    return changes


def collect_host_health(db_path: Path, bind_addr: str, port: int) -> dict[str, Any]:
    """Green Team host, network, WARP, and Waydroid readiness probe (read-only)."""
    def read_sys(p: str) -> str:
        try:
            return Path(p).read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    net_dir = Path("/sys/class/net")
    interfaces = {}
    for name in ("eth1", "wlan0", "eth0", "CloudflareWARP", "waydroid0"):
        p = net_dir / name
        if p.exists():
            interfaces[name] = {
                "present": True,
                "operstate": read_sys(f"/sys/class/net/{name}/operstate"),
                "carrier": read_sys(f"/sys/class/net/{name}/carrier"),
                "rx_packets": read_sys(f"/sys/class/net/{name}/statistics/rx_packets"),
                "tx_packets": read_sys(f"/sys/class/net/{name}/statistics/tx_packets"),
            }
        else:
            interfaces[name] = {"present": False}

    waydroid_bin = any(
        (Path(d) / "waydroid").exists()
        for d in os.environ.get("PATH", "/usr/bin:/bin").split(":")
        if d
    )
    uname_rel = os.uname().release
    binder_mod = Path(f"/lib/modules/{uname_rel}/kernel/drivers/android/binder_linux.ko.xz").exists() or Path(
        f"/lib/modules/{uname_rel}/kernel/drivers/android/binder_linux.ko"
    ).exists()
    binder_dev = Path("/dev/binder").exists() or Path("/dev/binderfs").exists()

    # Best-effort IPv4 lookup for eth1 and waydroid0 without failing in restricted sandboxes
    ips: dict[str, str] = {}
    for iface in ("eth1", "wlan0", "waydroid0"):
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "dev", iface],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=1.5,
            )
            for line in out.splitlines():
                parts = line.split()
                if "inet" in parts:
                    ips[iface] = parts[parts.index("inet") + 1]
                    break
        except Exception:
            pass

    return {
        "ts": utc_now(),
        "kernel": uname_rel,
        "wayland_display": os.environ.get("WAYLAND_DISPLAY", ""),
        "session_type": os.environ.get("XDG_SESSION_TYPE", ""),
        "binder_available": binder_mod,
        "binder_loaded": binder_dev,
        "waydroid_installed": waydroid_bin,
        "waydroid_images_ready": Path("/var/lib/waydroid/images").exists(),
        "interfaces": interfaces,
        "ipv4": ips,
        "db_path": str(db_path),
        "db_size_bytes": db_path.stat().st_size if db_path.exists() else 0,
        "dashboard_bind": f"http://{bind_addr}:{port}",
    }


def build_evidence_bundle(
    state: dict[str, Any],
    audit: dict[str, Any],
    host: dict[str, Any],
    audit_log: list[dict[str, Any]],
) -> dict[str, Any]:
    """White Team / DFIR integrity-hashed evidence bundle (PII-redacted)."""
    payload = {
        "schema": "cellguard-evidence-v1",
        "generated_at": utc_now(),
        "privacy_redaction": {
            "enabled": True,
            "redacted_fields": ["IMEI", "IMSI", "ICCID", "MSISDN", "SerialNumber", "MacAddress1", "MacAddress2"],
        },
        "state": state,
        "red_team_audit": audit,
        "host_health": host,
        "audit_log": audit_log,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return {
        "manifest": {
            "algorithm": "SHA-256",
            "digest": digest,
            "payload_bytes": len(canonical),
            "generated_at": payload["generated_at"],
        },
        "evidence": payload,
    }
