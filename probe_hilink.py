#!/usr/bin/env python3
"""Read-only probe & endpoint enumerator for Huawei HiLink (E3372) modems."""

import argparse
import gzip
import http.cookiejar
import json
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

SENSITIVE_TAGS = {
    "Imei",
    "Imsi",
    "Iccid",
    "Msisdn",
    "SerialNumber",
    "MacAddress1",
    "MacAddress2",
    "WifiMac",
    "WanIPAddress",
    "WanIPv6Address",
    "PrimaryDns",
    "SecondaryDns",
    "PrimaryIPv6Dns",
    "SecondaryIPv6Dns",
    "Workmode",
}

REDACT_TAGS = {
    "Imei",
    "Imsi",
    "Iccid",
    "Msisdn",
    "SerialNumber",
    "MacAddress1",
    "MacAddress2",
    "WifiMac",
}

ENDPOINTS = [
    "/api/webserver/SesTokInfo",
    "/api/webserver/token",
    "/api/device/basic_information",
    "/api/device/information",
    "/api/device/signal",
    "/api/device/mode",
    "/api/device/autorun-version",
    "/api/monitoring/status",
    "/api/monitoring/check-notifications",
    "/api/monitoring/converged-status",
    "/api/monitoring/traffic-statistics",
    "/api/monitoring/month_statistics",
    "/api/monitoring/start_date",
    "/api/net/current-plmn",
    "/api/net/net-mode",
    "/api/net/net-mode-list",
    "/api/net/net-feature-switch",
    "/api/net/network",
    "/api/net/register",
    "/api/net/cell-info",
    "/api/net/plmn-list",
    "/api/net/signal-para",
    "/api/global/module-switch",
    "/api/global/config",
    "/api/pin/status",
    "/api/pin/simlock",
    "/api/sms/sms-count",
    "/api/sms/sms-feature-switch",
    "/api/sms/config",
    "/api/sms/splitinfo-sms",
    "/api/sms/send-status",
    "/api/dialup/connection",
    "/api/dialup/mobile-dataswitch",
    "/api/dialup/profiles",
    "/api/dhcp/settings",
    "/api/user/state-login",
    "/api/user/hilink_login",
    "/api/user/web-feature-switch",
    "/api/online-update/status",
    "/api/online-update/check-new-version",
    "/api/security/firewall-switch",
    "/api/security/dmz",
    "/api/security/sip",
    "/api/security/upnp",
    "/api/security/nat",
    "/api/ntwk/lan_upnp_portmapping",
    "/api/diagnosis/diagnose_ping",
    "/api/cradle/status-info",
    "/api/language/current-language",
    "/config/device/config.xml",
    "/config/global/config.xml",
    "/config/network/net-mode.xml",
    "/config/sms/config.xml",
    "/config/webuicfg/config.xml",
    "/config/pcassistant/config.xml",
    "/config/deviceinformation/config.xml",
    "/config/dialup/connectmode.xml",
]


def redact_xml_dict(data: dict) -> dict:
    out = {}
    for k, v in data.items():
        if k in REDACT_TAGS and isinstance(v, str) and len(v) > 4:
            out[k] = f"<redacted:{len(v)}chars:{v[:2]}..{v[-2:]}>"
        else:
            out[k] = v
    return out


class HiLinkClient:
    def __init__(self, base_url: str = "http://192.168.8.1", timeout: float = 4.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.token = None
        self.session_info = None

    def refresh_session(self) -> dict:
        raw = self.raw_get("/api/webserver/SesTokInfo")
        if raw["status"] == 200 and raw["body"]:
            try:
                root = ET.fromstring(raw["body"])
                self.session_info = root.findtext("SesInfo")
                self.token = root.findtext("TokInfo")
                return {"SesInfo": bool(self.session_info), "TokInfo": bool(self.token)}
            except ET.ParseError:
                pass
        return {}

    def raw_get(self, path: str) -> dict:
        url = f"{self.base_url}{path}"
        headers = {
            "User-Agent": "Mozilla/5.0",
            "Accept": "*/*",
            "X-Requested-With": "XMLHttpRequest",
        }
        if self.token:
            headers["__RequestVerificationToken"] = self.token
        if self.session_info and not any(c.name == "SessionID" for c in self.jar):
            headers["Cookie"] = self.session_info
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding", "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
                    try:
                        raw = gzip.decompress(raw)
                    except OSError:
                        pass
                body = raw.decode("utf-8", errors="replace")
                return {
                    "status": resp.status,
                    "content_type": resp.headers.get("Content-Type", ""),
                    "body": body,
                }
        except urllib.error.HTTPError as e:
            raw = e.read() if e.fp else b""
            if raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    pass
            body = raw.decode("utf-8", errors="replace")
            return {
                "status": e.code,
                "content_type": e.headers.get("Content-Type", "") if e.headers else "",
                "body": body,
            }
        except Exception as exc:
            return {"status": -1, "content_type": "", "body": str(exc)}

    def parse_xml_flat(self, body: str):
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            return None
        if root.tag == "error":
            return {
                "__error__": {
                    "code": root.findtext("code"),
                    "message": root.findtext("message"),
                }
            }
        items = {}
        for child in root:
            if len(list(child)) == 0:
                items[child.tag] = (child.text or "").strip()
            else:
                nested = {}
                for sub in child:
                    nested[sub.tag] = (sub.text or "").strip()
                if child.tag in items:
                    if not isinstance(items[child.tag], list):
                        items[child.tag] = [items[child.tag]]
                    items[child.tag].append(nested)
                else:
                    items[child.tag] = nested
        return items


def discover_js_endpoints(client: HiLinkClient, out_dir: Path) -> list[str]:
    """Fetch WebUI HTML/JS assets and extract referenced /api/ and /config/ endpoints."""
    found_api = set()
    js_files = set()
    seen_pages = set()
    to_fetch = ["/", "/html/home.html", "/html/index.html", "/html/deviceinformation.html", "/html/mobilenetworksettings.html", "/html/smsinbox.html"]
    js_dir = out_dir / "webui_dump"
    js_dir.mkdir(parents=True, exist_ok=True)

    for page in to_fetch:
        if page in seen_pages:
            continue
        seen_pages.add(page)
        res = client.raw_get(page)
        if res["status"] != 200 or not res["body"]:
            continue
        safe_name = page.strip("/").replace("/", "_") or "root.html"
        (js_dir / safe_name).write_text(res["body"], encoding="utf-8")
        for m in re.findall(r"""(?:src|href)=["']([^"']+\.js(?:\?[^"']*)?)["']""", res["body"]):
            path = m.split("?")[0]
            if not path.startswith("/"):
                path = "/" + path.lstrip("./")
            js_files.add(path)
        for m in re.findall(r"""["']((?:api|config)/[a-zA-Z0-9_/\-\.]+)["']""", res["body"]):
            found_api.add("/" + m)

    # Also grab common main/helper JS bundles
    js_files.update(["/js/main.js", "/js/changelang.js", "/js/redirect.js", "/js/deviceinformation.js", "/js/mobilenetworksettings.js", "/js/smsinbox.js", "/js/home.js", "/js/validation.js"])
    saved_js = []
    for js_path in sorted(js_files):
        res = client.raw_get(js_path)
        if res["status"] == 200 and res["body"]:
            safe_name = js_path.strip("/").replace("/", "_")
            (js_dir / safe_name).write_text(res["body"], encoding="utf-8")
            saved_js.append(js_path)
            for m in re.findall(r"""["']/?((?:api|config)/[a-zA-Z0-9_/\-\.]+)["']""", res["body"]):
                found_api.add("/" + m)

    return sorted(found_api), saved_js


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://192.168.8.1")
    parser.add_argument("--out-dir", default=".")
    parser.add_argument("--dump-webui", action="store_true")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    client = HiLinkClient(args.base_url)

    print(f"[*] Refreshing session at {args.base_url} ...")
    ses = client.refresh_session()
    print(f"[*] Session: {ses}")

    results = {}
    for ep in ENDPOINTS:
        res = client.raw_get(ep)
        parsed = client.parse_xml_flat(res["body"]) if res["status"] == 200 else None
        if isinstance(parsed, dict):
            display = redact_xml_dict(parsed)
        else:
            display = res["body"][:400] if res["body"] else ""
        results[ep] = {
            "status": res["status"],
            "parsed": display if parsed is not None else None,
            "raw_preview": None if parsed is not None else display,
        }
        if res["status"] == 200:
            if isinstance(parsed, dict) and "__error__" in parsed:
                print(f"  [ERR] {ep} -> code={parsed['__error__']['code']}")
            else:
                keys = list(display.keys()) if isinstance(display, dict) else ["non-xml"]
                print(f"  [200] {ep} -> keys={keys}")
        else:
            print(f"  [{res['status']}] {ep}")

    if args.dump_webui:
        print("[*] Fetching WebUI HTML/JS assets to enumerate endpoints...")
        found_eps, saved_js = discover_js_endpoints(client, out_dir)
        print(f"[*] Saved {len(saved_js)} JS files, discovered {len(found_eps)} /api|/config references.")
        (out_dir / "discovered_endpoints.json").write_text(
            json.dumps({"saved_js": saved_js, "endpoints": found_eps}, indent=2),
            encoding="utf-8",
        )
        # Probe any newly discovered read-only /api/ endpoints not already checked
        extra_results = {}
        for ep in found_eps:
            if ep in results:
                continue
            if not ep.startswith("/api/"):
                continue
            # Skip obvious state-changing or action endpoints
            if any(bad in ep for bad in ["delete", "send", "set", "reboot", "restore", "switch", "login", "logout", "password", "upload", "update", "modify", "clear", "control", "save", "add", "cancel", "reset", "unlock", "verify", "enable", "disable", "create", "remove", "backup", "poweroff"]):
                continue
            res = client.raw_get(ep)
            parsed = client.parse_xml_flat(res["body"]) if res["status"] == 200 else None
            if res["status"] == 200 and isinstance(parsed, dict) and "__error__" not in parsed:
                disp = redact_xml_dict(parsed)
                extra_results[ep] = disp
                print(f"  [EXTRA 200] {ep} -> keys={list(disp.keys())}")
        results["__extra_discovered__"] = extra_results

    out_path = out_dir / "hilink_probe_report.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[*] Wrote redacted report to {out_path}")


if __name__ == "__main__":
    main()
