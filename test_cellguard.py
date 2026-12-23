#!/usr/bin/env python3
"""Comprehensive unit & HTTP integration tests for CellGuard Cyber Operations Center."""

import hashlib
import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from cellguard import (
    FORBIDDEN_PII_KEYS,
    AnomalyEngine,
    Store,
    clean_xml_control_chars,
    make_handler,
    parse_db_value,
    parse_phonebook_xml,
    parse_profiles_xml,
    parse_sms_list_xml,
    parse_xml_flat,
    run_purple_simulation,
)
from cyber_intel import (
    PURPLE_SCENARIOS,
    analyze_sms_message,
    build_evidence_bundle,
    build_sim_inspection_report,
    build_threat_model,
    compute_snapshot_diff,
    decode_iccid_structure,
    decode_imsi_structure,
    enrich_plmn,
    evaluate_red_team_audit,
    luhn_is_valid,
)


def make_snap(
    ts: str = "2026-12-23T03:00:00+00:00",
    net_type: str = "WCDMA",
    net_gen: int = 3,
    svc: str = "2",
    roam: str = "0",
    cell_id: str = "1001",
    sc: str = "12",
    plmn: str = "65510",
    rscp: str = "-85dBm",
    ecio: str = "-8dB",
    local_inbox: str = "1",
    nearby_plmns=None,
    security=None,
):
    sec = {
        "webui_login_required": "0",
        "firewall_main": "1",
        "firewall_ip_filter": "1",
        "firewall_wan_ping": "0",
        "dmz_status": "0",
        "dmz_ip": "192.168.8.100",
        "upnp_status": "1",
        "sip_status": "1",
        "sip_port": "5060",
        "nat_type": "1",
        "sim_state": "257",
        "pin_opt_state": "0",
    }
    if security:
        sec.update(security)
    return {
        "ts": ts,
        "latency_ms": 112.5,
        "device": {
            "name": "E3531",
            "hardware_version": "CU1E3131IM",
            "software_version": "22.521.23.00.00",
            "webui_version": "17.100.08.02.1232",
            "support_mode": "WCDMA|GSM",
            "work_mode": "WCDMA",
            "has_imsi": True,
            "pii_redacted": True,
        },
        "status": {
            "network_type": net_type,
            "network_gen": net_gen,
            "service_status": svc,
            "roaming_status": roam,
            "signal_icon": "3",
        },
        "cell": {
            "cell_id": cell_id,
            "pci": "",
            "sc": sc,
            "operator_numeric": plmn,
            "rscp": rscp,
            "ecio": ecio,
            "rsrp": "",
        },
        "security": sec,
        "sms": {
            "local_inbox": local_inbox,
            "sim_inbox": "0",
            "local_unread": "0",
            "sim_unread": "0",
            "type0_supported": False,
        },
        "nearby_plmns": nearby_plmns,
    }


class TestCellGuardCyber(unittest.TestCase):
    def test_parse_db_value_and_xml(self):
        self.assertEqual(parse_db_value("-85dBm"), -85.0)
        self.assertEqual(parse_db_value(">= -110 dB"), -110.0)
        self.assertIsNone(parse_db_value(""))
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <response><Networks>
          <Network><Numeric>65501</Numeric><FullName>VodaCom-SA</FullName><Rat>2</Rat><State>3</State></Network>
          <Network><Numeric>65505</Numeric><FullName>65505</FullName><Rat>2</Rat><State>3</State></Network>
        </Networks></response>"""
        parsed = parse_xml_flat(xml)
        self.assertEqual(len(parsed["Networks"]), 2)
        self.assertEqual(parsed["Networks"][1]["Numeric"], "65505")

    def test_blue_team_detection_rules(self):
        eng = AnomalyEngine(rscp_jump_db=20.0)
        self.assertEqual(eng.evaluate(make_snap(rscp="-95dBm")), [])
        alerts = eng.evaluate(
            make_snap(
                net_type="GSM",
                net_gen=2,
                sc="99",
                rscp="-60dBm",
                local_inbox="2",
                security={"firewall_main": "0", "sim_state": "255"},
                nearby_plmns=[{"numeric": "00101", "rat_code": "0"}],
            )
        )
        rules = {a.rule for a in alerts}
        self.assertIn("rat_downgrade", rules)
        self.assertIn("code_mismatch_same_cell", rules)
        self.assertIn("signal_jump", rules)
        self.assertIn("config_drift", rules)
        self.assertIn("sim_state_change", rules)
        self.assertIn("sms_count_increase", rules)
        self.assertIn("test_plmn_detected", rules)

    def test_ignores_floor_signal_jump(self):
        eng = AnomalyEngine(rscp_jump_db=20.0)
        eng.evaluate(make_snap(rscp="-145"))
        alerts = eng.evaluate(make_snap(rscp="-90"))
        self.assertFalse(any(a.rule == "signal_jump" for a in alerts))

    def test_red_team_passive_audit(self):
        snap = make_snap()
        audit = evaluate_red_team_audit(snap, discovered_endpoints=["/api/device/mode", "/api/device/signal"])
        self.assertIsInstance(audit["score"], int)
        self.assertLess(audit["score"], 100)
        ids = {f["id"]: f["status"] for f in audit["findings"]}
        self.assertEqual(ids["RED-001"], "FAIL")  # login=0
        self.assertEqual(ids["RED-003"], "FAIL")  # WCDMA|GSM no LTE
        self.assertEqual(ids["RED-004"], "FAIL")  # UPnP=1
        self.assertEqual(ids["RED-006"], "PASS")  # Firewall=1
        self.assertEqual(ids["RED-007"], "PASS")  # DMZ=0
        self.assertEqual(ids["RED-008"], "FAIL")  # /api/device/mode present
        self.assertEqual(ids["RED-010"], "LIMITATION")

    def test_purple_team_all_scenarios_pass_isolated(self):
        for sid in PURPLE_SCENARIOS:
            res = run_purple_simulation(sid)
            self.assertTrue(res["passed"], f"Purple scenario {sid} failed: {res}")
            self.assertTrue(res["simulated"])

    def test_cti_enrichment_and_yellow_threat_model(self):
        t = enrich_plmn("65505")
        self.assertTrue(t["known"])
        self.assertIn("Telkom", t["operator"])
        self.assertFalse(t["is_test_plmn"])
        tst = enrich_plmn("00101")
        self.assertTrue(tst["is_test_plmn"])
        tm = build_threat_model(make_snap(), {"waydroid_installed": False, "binder_available": True})
        self.assertEqual(len(tm), 5)

    def test_dfir_diff_and_white_evidence_sha256(self):
        s1 = make_snap(rscp="-95dBm", security={"upnp_status": "1"})
        s2 = make_snap(rscp="-70dBm", security={"upnp_status": "0"})
        diff = compute_snapshot_diff(s1, s2)
        fields = {c["field"] for c in diff}
        self.assertIn("cell.rscp", fields)
        self.assertIn("security.upnp_status", fields)

        bundle = build_evidence_bundle({"latest": s2}, {"score": 50}, {"kernel": "test"}, [])
        canonical = json.dumps(bundle["evidence"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(bundle["manifest"]["digest"], hashlib.sha256(canonical).hexdigest())
        # Ensure no raw PII field names leaked into collected state JSON
        state_text = json.dumps(bundle["evidence"]["state"])
        for bad in FORBIDDEN_PII_KEYS:
            self.assertNotIn(f'"{bad}"', state_text)

    def test_sms_xml_parsing_and_analysis(self):
        # Includes illegal control char (\x07), XML/HTML entities, URL, and shortcode sender
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            "<response><Count>2</Count><Messages>"
            "<Message><Smstat>0</Smstat><Index>40000</Index><Phone>0839300255</Phone>"
            "<Content>Y&apos;ello!\x07 Welcome &#40;once off&#41; https://example.test/go</Content>"
            "<Date>2026-10-23 00:00:44</Date><Sca></Sca><SaveType>4</SaveType><Priority>0</Priority><SmsType>1</SmsType>"
            "</Message>"
            "<Message><Smstat>1</Smstat><Index>40001</Index><Phone>132</Phone>"
            "<Content>你好世界</Content>"
            "<Date>2026-10-24 12:00:00</Date><Sca></Sca><SaveType>4</SaveType><Priority>0</Priority><SmsType>1</SmsType>"
            "</Message>"
            "</Messages></response>"
        )
        msgs, err = parse_sms_list_xml(xml, box_type=1)
        self.assertIsNone(err)
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[0]["status_label"], "UNREAD")
        self.assertIn("Y'ello!", msgs[0]["content"])
        self.assertIn("(once off)", msgs[0]["content"])
        self.assertEqual(msgs[0]["encoding_guess"], "GSM-7")
        self.assertIn("CONTAINS_URL", msgs[0]["flags"])
        self.assertEqual(msgs[0]["urls"], ["https://example.test/go"])
        self.assertEqual(msgs[1]["encoding_guess"], "UCS-2/UTF-16")
        self.assertIn("SHORTCODE_OR_ALPHA_SENDER", msgs[1]["flags"])

    def test_sim_structural_decode_and_redaction(self):
        fake_imsi = "655101234567890"
        # Construct a valid 19-digit Luhn ICCID starting with 8927000 + trailing F
        base18 = "892700012345678901"
        check = next(str(d) for d in range(10) if luhn_is_valid(base18 + str(d)))
        fake_iccid = base18 + check + "F"
        fake_imei = "86114303123456"
        fake_imei += next(str(d) for d in range(10) if luhn_is_valid(fake_imei + str(d)))

        imsi = decode_imsi_structure(fake_imsi)
        self.assertTrue(imsi["present"])
        self.assertEqual(imsi["mcc"], "655")
        self.assertEqual(imsi["mnc"], "10")
        self.assertIn("MTN", imsi["carrier"])
        self.assertNotIn(fake_imsi, json.dumps(imsi))

        iccid = decode_iccid_structure(fake_iccid)
        self.assertTrue(iccid["present"])
        self.assertTrue(iccid["has_bcd_f_padding"])
        self.assertTrue(iccid["luhn_valid"])
        self.assertEqual(iccid["mii"], "89")
        self.assertEqual(iccid["country_code"], "27")
        self.assertIn("MTN", iccid["issuer_name"])
        self.assertNotIn(fake_iccid, json.dumps(iccid))

        pb_xml = (
            '<?xml version="1.0" encoding="utf-8"?><response><Count>1</Count><Phonebooks>'
            "<Phonebook><GroupID>0</GroupID><Index>1</Index>"
            "<Field><Name>FormattedName</Name><Value>Voicemail</Value></Field>"
            "<Field><Name>MobilePhone</Name><Value>132</Value></Field>"
            "</Phonebook></Phonebooks></response>"
        )
        pb_entries, pb_err = parse_phonebook_xml(pb_xml)
        self.assertIsNone(pb_err)
        self.assertEqual(pb_entries[0]["name"], "Voicemail")
        self.assertEqual(pb_entries[0]["mobile"], "132")

        prof_xml = (
            '<?xml version="1.0" encoding="UTF-8"?><response><CurrentProfile>1</CurrentProfile>'
            "<Profiles><Profile><Index>1</Index><Name>MTN GPRS</Name><ApnName>myMTN</ApnName>"
            "<DialupNum>*99#</DialupNum><Username>mtnwap</Username><Password>mtnwap</Password>"
            "</Profile></Profiles></response>"
        )
        profs = parse_profiles_xml(prof_xml)
        self.assertEqual(profs["current_profile"], "1")
        self.assertEqual(profs["profiles"][0]["ApnName"], "myMTN")

        report = build_sim_inspection_report(
            {
                "device": {"Imsi": fake_imsi, "Iccid": fake_iccid, "Imei": fake_imei, "Msisdn": "", "workmode": "NO SERVICE"},
                "status": {"SimStatus": "4", "ServiceStatus": "1", "RoamingStatus": "1"},
                "pin_status": {"SimState": "257", "PinOptState": "258", "SimPinTimes": "3", "SimPukTimes": "10"},
                "simlock": {"SimLockEnable": "0", "SimLockRemainTimes": "10"},
                "sms_count": {"SimUsed": "0", "SimMax": "15", "LocalInbox": "1", "LocalUnread": "1", "LocalMax": "500"},
                "sms_config": {"Sca": "+27831000113", "Validity": "10752", "SaveMode": "0"},
                "pb_count": {"SimUsed": "1", "SimMax": "100", "LocalUsed": "0", "LocalMax": "500"},
                "pb_sim": pb_entries,
                "pb_local": [],
                "profiles": profs,
                "module_switch": {"sms_enabled": "1", "pb_enabled": "0", "stk_enabled": "0", "ussd_enabled": "0"},
                "device_config": {"savepin": {"simsavepinenable": "0", "encryptmethod": "2"}},
                "capability_probes": {"stk": {"__error__": "100002"}, "ussd": {"__error__": "100002"}},
            }
        )
        rep_text = json.dumps(report)
        self.assertNotIn(fake_imsi, rep_text)
        self.assertNotIn(fake_iccid, rep_text)
        self.assertNotIn(fake_imei, rep_text)
        self.assertEqual(report["registration"]["sim_status_name"], "USIM_PS_CS_INVALID")
        self.assertEqual(len(report["phonebook_sim"]), 1)
        self.assertGreaterEqual(len(report["elementary_files"]), 10)
        self.assertEqual(len(report["reverse_engineering_tiers"]), 3)

    def test_http_api_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "cg.db", discovered_endpoints=["/api/device/mode", "/api/device/signal"])
            eng = AnomalyEngine()
            s1 = make_snap(ts="2026-12-23T03:00:00+00:00", rscp="-90dBm")
            s2 = make_snap(ts="2026-12-23T03:01:00+00:00", net_type="GSM", net_gen=2, rscp="-65dBm")
            store.record(s1, eng.evaluate(s1))
            store.record(s2, eng.evaluate(s2))
            store.record_sms(
                {
                    "ts": "2026-12-23T03:02:00+00:00",
                    "counts": {"local_inbox": "1", "local_unread": "1", "local_max": "500", "sim_max": "15"},
                    "smsc": "+27831000113",
                    "smsc_carrier": "MTN South Africa SMSC (+27831000113)",
                    "messages": [
                        analyze_sms_message(
                            {
                                "index": "40000",
                                "box_type": 1,
                                "smstat": "0",
                                "phone": "0839300255",
                                "content": "Welcome test SMS",
                                "date": "2026-10-23 00:00:44",
                                "sms_type": "1",
                            }
                        )
                    ],
                }
            )
            store.record_sim_inspection(
                build_sim_inspection_report(
                    {
                        "device": {"Imsi": "655101234567890", "Iccid": "8927000123456789012F", "workmode": "NO SERVICE"},
                        "status": {"SimStatus": "4"},
                        "pin_status": {"SimState": "257", "PinOptState": "258"},
                        "pb_count": {"SimUsed": "1", "SimMax": "100"},
                        "pb_sim": [{"index": "1", "name": "Voicemail", "mobile": "132"}],
                    }
                )
            )

            srv = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                make_handler(store, dashboard_path=Path(__file__).resolve().parent / "dashboard.html"),
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                html = urllib.request.urlopen(f"{base}/").read().decode()
                self.assertIn("CellGuard Cyber Operations Center", html)
                self.assertIn("SMS &middot; Inbox", html.replace("·", "&middot;"))
                self.assertIn("SIM &middot; UICC Lab", html.replace("·", "&middot;"))

                st = json.loads(urllib.request.urlopen(f"{base}/api/state").read().decode())
                self.assertEqual(st["snapshot_count"], 2)
                self.assertGreaterEqual(len(st["alerts"]), 1)

                sms = json.loads(urllib.request.urlopen(f"{base}/api/sms/messages?box=1").read().decode())
                self.assertEqual(len(sms["messages"]), 1)
                self.assertEqual(sms["messages"][0]["content"], "Welcome test SMS")

                sim = json.loads(urllib.request.urlopen(f"{base}/api/sim/inspect").read().decode())
                self.assertTrue(sim["present"])
                self.assertEqual(sim["registration"]["sim_status_name"], "USIM_PS_CS_INVALID")
                self.assertEqual(sim["phonebook_sim"][0]["name"], "Voicemail")

                hist = json.loads(urllib.request.urlopen(f"{base}/api/history").read().decode())
                self.assertEqual(len(hist["points"]), 2)

                cyber = json.loads(urllib.request.urlopen(f"{base}/api/cyber").read().decode())
                self.assertEqual(len(cyber["yellow_threat_model"]), 5)
                self.assertGreaterEqual(len(cyber["orange_playbooks"]), 4)

                host = json.loads(urllib.request.urlopen(f"{base}/api/green/host").read().decode())
                self.assertIn("kernel", host)

                diff = json.loads(urllib.request.urlopen(f"{base}/api/dfir/diff").read().decode())
                self.assertGreaterEqual(len(diff["changes"]), 1)

                # Purple Team simulation POST
                req = urllib.request.Request(
                    f"{base}/api/purple/simulate",
                    data=json.dumps({"scenario_id": "all"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                pres = json.loads(urllib.request.urlopen(req).read().decode())
                self.assertTrue(pres["all_passed"])
                # Verify real snapshots were NOT polluted by purple simulation
                st_after = json.loads(urllib.request.urlopen(f"{base}/api/state").read().decode())
                self.assertEqual(st_after["snapshot_count"], 2)

                # Blue Team Alert Ack POST
                aid = st["alerts"][0]["id"]
                ack_req = urllib.request.Request(
                    f"{base}/api/alerts/ack",
                    data=json.dumps({"id": aid, "acked": True, "note": "verified test"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                ack_res = json.loads(urllib.request.urlopen(ack_req).read().decode())
                self.assertTrue(ack_res["ok"])

                # Exports (CSV + SHA-256 Evidence)
                csv_out = urllib.request.urlopen(f"{base}/api/export/csv").read().decode()
                self.assertIn("work_mode", csv_out)
                ev = json.loads(urllib.request.urlopen(f"{base}/api/export/evidence").read().decode())
                self.assertEqual(ev["manifest"]["algorithm"], "SHA-256")
                self.assertEqual(len(ev["manifest"]["digest"]), 64)
                # Verify private SMS body & raw PII are NOT dumped into anonymized DFIR evidence bundle
                ev_text = json.dumps(ev)
                self.assertNotIn("Welcome test SMS", ev_text)
                self.assertNotIn("655101234567890", ev_text)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
