"""Optional Sigma layer (sigma_layer.py): rule loading, matching semantics and integration with normalize/correlate."""
import os
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    import sigma  # noqa: F401  (pySigma)
    HAVE_PYSIGMA = True
except ImportError:
    HAVE_PYSIGMA = False

import config  # noqa: E402
import correlate  # noqa: E402
import normalize  # noqa: E402

RULES = {
    "proc_encoded.yml": """
        title: Encoded PowerShell Test Rule
        id: 11111111-1111-4111-8111-111111111111
        status: test
        level: high
        tags: [attack.execution, attack.t1059.001]
        logsource: {category: process_creation, product: windows}
        detection:
          selection:
            Image|endswith: '\\\\powershell.exe'
            CommandLine|contains|windash: ' -enc '
          filter:
            ParentImage|endswith: '\\\\trusted.exe'
          condition: selection and not filter
        """,
    "sec_logclear.yml": """
        title: Log Cleared Test Rule
        id: 22222222-2222-4222-8222-222222222222
        status: test
        level: medium
        tags: [attack.t1070.001]
        logsource: {service: security, product: windows}
        detection:
          selection: {EventID: 1102}
          condition: selection
        """,
    "sec_regex_cidr.yml": """
        title: Odd Logon Test Rule
        id: 33333333-3333-4333-8333-333333333333
        status: test
        level: low
        tags: [attack.t1078]
        logsource: {service: security, product: windows}
        detection:
          sel:
            EventID: 4624
            TargetUserName|re: '^svc_[0-9]+$'
            IpAddress|cidr: 203.0.113.0/24
          condition: sel
        """,
    "informational.yml": """
        title: Informational Rule
        id: 44444444-4444-4444-8444-444444444444
        status: test
        level: informational
        logsource: {service: security, product: windows}
        detection:
          selection: {EventID: 4624}
          condition: selection
        """,
    "linux.yml": """
        title: Not Windows
        id: 55555555-5555-4555-8555-555555555555
        status: test
        level: high
        logsource: {product: linux, service: auth}
        detection:
          keywords: ['Accepted password']
          condition: keywords
        """,
}


def _ev(eid, data, channel="Security", provider="Microsoft-Windows-Security-Auditing", t="2026-09-20T10:00:00.000Z"):
    d = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (f'<Event><System><Provider Name="{provider}"/><EventID>{eid}</EventID><TimeCreated SystemTime="{t}"/>'
            f"<Channel>{channel}</Channel><Computer>ws01</Computer></System><EventData>{d}</EventData></Event>")


@unittest.skipUnless(HAVE_PYSIGMA, "pySigma not installed")
class SigmaLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sigma_layer
        cls.tmp = tempfile.TemporaryDirectory()
        for name, body in RULES.items():
            with open(os.path.join(cls.tmp.name, name), "w", encoding="utf-8") as f:
                f.write(textwrap.dedent(body))
        cls.rules = sigma_layer.SigmaRuleSet(cls.tmp.name, "low")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _run(self, *events):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "windows_security.xml")
            with open(p, "w", encoding="utf-8") as f:
                f.write("<Events>" + "".join(events) + "</Events>")
            ev, st = normalize.parse_windows(p, sigma=self.rules)
        for k, e in enumerate(ev, 1):
            e["event_id"] = f"E{k}"
        correlate.detect(ev, dict(config.DEFAULT_CASE))
        return ev, st

    def test_loading_skips_non_windows_and_informational(self):
        s = self.rules.summary()
        self.assertEqual(s["loaded"], 3)
        self.assertEqual(s["skipped"].get("not windows"), 1)
        self.assertEqual(s["skipped"].get("below level"), 1)

    def test_process_creation_on_4688_with_windash_and_filter(self):
        hit = _ev(4688, {"NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE",
                         "CommandLine": "powershell /enc SQBFAFgA", "ParentProcessName": r"C:\Windows\explorer.exe", "SubjectUserName": "bob"})
        filtered = _ev(4688, {"NewProcessName": r"C:\Windows\System32\powershell.exe", "CommandLine": "powershell -enc SQBFAFgA",
                              "ParentProcessName": r"C:\Tools\trusted.exe", "SubjectUserName": "bob"})
        ev, _ = self._run(hit, filtered)
        self.assertIn("sigma:11111111-1111-4111-8111-111111111111", ev[0]["flags"])
        self.assertIn("T1059.001", ev[0]["techniques"])
        self.assertFalse(any(f.startswith("sigma:") for f in ev[1]["flags"]))

    def test_regex_cidr_and_sigma_only_event(self):
        logon = _ev(4624, {"TargetUserName": "svc_42", "IpAddress": "203.0.113.9", "LogonType": "3", "TargetLogonId": "0x1"})
        other_ip = _ev(4624, {"TargetUserName": "svc_42", "IpAddress": "198.51.100.9", "LogonType": "3", "TargetLogonId": "0x2"})
        unmodelled = _ev(1102, {"SubjectUserName": "eve"}, channel="Security")
        ev, st = self._run(logon, other_ip, unmodelled)
        flags = [e["flags"] for e in ev]
        self.assertIn("sigma:33333333-3333-4333-8333-333333333333", flags[0])
        self.assertNotIn("sigma:33333333-3333-4333-8333-333333333333", flags[1])
        cleared = [e for e in ev if "sigma:22222222-2222-4222-8222-222222222222" in e["flags"]]
        self.assertEqual(len(cleared), 1)
        self.assertEqual(cleared[0]["event_type"], "log_cleared")      # 1102 is modelled: the Sigma flag joins CP-DFIR's own
        self.assertIn("log_cleared", cleared[0]["flags"])

    def test_record_only_sigma_matches_becomes_sigma_detection(self):
        import sigma_layer
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "r.yml"), "w", encoding="utf-8") as f:
                f.write(textwrap.dedent("""
                    title: Audit Policy Changed Test
                    id: 66666666-6666-4666-8666-666666666666
                    status: test
                    level: medium
                    tags: [attack.t1562.002]
                    logsource: {service: security, product: windows}
                    detection:
                      selection: {EventID: 4719}
                      condition: selection
                    """))
            rules = sigma_layer.SigmaRuleSet(d, "low")
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "windows_security.xml")
            with open(p, "w", encoding="utf-8") as f:
                f.write("<Events>" + _ev(4719, {"SubjectUserName": "eve"}) + "</Events>")
            ev, st = normalize.parse_windows(p, sigma=rules)
            ev0, st0 = normalize.parse_windows(p)
        self.assertEqual(st0["ignored"], 1)                            # without the layer the record is not modelled
        self.assertEqual(st["sigma_only"], 1)
        self.assertEqual(ev[0]["event_type"], "sigma_detection")
        self.assertEqual(ev[0]["user"], "eve")

    def test_layer_off_by_default(self):
        ev, st = normalize.normalize_case(os.path.join(ROOT, "sample_logs", "S1"), dict(config.DEFAULT_CASE))
        self.assertNotIn("sigma_rules", st.get("windows", {}))
        self.assertFalse(any(e.get("sigma") for e in ev))


if __name__ == "__main__":
    unittest.main()
