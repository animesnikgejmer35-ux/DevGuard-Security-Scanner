import unittest

from devguard.scanner import scan_source
from devguard.report import to_sarif


class ScannerTests(unittest.TestCase):
    def test_detects_hardcoded_secret(self):
        findings = scan_source('API_KEY = "sk_live_supersecretvalue"')
        self.assertIn("DG001", [item.rule_id for item in findings])

    def test_detects_dangerous_calls(self):
        source = """
import subprocess
import pickle
import hashlib
subprocess.run("ls", shell=True)
pickle.loads(payload)
hashlib.md5(data)
eval(user_input)
"""
        rules = {item.rule_id for item in scan_source(source)}
        self.assertTrue({"DG002", "DG003", "DG004", "DG005"}.issubset(rules))

    def test_detects_disabled_tls_verification(self):
        findings = scan_source("requests.get(url, verify=False)")
        self.assertEqual(findings[0].rule_id, "DG006")

    def test_ignores_safe_patterns(self):
        findings = scan_source('password = os.environ["APP_PASSWORD"]\nsubprocess.run(["ls"], shell=False)')
        self.assertEqual(findings, [])

    def test_sarif_is_valid_json_shape(self):
        findings = scan_source("eval('1 + 1')")
        report = to_sarif(findings)
        self.assertIn('"version": "2.1.0"', report)
        self.assertIn('"ruleId": "DG002"', report)


if __name__ == "__main__":
    unittest.main()
