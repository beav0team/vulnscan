import unittest

from vulnscan.checks_site import _extract_endpoints, _extract_fields
from vulnscan.core import Target, derive_domain
from vulnscan.models import Finding, Report
from vulnscan.report import exit_code

BUNDLE = """
const base="/api", clean=base.replace(/\\/$/,"");
async function call(n,r={}){return fetch(`${clean}/${n}`,{method:"POST"})}
function h(){return call("health.php",{method:"GET"})}
function s(p){return call("send-code.php",{method:"POST",body:JSON.stringify({phone:p})})}
const form={name:"",company:"",phone:"",password:"",passwordConfirm:"",code:"",termsAccepted:!1};
const other={hash:"",search:""};
"""


class ExtractTests(unittest.TestCase):
    def test_endpoints_from_php_calls(self):
        endpoints = _extract_endpoints(BUNDLE)
        self.assertIn("/api/health.php", endpoints)
        self.assertIn("/api/send-code.php", endpoints)

    def test_fields_require_three_empty_strings(self):
        fields = _extract_fields(BUNDLE)
        for expected in ("name", "company", "phone", "password", "code"):
            self.assertIn(expected, fields)
        self.assertNotIn("hash", fields)
        self.assertNotIn("search", fields)


class DomainTests(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(derive_domain("www.example.com"), "example.com")
        self.assertEqual(derive_domain("example.com"), "example.com")

    def test_two_part_suffix(self):
        self.assertEqual(derive_domain("shop.example.co.uk"), "example.co.uk")

    def test_target_without_scheme(self):
        t = Target.parse("example.com")
        self.assertEqual(t.scheme, "https")
        self.assertEqual(t.port, 443)


class ReportTests(unittest.TestCase):
    def _report(self, severity):
        r = Report(target="https://x.test", started="now", profile="standard")
        if severity:
            r.add(Finding("X", "t", severity, "c", "e", "f"))
        return r

    def test_exit_code_threshold(self):
        self.assertEqual(exit_code(self._report("medium"), "high"), 0)
        self.assertEqual(exit_code(self._report("high"), "high"), 1)
        self.assertEqual(exit_code(self._report("critical"), "high"), 1)
        self.assertEqual(exit_code(self._report(None), "high"), 0)

    def test_sorting_is_by_severity(self):
        r = self._report(None)
        r.add(Finding("L", "t", "low", "c", "e", "f"))
        r.add(Finding("C", "t", "critical", "c", "e", "f"))
        r.add(Finding("M", "t", "medium", "c", "e", "f"))
        self.assertEqual([f.id for f in r.sorted_findings()], ["C", "M", "L"])


if __name__ == "__main__":
    unittest.main()
