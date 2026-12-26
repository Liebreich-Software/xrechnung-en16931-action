"""Verification & Cheater-RED Test Suite for xrechnung-en16931-action."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest
import zlib

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import validate_xrechnung as vx  # noqa: E402

FIXTURES = ROOT / "fixtures"


class TestXRechnungValidator(unittest.TestCase):
    def test_valid_ubl_xrechnung3_passes_green(self) -> None:
        res = vx.validate_file(FIXTURES / "valid_ubl_xrechnung3.xml", profile="xrechnung-3.0")
        self.assertTrue(res["valid"], f"Expected valid UBL XRechnung 3.0, got findings: {res['findings']}")
        self.assertEqual(res["errorCount"], 0)
        self.assertEqual(res["syntax"], "UBL 2.1")
        self.assertEqual(res["profile"], "xrechnung-3.0")

    def test_valid_cii_xrechnung3_passes_green(self) -> None:
        res = vx.validate_file(FIXTURES / "valid_cii_xrechnung3.xml", profile="xrechnung-3.0")
        self.assertTrue(res["valid"], f"Expected valid CII XRechnung 3.0, got findings: {res['findings']}")
        self.assertEqual(res["errorCount"], 0)
        self.assertEqual(res["syntax"], "UN/CEFACT CII")

    def test_cheater_red_broken_xrechnung3_catches_all_defects(self) -> None:
        res = vx.validate_file(FIXTURES / "invalid_broken_xrechnung3.xml", profile="xrechnung-3.0")
        self.assertFalse(res["valid"])
        rule_ids = {f["rule_id"] for f in res["findings"]}
        for expected_rule in {
            "BR-DE-1",
            "BR-DE-2",
            "BR-DE-15-CHECKSUM",
            "BR-DE-17",
            "BR-CO-10",
            "BR-CO-13",
            "BR-CO-15",
        }:
            self.assertIn(expected_rule, rule_ids, f"Missing expected rule {expected_rule}; got {rule_ids}")

    def test_leitweg_id_mod97_checksum(self) -> None:
        # 991-12345-73: base "99112345" -> 9911234500 % 97 = 25 -> 98 - 25 = 73
        looks, ok, exp, prov = vx.validate_leitweg_id("991-12345-73")
        self.assertTrue(looks)
        self.assertTrue(ok)
        self.assertEqual(exp, "73")
        self.assertEqual(prov, "73")

        looks_bad, ok_bad, exp_bad, prov_bad = vx.validate_leitweg_id("991-12345-99")
        self.assertTrue(looks_bad)
        self.assertFalse(ok_bad)
        self.assertEqual(exp_bad, "73")
        self.assertEqual(prov_bad, "99")

    def test_iban_checksum_validation(self) -> None:
        self.assertTrue(vx.validate_iban("DE89 3704 0044 0532 0130 00"))
        self.assertFalse(vx.validate_iban("DE00 3704 0044 0532 0130 00"))

    def test_xxe_doctype_rejected_red(self) -> None:
        evil = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Invoice/>'
        res = vx.validate_xml_bytes(evil, file_label="evil.xml")
        self.assertFalse(res["valid"])
        self.assertEqual(res["findings"][0]["rule_id"], "XML-XXE-GUARD")

    def test_zugferd_pdf_flatedecode_extraction_and_validation(self) -> None:
        cii_bytes = (FIXTURES / "valid_cii_xrechnung3.xml").read_bytes()
        compressed = zlib.compress(cii_bytes)
        fake_pdf = b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n%%EOF\n"
        tmp_pdf = ROOT / "_tmp_zugferd_test.pdf"
        try:
            tmp_pdf.write_bytes(fake_pdf)
            res = vx.validate_file(tmp_pdf, profile="auto")
            self.assertTrue(res["valid"], f"ZUGFeRD PDF should pass: {res['findings']}")
            self.assertIn("ZUGFeRD/Factur-X PDF", res["syntax"])
        finally:
            if tmp_pdf.exists():
                tmp_pdf.unlink()

    def test_cli_github_action_sarif_summary_and_annotations(self) -> None:
        tmp_dir = ROOT / "_tmp_cli_test"
        tmp_dir.mkdir(exist_ok=True)
        gh_out = tmp_dir / "gh_output.txt"
        gh_sum = tmp_dir / "gh_summary.md"
        rep_json = tmp_dir / "report.json"
        rep_sarif = tmp_dir / "report.sarif"
        try:
            env = os.environ.copy()
            env["GITHUB_OUTPUT"] = str(gh_out)
            env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "validate_xrechnung.py"),
                    "--files",
                    str(FIXTURES / "invalid_broken_xrechnung3.xml"),
                    "--profile",
                    "xrechnung-3.0",
                    "--fail-on-error",
                    "true",
                    "--report-path",
                    str(rep_json),
                    "--sarif-path",
                    str(rep_sarif),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error file=", proc.stdout)
            self.assertIn("BR-DE-15-CHECKSUM", proc.stdout)

            sarif = json.loads(rep_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 6)
            rules_by_id = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
            self.assertEqual(
                rules_by_id["BR-DE-15-CHECKSUM"]["helpUri"],
                "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/",
            )
            self.assertEqual(
                rules_by_id["BR-CO-10"]["helpUri"],
                "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
            )

            summary = gh_sum.read_text(encoding="utf-8")
            self.assertIn("FAIL", summary)
            self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#kosit-bridge-title", summary)
            self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung", summary)
            self.assertNotIn("#kosit-pro-panel", summary)
            self.assertIn("https://liebreichsoftware.com/de/e-rechnung-48h-fix/", summary)
            self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/", summary)
            self.assertIn("§ 19 UStG", summary)

            outputs = gh_out.read_text(encoding="utf-8")
            self.assertIn("valid=false", outputs)
        finally:
            for p in [gh_out, gh_sum, rep_json, rep_sarif]:
                if p.exists():
                    p.unlink()
            if tmp_dir.exists():
                tmp_dir.rmdir()

    def test_compliance_no_zzgl_no_netto_no_stnr_leak(self) -> None:
        for rel in ["README.md", "action.yml", "validate_xrechnung.py", "post_pr_comment.py", "report_release_gate.py"]:
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(len(re.findall(r"zzgl", txt, re.I)), 0, f"zzgl found in {rel}")
            self.assertEqual(len(re.findall(r"\bnetto\b", txt, re.I)), 0, f"netto found in {rel}")
            self.assertEqual(len(re.findall(r"311/5001/8075|31150018075", txt)), 0, f"stnr leak in {rel}")
            self.assertEqual(len(re.findall(r"offiziell\w*\s+kosit|official\s+kosit", txt, re.I)), 0, f"§ 5 UWG KoSIT wording in {rel}")

    def test_cheater_red_contextual_rule_doc_urls(self) -> None:
        self.assertEqual(vx.resolve_rule_doc_url("BR-CO-10"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-1"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-2"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-15"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/")
        self.assertEqual(vx.resolve_rule_doc_url("ZUGFERD-XML-MISSING"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/")
        self.assertEqual(vx.resolve_rule_doc_url("PDF/A-3"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/")
        self.assertEqual(vx.resolve_rule_doc_url("DATEV"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/")
        self.assertEqual(vx.resolve_rule_doc_url("CUSTOM", "Lexware abgelehnt"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/")
        self.assertEqual(vx.resolve_rule_doc_url("CUSTOM", "sevDesk import"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/")
        self.assertEqual(vx.resolve_rule_doc_url("PFLICHT-2027"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/pflicht-2027-800000-euro-check/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-17"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/")
        self.assertNotEqual(vx.resolve_rule_doc_url("BR-DE-15"), vx.resolve_rule_doc_url("BR-DE-1"))


if __name__ == "__main__":
    unittest.main()


class TestStickyPrComment(unittest.TestCase):
    def test_pr_comment_pass_and_fail_badge_and_compliance(self) -> None:
        import post_pr_comment as pc

        fail_report = {
            "valid": False,
            "filesChecked": 1,
            "errorCount": 2,
            "warningCount": 1,
            "profile": "xrechnung-3.0",
            "files": [
                {
                    "file": "invoices/bad|pipe<script>.xml",
                    "findings": [
                        {"severity": "ERROR", "rule_id": "BR-DE-15-CHECKSUM", "bt": "BT-10", "message": "Bad Leitweg-ID"},
                        {"severity": "ERROR", "rule_id": "BR-CO-15", "bt": "BT-112", "message": "Tax inclusive mismatch"},
                    ],
                }
            ],
        }
        md_fail = pc.render_pr_comment(fail_report)
        self.assertIn(pc.STICKY_MARKER, md_fail)
        self.assertIn("FAIL_(2_errors)", md_fail)
        self.assertIn("BR-DE-15-CHECKSUM", md_fail)
        self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/", md_fail)
        self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-15/", md_fail)
        self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#kosit-bridge-title", md_fail)
        self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung", md_fail)
        self.assertNotIn("#kosit-pro-panel", md_fail)
        self.assertIn("https://liebreichsoftware.com/de/e-rechnung-48h-fix/", md_fail)
        self.assertIn("§ 19 UStG", md_fail)
        self.assertNotIn("<script>", md_fail)
        self.assertEqual(len(re.findall(r"zzgl|\bnetto\b|311/5001/8075|offiziell\w*\s+kosit|official\s+kosit", md_fail, re.I)), 0)

        pass_report = {"valid": True, "filesChecked": 2, "errorCount": 0, "warningCount": 0, "profile": "auto", "files": []}
        md_pass = pc.render_pr_comment(pass_report)
        self.assertIn("PASS-16a34a", md_pass)
        self.assertNotIn("/de/e-rechnung-48h-fix/", md_pass)

    def test_pr_comment_disabled_by_default_zero_egress(self) -> None:
        import post_pr_comment as pc

        old = os.environ.get("INPUT_COMMENT_ON_PR")
        try:
            os.environ["INPUT_COMMENT_ON_PR"] = "false"
            self.assertEqual(pc.main(), 0)
        finally:
            if old is None:
                os.environ.pop("INPUT_COMMENT_ON_PR", None)
            else:
                os.environ["INPUT_COMMENT_ON_PR"] = old

    def test_post_pr_comment_no_forbidden_terms(self) -> None:
        txt = (ROOT / "post_pr_comment.py").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"zzgl|\bnetto\b|311/5001/8075|31150018075", txt, re.I)), 0)
