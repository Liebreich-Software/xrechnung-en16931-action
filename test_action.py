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
            self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#kosit-bridge-title", summary)
            self.assertIn("https://liebreichsoftware.com/beispiele/kosit-pruefbericht-muster.html?src=gh-action", summary)
            self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?code=", summary)
            self.assertIn("&src=gh-action#diagnose-ohne-rechnung", summary)
            self.assertNotIn("#kosit-pro-panel", summary)
            self.assertIn("https://liebreichsoftware.com/de/e-rechnung-48h-fix/?src=gh-action", summary)
            self.assertIn("KoSIT-Prüfbericht (€19", proc.stderr)
            self.assertIn("beispiele/kosit-pruefbericht-muster.html?src=gh-action", proc.stderr)
            self.assertIn("src=gh-action", proc.stderr)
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
        self.assertEqual(vx.resolve_rule_doc_url("BR-CO-13"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-13/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-CO-14"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-14/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-CO-15"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-15/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-CO-16"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-16/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-CO-17"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-17/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-S-08"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-s-08/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-S-09"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/")
        self.assertNotEqual(vx.resolve_rule_doc_url("BR-S-08"), vx.resolve_rule_doc_url("BR-CO-10"))
        self.assertNotEqual(vx.resolve_rule_doc_url("BR-CO-17"), vx.resolve_rule_doc_url("BR-CO-10"))
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-1"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-2"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-15"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/")
        self.assertEqual(vx.resolve_rule_doc_url("ZUGFERD-XML-MISSING"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/")
        self.assertEqual(vx.resolve_rule_doc_url("PDF/A-3"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/")
        self.assertEqual(vx.resolve_rule_doc_url("DATEV"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/")
        self.assertEqual(vx.resolve_rule_doc_url("CUSTOM", "Lexware abgelehnt"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/")
        self.assertEqual(vx.resolve_rule_doc_url("CUSTOM", "sevDesk import"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/")
        self.assertEqual(vx.resolve_rule_doc_url("PFLICHT-2027"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/pflicht-2027-800000-euro-check/")
        self.assertEqual(vx.resolve_rule_doc_url("BR-DE-17"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-17/")
        self.assertNotEqual(vx.resolve_rule_doc_url("BR-DE-15"), vx.resolve_rule_doc_url("BR-DE-1"))

    def test_cheater_red_zero_cent_tolerance_br_co_and_br_s_parity(self) -> None:
        def mk_ubl(
            *,
            lines_xml: str,
            ac_xml: str = "",
            bt106: str,
            bt107: str = "",
            bt109: str,
            subtotals_xml: str,
            bt110: str = "7.51",
            bt112: str,
            bt115: str,
        ) -> bytes:
            alw_tag = f'<cbc:AllowanceTotalAmount currencyID="EUR">{bt107}</cbc:AllowanceTotalAmount>' if bt107 else ""
            xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ubl:Invoice xmlns:ubl="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
  xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
  xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0</cbc:CustomizationID>
  <cbc:ID>INV-CENT-1</cbc:ID>
  <cbc:IssueDate>2026-12-26</cbc:IssueDate>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>
  <cbc:BuyerReference>991-12345-73</cbc:BuyerReference>
  <cac:AccountingSupplierParty><cac:Party>
    <cac:PostalAddress><cbc:CityName>Berlin</cbc:CityName><cbc:PostalZone>10115</cbc:PostalZone><cac:Country><cbc:IdentificationCode>DE</cbc:IdentificationCode></cac:Country></cac:PostalAddress>
    <cac:PartyTaxScheme><cbc:CompanyID>DE999999999</cbc:CompanyID><cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:PartyTaxScheme>
    <cac:PartyLegalEntity><cbc:RegistrationName>Test Seller GmbH</cbc:RegistrationName></cac:PartyLegalEntity>
    <cac:Contact><cbc:Name>Support</cbc:Name><cbc:Telephone>+49 30 000000</cbc:Telephone><cbc:ElectronicMail>billing@example.de</cbc:ElectronicMail></cac:Contact>
  </cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party>
    <cac:PostalAddress><cbc:CityName>Munich</cbc:CityName><cbc:PostalZone>80331</cbc:PostalZone><cac:Country><cbc:IdentificationCode>DE</cbc:IdentificationCode></cac:Country></cac:PostalAddress>
    <cac:PartyLegalEntity><cbc:RegistrationName>Test Buyer AG</cbc:RegistrationName></cac:PartyLegalEntity>
  </cac:Party></cac:AccountingCustomerParty>
  <cac:PaymentMeans><cbc:PaymentMeansCode>58</cbc:PaymentMeansCode><cac:PayeeFinancialAccount><cbc:ID>DE89370400440532013000</cbc:ID></cac:PayeeFinancialAccount></cac:PaymentMeans>
  {ac_xml}
  <cac:TaxTotal><cbc:TaxAmount currencyID="EUR">{bt110}</cbc:TaxAmount>{subtotals_xml}</cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="EUR">{bt106}</cbc:LineExtensionAmount>
    {alw_tag}
    <cbc:TaxExclusiveAmount currencyID="EUR">{bt109}</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="EUR">{bt112}</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="EUR">{bt115}</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
  {lines_xml}
</ubl:Invoice>"""
            return xml.encode("utf-8")

        def mk_line(idx: int, amt: str, cat: str = "S", rate: str = "19") -> str:
            return (
                f'<cac:InvoiceLine><cbc:ID>{idx}</cbc:ID>'
                f'<cbc:LineExtensionAmount currencyID="EUR">{amt}</cbc:LineExtensionAmount>'
                f'<cac:Item><cbc:Name>P{idx}</cbc:Name><cac:ClassifiedTaxCategory>'
                f'<cbc:ID>{cat}</cbc:ID><cbc:Percent>{rate}</cbc:Percent>'
                f'<cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme>'
                f'</cac:ClassifiedTaxCategory></cac:Item></cac:InvoiceLine>'
            )

        def mk_sub(taxable: str, tax: str, cat: str = "S", rate: str = "19") -> str:
            return (
                f'<cac:TaxSubtotal><cbc:TaxableAmount currencyID="EUR">{taxable}</cbc:TaxableAmount>'
                f'<cbc:TaxAmount currencyID="EUR">{tax}</cbc:TaxAmount>'
                f'<cac:TaxCategory><cbc:ID>{cat}</cbc:ID><cbc:Percent>{rate}</cbc:Percent>'
                f'<cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:TaxCategory></cac:TaxSubtotal>'
            )

        lines_fail = "".join([mk_line(1, "6.68"), mk_line(2, "13.36"), mk_line(3, "24.79"), mk_line(4, "-4.49"), mk_line(5, "-0.81")])
        lines_pos = "".join([mk_line(1, "6.68"), mk_line(2, "13.36"), mk_line(3, "24.79")])
        ac_bg20 = (
            '<cac:AllowanceCharge><cbc:ChargeIndicator>false</cbc:ChargeIndicator>'
            '<cbc:Amount currencyID="EUR">4.49</cbc:Amount><cac:TaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent>'
            '<cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:TaxCategory></cac:AllowanceCharge>'
            '<cac:AllowanceCharge><cbc:ChargeIndicator>false</cbc:ChargeIndicator>'
            '<cbc:Amount currencyID="EUR">0.81</cbc:Amount><cac:TaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent>'
            '<cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:TaxCategory></cac:AllowanceCharge>'
        )

        # 1-cent BR-CO-10 + BR-S-08 (BT-106 = 39.54 vs line sum 39.53; BT-116 = 39.53 vs BT-109 = 39.54)
        r_10 = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_fail, bt106="39.54", bt109="39.54", subtotals_xml=mk_sub("39.53", "7.51"), bt112="47.05", bt115="47.05"))
        self.assertFalse(r_10["valid"])
        ids_10 = {f["rule_id"] for f in r_10["findings"]}
        self.assertIn("BR-CO-10", ids_10)
        self.assertIn("BR-S-08", ids_10)

        # 1-cent BR-CO-13, BR-CO-15, BR-CO-16, BR-S-08
        r_c = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_pos, ac_xml=ac_bg20, bt106="44.83", bt107="5.30", bt109="39.54", subtotals_xml=mk_sub("39.53", "7.51"), bt112="47.04", bt115="47.05"))
        ids_c = {f["rule_id"] for f in r_c["findings"]}
        for rid in ("BR-CO-13", "BR-CO-15", "BR-CO-16", "BR-S-08"):
            self.assertIn(rid, ids_c)

        # 1-cent BR-CO-17 + BR-S-09 (7.52 vs expected 7.51 on BT-116 = 39.53 @ 19%)
        r_vat = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_pos, ac_xml=ac_bg20, bt106="44.83", bt107="5.30", bt109="39.53", subtotals_xml=mk_sub("39.53", "7.52"), bt110="7.52", bt112="47.05", bt115="47.05"))
        ids_vat = {f["rule_id"] for f in r_vat["findings"]}
        self.assertIn("BR-CO-17", ids_vat)
        self.assertIn("BR-S-09", ids_vat)
        by_id = {f["rule_id"]: f for f in r_vat["findings"]}
        self.assertEqual(by_id["BR-CO-17"]["doc_url"], "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-17/")

        # BG-20 missing from BT-116 triggers BR-S-08 + BR-CO-17 + BR-S-09 (KoSIT parity)
        r_08 = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_pos, ac_xml=ac_bg20, bt106="44.83", bt107="5.30", bt109="39.53", subtotals_xml=mk_sub("44.83", "7.51"), bt112="47.04", bt115="47.04"))
        ids_08 = {f["rule_id"] for f in r_08["findings"]}
        for rid in ("BR-S-08", "BR-CO-17", "BR-S-09"):
            self.assertIn(rid, ids_08)
        self.assertEqual({f["rule_id"]: f["doc_url"] for f in r_08["findings"]}["BR-S-08"], "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-s-08/")

        # Mixed-rate canceling 1-cent BR-S-08 (+0.01 on 19%, -0.01 on 7% => sum matches BT-109!)
        lines_mix = mk_line(1, "10.00", "S", "19") + mk_line(2, "10.00", "S", "7")
        subs_mix = mk_sub("10.01", "1.90", "S", "19") + mk_sub("9.99", "0.70", "S", "7")
        r_mix = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_mix, bt106="20.00", bt109="20.00", subtotals_xml=subs_mix, bt110="2.60", bt112="22.60", bt115="22.60"))
        self.assertIn("BR-S-08", {f["rule_id"] for f in r_mix["findings"]})

        # Exact .005 midpoint tie: 0.25 * 10% = 0.025 -> accepts both 0.03 (HALF_UP) and 0.02 (HALF_EVEN)
        for tax_tie in ("0.02", "0.03"):
            gross = f"{0.25 + float(tax_tie):.2f}"
            r_tie = vx.validate_xml_bytes(mk_ubl(lines_xml=mk_line(1, "0.25", "S", "10"), bt106="0.25", bt109="0.25", subtotals_xml=mk_sub("0.25", tax_tie, "S", "10"), bt110=tax_tie, bt112=gross, bt115=gross))
            self.assertTrue(r_tie["valid"], f"Expected .005 midpoint {tax_tie} valid, got {r_tie['findings']}")

        # Corrected Option A & Option B pass GREEN
        ok_a = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_pos, ac_xml=ac_bg20, bt106="44.83", bt107="5.30", bt109="39.53", subtotals_xml=mk_sub("39.53", "7.51"), bt112="47.04", bt115="47.04"))
        ok_b = vx.validate_xml_bytes(mk_ubl(lines_xml=lines_fail, bt106="39.53", bt109="39.53", subtotals_xml=mk_sub("39.53", "7.51"), bt112="47.04", bt115="47.04"))
        self.assertTrue(ok_a["valid"], ok_a["findings"])
        self.assertTrue(ok_b["valid"], ok_b["findings"])

        # Non-S category triggers BR-CO-17 only, not BR-S-09
        r_ns = vx.validate_xml_bytes(mk_ubl(lines_xml=mk_line(1, "10.00", "AA", "10"), bt106="10.00", bt109="10.00", subtotals_xml=mk_sub("10.00", "1.01", "AA", "10"), bt110="1.01", bt112="11.01", bt115="11.01"))
        ids_ns = {f["rule_id"] for f in r_ns["findings"]}
        self.assertIn("BR-CO-17", ids_ns)
        self.assertNotIn("BR-S-09", ids_ns)

    def test_action_metadata_keywords_and_length(self) -> None:
        action_txt = (ROOT / "action.yml").read_text(encoding="utf-8")
        m = re.search(r'^description:\s*"([^"]+)"', action_txt, re.M)
        self.assertIsNotNone(m)
        desc = m.group(1)
        self.assertLessEqual(len(desc), 125, f"Marketplace description too long ({len(desc)} > 125): {desc}")
        for kw in ("XRechnung 3.0", "ZUGFeRD 2.3", "EN 16931", "E-Rechnung 2027", "KoSIT"):
            self.assertIn(kw, desc)
        readme_txt = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("?src=gh-action", readme_txt)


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
        self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#kosit-bridge-title", md_fail)
        self.assertIn("https://liebreichsoftware.com/beispiele/kosit-pruefbericht-muster.html?src=gh-action", md_fail)
        self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?code=BR-DE-15-CHECKSUM&src=gh-action#diagnose-ohne-rechnung", md_fail)
        self.assertNotIn("#kosit-pro-panel", md_fail)
        self.assertIn("https://liebreichsoftware.com/de/e-rechnung-48h-fix/?src=gh-action", md_fail)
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
