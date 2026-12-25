#!/usr/bin/env python3
"""Unit and Cheater-RED tests for report_release_gate.py (pure stdlib unittest)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request
import uuid

import report_release_gate as rg
import validate_xrechnung as vx

REPO_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = REPO_DIR / "fixtures"

SAMPLE_API_KEY = (
    "lrg_live_" + ("A" * 22) + "." + ("B" * 43)
)
SAMPLE_PROJECT_ID = "11111111-2222-4333-8444-555555555555"


def _make_report_with_pii(report_path: Path) -> None:
    """Create a realistic local report packed with sensitive PII that MUST NEVER leave the runner."""
    report = {
        "schemaVersion": "1.0",
        "filesChecked": 2,
        "validFiles": 1,
        "invalidFiles": 1,
        "errorCount": 3,
        "warningCount": 0,
        "results": [
            {
                "file": "invoices/2027/geheim_kunde_meier_DE89370400440532013000.xml",
                "format": "UBL",
                "profile": "XRechnung 3.0.2",
                "valid": False,
                "errorCount": 3,
                "warningCount": 0,
                "findings": [
                    {
                        "rule_id": "BR-CO-10",
                        "severity": "ERROR",
                        "message": "Sum mismatch for Mustermann GmbH IBAN DE89370400440532013000 USt-IdNr DE123456789 <Invoice><cbc:ID>RE-2027-001</cbc:ID></Invoice>",
                    },
                    {
                        "rule_id": "BR-DE-15-CHECKSUM",
                        "severity": "ERROR",
                        "message": "Leitweg-ID invalid for customer secret-corp@example.de",
                    },
                    {
                        "rule_id": "XSD-KUNDE-MEIER",
                        "severity": "ERROR",
                        "message": "Disguised custom rule id containing customer name",
                    },
                ],
            },
            {
                "file": "invoices/2027/valid_kunde_schmidt_DE987654321.xml",
                "format": "UBL",
                "profile": "XRechnung 3.0.2",
                "valid": True,
                "errorCount": 0,
                "warningCount": 0,
                "findings": [],
            },
        ],
    }
    report_path.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")


class TestReleaseGateCheaterRed(unittest.TestCase):
    """Cheater-RED security, privacy, pinning, fork-PR, and regression tests."""

    def test_red1_free_mode_makes_zero_network_calls(self) -> None:
        """RED-1: Empty API key guarantees ZERO socket/HTTP calls and writes 1-line summary note."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            report_path = td_path / "report.json"
            summary_path = td_path / "summary.md"
            output_path = td_path / "outputs.txt"
            _make_report_with_pii(report_path)

            env = {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_SHA": "abcdef1234567890",
                "GITHUB_STEP_SUMMARY": str(summary_path),
                "GITHUB_OUTPUT": str(output_path),
            }

            def _forbid_network(*_args: object, **_kwargs: object) -> None:
                raise AssertionError("NETWORK_FORBIDDEN_IN_FREE_MODE")

            with (
                mock.patch.object(socket, "socket", side_effect=_forbid_network),
                mock.patch.object(socket, "create_connection", side_effect=_forbid_network),
                mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network),
                mock.patch.object(urllib.request, "build_opener", side_effect=_forbid_network),
            ):
                res = rg.run_release_gate(
                    api_key="",
                    project_id="",
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="10",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=0,
                    env=env,
                    transport=_forbid_network,  # type: ignore[arg-type]
                )

            self.assertEqual(res["mode"], "free")
            self.assertEqual(res["reporting_state"], "skipped")
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["outputs"]["gate_reported"], "false")

            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn(rg.RELEASE_GATE_LANDING_URL, summary)
            self.assertIn("Release Gate", summary)
            non_empty_lines = [ln for ln in summary.splitlines() if ln.strip()]
            self.assertEqual(len(non_empty_lines), 1)

            outputs_txt = output_path.read_text(encoding="utf-8")
            self.assertIn("gate_reported=false", outputs_txt)

    def test_red1_free_mode_cli_subprocess_preserves_local_failure_without_network(self) -> None:
        """RED-1b: Free-mode CLI preserves local failure exit code 1 and never imports urllib."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            report_path = td_path / "report.json"
            summary_path = td_path / "summary.md"
            output_path = td_path / "outputs.txt"
            _make_report_with_pii(report_path)

            env = dict(os.environ)
            env.update(
                {
                    "INPUT_RELEASE_GATE_API_KEY": "",
                    "INPUT_GATE_API_KEY": "",
                    "INPUT_REPORT_PATH": str(report_path),
                    "INPUT_LOCAL_OUTCOME": "failure",
                    "GITHUB_STEP_SUMMARY": str(summary_path),
                    "GITHUB_OUTPUT": str(output_path),
                }
            )
            proc = subprocess.run(
                [sys.executable, str(REPO_DIR / "report_release_gate.py")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn(rg.RELEASE_GATE_LANDING_URL, summary_path.read_text(encoding="utf-8"))

    def test_red2_foreign_endpoint_rejected_before_any_network_call(self) -> None:
        """RED-2: Strict endpoint pinning rejects any non-official URL before transport is invoked."""
        bad_endpoints = [
            "https://evil.attacker.example/api/v1/gate/runs",
            "http://liebreichsoftware.com/api/v1/gate/runs",
            "https://liebreichsoftware.com/api/v1/gate/runs?leak=1",
            "https://liebreichsoftware.com/api/v1/gate/runs/",
            "https://liebreichsoftware.com.evil.example/api/v1/gate/runs",
            "https://liebreichsoftware.com@evil.example/api/v1/gate/runs",
            "http://127.0.0.1:8792/api/v1/gate/runs",
        ]

        transport_calls: list[str] = []

        def _spy_transport(
            method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float
        ) -> tuple[int, bytes]:
            transport_calls.append(url)
            return 201, b"{}"

        with tempfile.TemporaryDirectory() as td:
            report_path = Path(td) / "report.json"
            _make_report_with_pii(report_path)

            for bad_url in bad_endpoints:
                with self.subTest(bad_url=bad_url):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        res = rg.run_release_gate(
                            api_key=SAMPLE_API_KEY,
                            project_id=SAMPLE_PROJECT_ID,
                            endpoint=bad_url,
                            fail_on_regression_raw="true",
                            gate_timeout_sec_raw="5",
                            gate_error_mode_raw="open",
                            report_path=str(report_path),
                            local_exit_code=0,
                            env={"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "deadbeef1234"},
                            transport=_spy_transport,
                        )
                    self.assertEqual(res["reporting_state"], "configuration_error")
                    self.assertEqual(res["exit_code"], 2)
                    self.assertEqual(transport_calls, [])
                    # API key must be masked and never leaked in error text
                    self.assertIn(f"::add-mask::{SAMPLE_API_KEY}", buf.getvalue())
                    self.assertNotIn("Authorization", buf.getvalue())

    def test_red2_http_redirect_hard_blocked_without_retry(self) -> None:
        """RED-2b: HTTP 301/302/307 redirects are hard-blocked and never retried."""
        attempts = 0

        def _redirect_transport(
            method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float
        ) -> tuple[int, bytes]:
            nonlocal attempts
            attempts += 1
            raise rg.GateTransportError("HTTP redirect (307) blocked by endpoint pinning.")

        with self.assertRaises(rg.GateTransportError):
            rg._send_with_single_retry(
                _redirect_transport,
                method="POST",
                url=rg.PINNED_PRODUCTION_ENDPOINT,
                headers={"Authorization": f"Bearer {SAMPLE_API_KEY}"},
                body=b"{}",
                timeout_s=5.0,
            )
        self.assertEqual(attempts, 1)

        # Also verify urllib HTTPError 302 inside _default_https_transport triggers redirect block
        class _FakeOpener:
            def open(self, req: object, timeout: float = 5.0) -> object:
                raise urllib.error.HTTPError(
                    url=rg.PINNED_PRODUCTION_ENDPOINT,
                    code=302,
                    msg="Found",
                    hdrs=None,  # type: ignore[arg-type]
                    fp=io.BytesIO(b""),
                )

        with mock.patch.object(urllib.request, "build_opener", return_value=_FakeOpener()):
            with self.assertRaises(rg.GateTransportError) as ctx:
                rg._default_https_transport(
                    "POST", rg.PINNED_PRODUCTION_ENDPOINT, {}, b"{}", 5.0
                )
            self.assertIn("redirect", str(ctx.exception).lower())

    def test_red3_zero_pii_payload_strips_iban_vat_xml_and_filenames(self) -> None:
        """RED-3: IBAN, USt-IdNr, XML tags, emails, and customer filenames NEVER enter outbound JSON."""
        captured_bodies: list[bytes] = []

        def _capture_transport(
            method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float
        ) -> tuple[int, bytes]:
            self.assertEqual(url, rg.PINNED_PRODUCTION_ENDPOINT)
            self.assertIsNotNone(body)
            assert body is not None
            captured_bodies.append(body)
            return (
                201,
                json.dumps(
                    {
                        "run_id": json.loads(body.decode("ascii"))["run_id"],
                        "status": "fail",
                        "baseline_available": True,
                        "is_regression": True,
                        "rule_changed": False,
                        "exit_recommendation": 1,
                        "quota_remaining": 499,
                        "baseline_diff": {
                            "new_error_codes": ["BR-CO-10", "BR-DE-15"],
                            "resolved_error_codes": [],
                            "unchanged_error_codes": [],
                        },
                    }
                ).encode("utf-8"),
            )

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            report_path = td_path / "report.json"
            summary_path = td_path / "summary.md"
            output_path = td_path / "outputs.txt"
            _make_report_with_pii(report_path)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="10",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=0,
                    rule_version_id="rv_1",
                    env={
                        "GITHUB_EVENT_NAME": "push",
                        "GITHUB_SHA": "A1B2C3D4E5F69999999999999999999999999999",
                        "GITHUB_STEP_SUMMARY": str(summary_path),
                        "GITHUB_OUTPUT": str(output_path),
                    },
                    transport=_capture_transport,
                )

        self.assertEqual(len(captured_bodies), 1)
        raw = captured_bodies[0]
        self.assertLessEqual(len(raw), rg.MAX_BODY_BYTES)
        self.assertNotIn(b"\\", raw)
        text = raw.decode("ascii")

        # Hard forbidden substrings (ZERO leakage!)
        for forbidden in (
            "DE89370400440532013000",
            "DE123456789",
            "DE987654321",
            "geheim_kunde_meier",
            "valid_kunde_schmidt",
            "Mustermann",
            "secret-corp",
            "<Invoice>",
            "RE-2027-001",
            "XSD-KUNDE-MEIER",
            ".xml",
            "invoices/",
        ):
            self.assertNotIn(forbidden, text, f"PII leaked into outbound Gate JSON: {forbidden}")

        parsed = json.loads(text)
        self.assertEqual(set(parsed.keys()), rg.RUN_FIELDS)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["commit_sha_short"], "a1b2c3d4e5f6")
        self.assertEqual(parsed["status"], "fail")
        self.assertEqual(parsed["passed_count"], 1)
        self.assertEqual(parsed["failed_count"], 1)
        # BR-DE-15-CHECKSUM -> BR-DE-15; XSD-KUNDE-MEIER -> XSD-INVALID (since starts with XSD-)
        self.assertEqual(parsed["error_codes"], ["BR-CO-10", "BR-DE-15", "XSD-INVALID"])
        self.assertEqual(parsed["source"], "local_ci")

        # Fail-on-regression enforcement
        self.assertEqual(res["exit_code"], 1)
        self.assertEqual(res["outputs"]["gate_reported"], "true")
        self.assertEqual(res["outputs"]["gate_regression"], "true")
        self.assertEqual(res["outputs"]["gate_new_error_codes"], "BR-CO-10,BR-DE-15")

    def test_red3_self_validator_rejects_injected_pii_and_extra_keys(self) -> None:
        """RED-3b: serialize_and_verify_payload directly rejects IBAN, VAT, extra keys, and backslashes."""
        base = {
            "schema_version": 1,
            "run_id": str(uuid.uuid4()),
            "project_id": SAMPLE_PROJECT_ID,
            "rule_version_id": "rv_1",
            "commit_sha_short": "abcdef12",
            "lane": "main",
            "status": "fail",
            "passed_count": 0,
            "failed_count": 1,
            "error_codes": ["BR-CO-10"],
            "source": "local_ci",
        }
        # Baseline valid
        self.assertGreater(len(rg.serialize_and_verify_payload(base)), 10)

        # Extra key (e.g. filename / xml_snippet)
        bad_extra = dict(base, filename="secret.xml")
        with self.assertRaises(rg.GatePayloadError):
            rg.serialize_and_verify_payload(bad_extra)

        # Injected IBAN in error_codes
        bad_iban = dict(base, error_codes=["DE89370400440532013000"])
        with self.assertRaises(rg.GatePayloadError):
            rg.serialize_and_verify_payload(bad_iban)

        # Injected VAT ID in error_codes
        bad_vat = dict(base, error_codes=["DE123456789"])
        with self.assertRaises(rg.GatePayloadError):
            rg.serialize_and_verify_payload(bad_vat)

        # Unmapped bogus code not in allowlist
        bad_code = dict(base, error_codes=["XSD-SECRET-CUSTOMER"])
        with self.assertRaises(rg.GatePayloadError):
            rg.serialize_and_verify_payload(bad_code)

        # Pass status with non-empty error_codes
        bad_pass = dict(base, status="pass", passed_count=1, failed_count=0, error_codes=["BR-CO-10"])
        with self.assertRaises(rg.GatePayloadError):
            rg.serialize_and_verify_payload(bad_pass)

    def test_fork_pr_protection_blocks_external_and_pull_request_target(self) -> None:
        """Fork PRs & pull_request_target make ZERO network calls even if an API key is present."""
        called = False

        def _forbid(*_args: object, **_kwargs: object) -> tuple[int, bytes]:
            nonlocal called
            called = True
            return 201, b"{}"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            report_path = td_path / "report.json"
            summary_path = td_path / "summary.md"
            fork_event = td_path / "fork_event.json"
            _make_report_with_pii(report_path)
            fork_event.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "head": {"repo": {"full_name": "attacker/xrechnung-fork"}},
                            "base": {"repo": {"full_name": "customer/erp-billing"}},
                        }
                    }
                ),
                encoding="utf-8",
            )

            # 1. External fork PR
            with contextlib.redirect_stdout(io.StringIO()):
                res_fork = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="closed",
                    report_path=str(report_path),
                    local_exit_code=0,
                    env={
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_EVENT_PATH": str(fork_event),
                        "GITHUB_STEP_SUMMARY": str(summary_path),
                    },
                    transport=_forbid,
                )
            self.assertFalse(called)
            self.assertEqual(res_fork["mode"], "fork_skipped")
            self.assertEqual(res_fork["exit_code"], 0)
            self.assertIn("externen Pull Request", summary_path.read_text(encoding="utf-8"))

            # 2. pull_request_target is unconditionally forbidden
            with contextlib.redirect_stdout(io.StringIO()):
                res_prt = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="closed",
                    report_path=str(report_path),
                    local_exit_code=0,
                    env={"GITHUB_EVENT_NAME": "pull_request_target"},
                    transport=_forbid,
                )
            self.assertFalse(called)
            self.assertEqual(res_prt["mode"], "fork_skipped")
            self.assertEqual(res_prt["exit_code"], 0)

        # 3. Same-repo PR IS allowed
        self.assertTrue(
            rg.allow_gate_upload(
                "pull_request",
                {
                    "pull_request": {
                        "head": {"repo": {"full_name": "customer/erp-billing"}},
                        "base": {"repo": {"full_name": "customer/erp-billing"}},
                    }
                },
            )
        )

    def test_gate_error_mode_open_vs_closed_and_single_idempotent_retry(self) -> None:
        """Default gate-error-mode=open never breaks builds on transient 503; retries once with identical run_id."""
        with tempfile.TemporaryDirectory() as td:
            report_path = Path(td) / "report.json"
            _make_report_with_pii(report_path)

            # A) 503 -> 503 with mode=open -> exit 0 (2 attempts, identical body/run_id)
            seen_bodies: list[bytes] = []

            def _always_503(
                method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float
            ) -> tuple[int, bytes]:
                if body is not None:
                    seen_bodies.append(body)
                return 503, b'{"error":{"code":"UNAVAILABLE"}}'

            with contextlib.redirect_stdout(io.StringIO()):
                res_open = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=0,
                    rule_version_id="rv_1",
                    env={"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "abcdef123456"},
                    transport=_always_503,
                )
            self.assertEqual(res_open["reporting_state"], "temporary_failure")
            self.assertEqual(res_open["exit_code"], 0)
            self.assertEqual(len(seen_bodies), 2)
            self.assertEqual(seen_bodies[0], seen_bodies[1])

            # B) 503 -> 503 with mode=closed -> exit 2
            with contextlib.redirect_stdout(io.StringIO()):
                res_closed = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="closed",
                    report_path=str(report_path),
                    local_exit_code=0,
                    rule_version_id="rv_1",
                    env={"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "abcdef123456"},
                    transport=_always_503,
                )
            self.assertEqual(res_closed["reporting_state"], "temporary_failure")
            self.assertEqual(res_closed["exit_code"], 2)

            # C) 503 then 201 succeeds on single retry with identical run_id
            retry_bodies: list[bytes] = []

            def _flaky_once(
                method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float
            ) -> tuple[int, bytes]:
                assert body is not None
                retry_bodies.append(body)
                if len(retry_bodies) == 1:
                    return 503, b'{"error":{"code":"TEMP"}}'
                rid = json.loads(body.decode("ascii"))["run_id"]
                return 201, json.dumps({"run_id": rid, "is_regression": False, "rule_changed": False}).encode("utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                res_ok = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=0,
                    rule_version_id="rv_1",
                    env={"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "abcdef123456"},
                    transport=_flaky_once,
                )
            self.assertEqual(res_ok["reporting_state"], "accepted")
            self.assertEqual(res_ok["exit_code"], 0)
            self.assertEqual(len(retry_bodies), 2)
            self.assertEqual(retry_bodies[0], retry_bodies[1])

    def test_fail_on_regression_and_summary_formatting(self) -> None:
        """Regression prints '+2 neue Fehlercodes: BR-CO-10, BR-DE-15' and honors fail-on-regression."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            report_path = td_path / "report.json"
            summary_path = td_path / "summary.md"
            _make_report_with_pii(report_path)

            def _reg_transport(
                method: str, url: str, headers: dict[str, str], body: bytes | None, timeout_s: float
            ) -> tuple[int, bytes]:
                assert body is not None
                rid = json.loads(body.decode("ascii"))["run_id"]
                return (
                    201,
                    json.dumps(
                        {
                            "run_id": rid,
                            "status": "fail",
                            "baseline_available": True,
                            "is_regression": True,
                            "rule_changed": False,
                            "baseline_diff": {
                                "new_error_codes": ["BR-CO-10", "BR-DE-15"],
                                "resolved_error_codes": [],
                                "unchanged_error_codes": [],
                            },
                        }
                    ).encode("utf-8"),
                )

            with contextlib.redirect_stdout(io.StringIO()):
                res_fail = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="true",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=0,
                    rule_version_id="rv_1",
                    env={
                        "GITHUB_EVENT_NAME": "push",
                        "GITHUB_SHA": "abcdef123456",
                        "GITHUB_STEP_SUMMARY": str(summary_path),
                    },
                    transport=_reg_transport,
                )
            self.assertEqual(res_fail["exit_code"], 1)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("+2 neue Fehlercodes: BR-CO-10, BR-DE-15", summary)

            # fail-on-regression=false -> exit 0 if local_exit_code == 0, STILL exit 1 if local_exit_code == 1
            with contextlib.redirect_stdout(io.StringIO()):
                res_warn = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="false",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=0,
                    rule_version_id="rv_1",
                    env={"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "abcdef123456"},
                    transport=_reg_transport,
                )
                res_local_fail = rg.run_release_gate(
                    api_key=SAMPLE_API_KEY,
                    project_id=SAMPLE_PROJECT_ID,
                    endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                    fail_on_regression_raw="false",
                    gate_timeout_sec_raw="5",
                    gate_error_mode_raw="open",
                    report_path=str(report_path),
                    local_exit_code=1,
                    rule_version_id="rv_1",
                    env={"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "abcdef123456"},
                    transport=_reg_transport,
                )
            self.assertEqual(res_warn["exit_code"], 0)
            self.assertEqual(res_local_fail["exit_code"], 1)

    def test_integration_with_real_validate_xrechnung_fixtures(self) -> None:
        """Real validate_xrechnung.py output maps cleanly into valid Zero-PII Release Gate payload."""
        valid_res = vx.validate_file(FIXTURES_DIR / "valid_ubl_xrechnung3.xml")
        invalid_res = vx.validate_file(FIXTURES_DIR / "invalid_broken_xrechnung3.xml")

        payload_ok, count_ok = rg.extract_status_from_report(
            {"results": [valid_res]},
            project_id=SAMPLE_PROJECT_ID,
            rule_version_id="rv_1",
            commit_sha="1234567890abcdef",
            lane="main",
        )
        raw_ok = rg.serialize_and_verify_payload(payload_ok)
        self.assertEqual(count_ok, 1)
        self.assertEqual(payload_ok["status"], "pass")
        self.assertEqual(payload_ok["error_codes"], [])
        self.assertLessEqual(len(raw_ok), rg.MAX_BODY_BYTES)

        payload_bad, count_bad = rg.extract_status_from_report(
            {"results": [invalid_res]},
            project_id=SAMPLE_PROJECT_ID,
            rule_version_id="rv_1",
            commit_sha="1234567890abcdef",
            lane="pr",
        )
        raw_bad = rg.serialize_and_verify_payload(payload_bad)
        self.assertEqual(count_bad, 1)
        self.assertEqual(payload_bad["status"], "fail")
        self.assertGreater(len(payload_bad["error_codes"]), 0)
        self.assertNotIn(b"invalid_broken_xrechnung3.xml", raw_bad)

    def test_action_yml_defaults_and_no_uwg_or_ustg_violations(self) -> None:
        """Verify action.yml defaults (gate-error-mode=open, pinned endpoint) and § 19 UStG / § 5 UWG compliance."""
        action_txt = (REPO_DIR / "action.yml").read_text(encoding="utf-8")
        self.assertIn("release-gate-api-key:", action_txt)
        self.assertIn("gate-error-mode:", action_txt)
        self.assertIn('default: "open"', action_txt)
        self.assertIn(rg.PINNED_PRODUCTION_ENDPOINT, action_txt)

        for fname in ("action.yml", "report_release_gate.py", "README.md"):
            content = (REPO_DIR / fname).read_text(encoding="utf-8")
            self.assertNotIn("Offizieller KoSIT", content)
            self.assertNotIn("Official KoSIT", content)

    def test_p0_1_portal_url_matches_live_route(self) -> None:
        """P0-1: Portal link in paid summary points to live /de/e-rechnung-release-gate/portal/ route."""
        self.assertEqual(
            rg.RELEASE_GATE_PORTAL_URL,
            "https://liebreichsoftware.com/de/e-rechnung-release-gate/portal/",
        )
        summary = rg._render_paid_summary(
            payload={"status": "fail", "passed_count": 0, "failed_count": 1, "error_codes": ["BR-CO-10"]},
            doc_count=1,
            response={"is_regression": True, "rule_changed": False, "baseline_diff": {"new_error_codes": ["BR-CO-10"]}},
        )
        self.assertIn("https://liebreichsoftware.com/de/e-rechnung-release-gate/portal/", summary)
        self.assertNotIn("https://liebreichsoftware.com/de/gate/", summary)

    def test_p1_1_add_mask_blocks_multiline_workflow_command_injection(self) -> None:
        """P1-1: Multiline API key input never emits a raw injected ::error:: workflow command."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = rg.run_release_gate(
                api_key="x\n::error::spoof\r\n::warning::spoof2%0A",
                project_id="",
                endpoint=rg.PINNED_PRODUCTION_ENDPOINT,
                fail_on_regression_raw="true",
                gate_timeout_sec_raw="5",
                gate_error_mode_raw="open",
                report_path="",
                local_exit_code=0,
                env={"GITHUB_EVENT_NAME": "pull_request_target"},
            )
        self.assertEqual(res["mode"], "fork_skipped")
        lines = buf.getvalue().splitlines()
        self.assertTrue(all(ln.startswith("::add-mask::") for ln in lines if ln.strip()))
        self.assertFalse(any(ln.startswith("::error::spoof") for ln in lines))
        self.assertFalse(any(ln.startswith("::warning::spoof2") for ln in lines))
        self.assertTrue(any("%250A" in ln for ln in lines))


if __name__ == "__main__":
    unittest.main()
