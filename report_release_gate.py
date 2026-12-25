#!/usr/bin/env python3
"""Optional Zero-PII Release Gate Reporter for xrechnung-en16931-action (v1.2.0).

Security & Privacy Guarantees:
  - Free Mode (`release-gate-api-key` / `gate-api-key` empty — DEFAULT):
      * Zero network modules imported, zero sockets opened, zero DNS/HTTP calls.
      * Appends a single factual Release Gate note to `$GITHUB_STEP_SUMMARY`.
  - Paid Mode (API key provided on trusted non-fork workflow event):
      * Masks the API key immediately (`::add-mask::`), never prints Authorization headers.
      * Strict endpoint pinning: ONLY `https://liebreichsoftware.com/api/v1/gate/runs` is
        accepted in production (blocks API-key exfiltration to arbitrary URLs/redirects).
      * Fork-PR protection: `pull_request_target` and external-repo `pull_request` runs
        automatically fall back to local-only Free Mode with zero network calls.
      * Strict <= 16 KiB Zero-PII payload contract (exact 11 allowlisted fields, ASCII-only,
        zero backslashes, zero XML content, zero IBANs/VAT IDs, zero customer filenames).
      * Default `gate-error-mode: open` ensures transient Gate outages never break builds
        unless the user explicitly opts into `gate-error-mode: closed`.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Collection
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
import uuid

PINNED_PRODUCTION_ENDPOINT = "https://liebreichsoftware.com/api/v1/gate/runs"
PINNED_POLICY_ENDPOINT = "https://liebreichsoftware.com/api/v1/gate/policy"
RELEASE_GATE_LANDING_URL = "https://liebreichsoftware.com/de/e-rechnung-release-gate/"
RELEASE_GATE_PORTAL_URL = "https://liebreichsoftware.com/de/e-rechnung-release-gate/portal/"

MAX_BODY_BYTES = 16_384
MAX_RESPONSE_BYTES = 65_536
MAX_STRING_LENGTH = 48
MAX_ERROR_CODES = 64
MAX_DOCUMENTS = 10_000
DEFAULT_RULE_VERSION_ID = "rv_1"

RUN_FIELDS = frozenset(
    {
        "schema_version",
        "run_id",
        "project_id",
        "rule_version_id",
        "commit_sha_short",
        "lane",
        "status",
        "passed_count",
        "failed_count",
        "error_codes",
        "source",
    }
)

API_KEY_RE = re.compile(r"^lrg_live_[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$", re.ASCII)
UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.ASCII,
)
RULE_ID_RE = re.compile(r"^rv_[0-9]{1,9}$", re.ASCII)
COMMIT_RE = re.compile(r"^[0-9a-f]{7,12}$", re.ASCII)
CODE_RE = re.compile(
    r"^(?:"
    r"BR-(?:(?:DE|CO|S|Z|E|AE|K|G|O|IC|IG|IP|CL)-)?[0-9]{1,5}"
    r"|PEPPOL-EN16931-R[0-9]{1,5}"
    r"|SCHEMATRON-[A-Z0-9_-]{1,34}"
    r"|XSD-[A-Z0-9_-]{1,44}"
    r")$",
    re.ASCII,
)
VAT_RE = re.compile(r"DE[0-9]{9}", re.IGNORECASE | re.ASCII)
IBAN_RE = re.compile(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", re.IGNORECASE | re.ASCII)

# Approved XRechnung 3.0.2 / EN 16931 / KoSIT v1.6.3 rule catalog (synced with release_gate_pii.py)
DEFAULT_ALLOWED_RULE_CODES: frozenset[str] = frozenset(
    {
        "BR-01",
        "BR-02",
        "BR-03",
        "BR-04",
        "BR-05",
        "BR-06",
        "BR-07",
        "BR-08",
        "BR-09",
        "BR-10",
        "BR-11",
        "BR-12",
        "BR-13",
        "BR-14",
        "BR-15",
        "BR-16",
        "BR-CO-03",
        "BR-CO-04",
        "BR-CO-10",
        "BR-CO-11",
        "BR-CO-12",
        "BR-CO-13",
        "BR-CO-14",
        "BR-CO-15",
        "BR-CO-16",
        "BR-CO-17",
        "BR-CO-18",
        "BR-CO-25",
        "BR-CO-26",
        "BR-DE-1",
        "BR-DE-2",
        "BR-DE-3",
        "BR-DE-4",
        "BR-DE-5",
        "BR-DE-6",
        "BR-DE-7",
        "BR-DE-8",
        "BR-DE-9",
        "BR-DE-10",
        "BR-DE-11",
        "BR-DE-13",
        "BR-DE-14",
        "BR-DE-15",
        "BR-DE-16",
        "BR-DE-17",
        "BR-DE-18",
        "BR-DE-19",
        "BR-DE-20",
        "BR-DE-21",
        "BR-DE-23",
        "BR-DE-26",
        "BR-DE-27",
        "BR-DE-28",
        "BR-S-01",
        "BR-S-02",
        "BR-S-08",
        "BR-S-09",
        "BR-E-01",
        "BR-E-08",
        "BR-E-09",
        "BR-E-10",
        "BR-AE-01",
        "BR-AE-08",
        "BR-AE-09",
        "BR-AE-10",
        "BR-Z-01",
        "BR-Z-08",
        "BR-Z-09",
        "BR-Z-10",
        "BR-CL-01",
        "BR-CL-04",
        "BR-CL-10",
        "BR-CL-14",
        "BR-CL-18",
        "PEPPOL-EN16931-R001",
        "PEPPOL-EN16931-R002",
        "PEPPOL-EN16931-R004",
        "PEPPOL-EN16931-R008",
        "PEPPOL-EN16931-R010",
        "PEPPOL-EN16931-R020",
        "PEPPOL-EN16931-R051",
        "PEPPOL-EN16931-R120",
        "SCHEMATRON-UNMAPPED",
        "XSD-INVALID",
    }
)

# Deterministic local rule aliases (e.g., BR-DE-15-CHECKSUM -> BR-DE-15)
_LOCAL_RULE_ALIASES: dict[str, str] = {
    "BR-DE-01": "BR-DE-1",
    "BR-DE-02": "BR-DE-2",
    "BR-DE-03": "BR-DE-3",
    "BR-DE-04": "BR-DE-4",
    "BR-DE-05": "BR-DE-5",
    "BR-DE-06": "BR-DE-6",
    "BR-DE-07": "BR-DE-7",
    "BR-DE-08": "BR-DE-8",
    "BR-DE-09": "BR-DE-9",
    "BR-DE-15-CHECKSUM": "BR-DE-15",
    "IBAN-MOD97": "BR-DE-1",
    "XML-XXE-GUARD": "XSD-INVALID",
    "XML-PARSE-ERROR": "XSD-INVALID",
    "XML-SYNTAX-UNKNOWN": "XSD-INVALID",
    "ZUGFERD-XML-MISSING": "XSD-INVALID",
}

TransportFn = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, bytes]]


class GateConfigError(ValueError):
    """Raised on invalid endpoint, key format, UUID, timeout, or option value."""


class GatePayloadError(ValueError):
    """Raised if outbound payload fails strict <= 16 KiB zero-PII self-validation."""


class GateTransportError(RuntimeError):
    """Raised on transient network, timeout, or disallowed redirect errors."""


def allow_gate_upload(event_name: str, event: dict[str, Any] | None) -> bool:
    """Enforce Astra Strike #17 §2.5 Fork-PR protection."""
    ev = (event_name or "").strip()
    if ev == "pull_request_target":
        return False
    if ev == "pull_request":
        if not isinstance(event, dict):
            return False
        pr = event.get("pull_request")
        if not isinstance(pr, dict):
            return False
        head = pr.get("head")
        base = pr.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            return False
        head_repo = head.get("repo")
        base_repo = base.get("repo")
        if not isinstance(head_repo, dict) or not isinstance(base_repo, dict):
            return False
        head_name = head_repo.get("full_name")
        base_name = base_repo.get("full_name")
        return bool(isinstance(head_name, str) and head_name and head_name == base_name)
    return ev in {"push", "workflow_dispatch", "schedule"}


def determine_exit_code(
    *,
    local_exit_code: int,
    gate_configured: bool,
    reporting_state: str,
    is_regression: bool,
    fail_on_regression: bool,
    gate_error_mode: str,
) -> int:
    """Enforce Astra Strike #17 §2.4 exact exit-code contract."""
    if local_exit_code != 0:
        return local_exit_code
    if not gate_configured:
        return 0
    if reporting_state == "configuration_error":
        return 2
    if reporting_state == "temporary_failure":
        return 2 if gate_error_mode == "closed" else 0
    if reporting_state != "accepted":
        return 2
    if is_regression and fail_on_regression:
        return 1
    return 0


def validate_pinned_endpoint(endpoint: str) -> str:
    """Strictly pin outbound Release Gate reporting to the official HTTPS endpoint."""
    cleaned = (endpoint or "").strip()
    if not cleaned:
        return PINNED_PRODUCTION_ENDPOINT
    if cleaned != PINNED_PRODUCTION_ENDPOINT:
        raise GateConfigError(
            "Untrusted gate-endpoint rejected: endpoint pinning allows only "
            f"{PINNED_PRODUCTION_ENDPOINT}"
        )
    return cleaned


def validate_api_key_format(api_key: str) -> str:
    cleaned = (api_key or "").strip()
    if not API_KEY_RE.fullmatch(cleaned):
        raise GateConfigError("Invalid Release Gate API key format (expected lrg_live_<id>.<secret>).")
    return cleaned


def validate_bool_input(raw: str, name: str) -> bool:
    val = (raw or "").strip().lower()
    if val == "true":
        return True
    if val == "false":
        return False
    raise GateConfigError(f"Invalid {name}: expected 'true' or 'false'.")


def validate_error_mode(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val in ("open", "closed"):
        return val
    raise GateConfigError("Invalid gate-error-mode: expected 'open' or 'closed'.")


def validate_timeout_sec(raw: str) -> int:
    val = (raw or "").strip()
    if not val.isdigit():
        raise GateConfigError("Invalid gate-timeout-sec: expected integer 1..30.")
    sec = int(val)
    if not 1 <= sec <= 30:
        raise GateConfigError("Invalid gate-timeout-sec: expected integer 1..30.")
    return sec


def sanitize_commit_sha(raw_sha: str | None) -> str | None:
    if not raw_sha:
        return None
    candidate = raw_sha.strip().lower()[:12]
    if COMMIT_RE.fullmatch(candidate):
        return candidate
    return None


def normalize_error_codes(
    raw_rule_ids: Collection[str],
    allowed_codes: Collection[str] = DEFAULT_ALLOWED_RULE_CODES,
) -> list[str]:
    """Map raw validator rule IDs strictly onto the approved zero-PII catalog."""
    allowed_set = set(allowed_codes)
    mapped: set[str] = set()
    for raw in raw_rule_ids:
        if not isinstance(raw, str):
            mapped.add("SCHEMATRON-UNMAPPED")
            continue
        code = raw.strip().upper()
        if code in _LOCAL_RULE_ALIASES:
            code = _LOCAL_RULE_ALIASES[code]
        if (
            len(code) <= MAX_STRING_LENGTH
            and code.isascii()
            and CODE_RE.fullmatch(code) is not None
            and code in allowed_set
            and not VAT_RE.search(code)
            and not IBAN_RE.search(code)
        ):
            mapped.add(code)
        elif code.startswith(("XML-", "XSD-")) and "XSD-INVALID" in allowed_set:
            mapped.add("XSD-INVALID")
        else:
            mapped.add("SCHEMATRON-UNMAPPED")
    if len(mapped) > MAX_ERROR_CODES:
        raise GatePayloadError("Too many unique error codes (max 64).")
    return sorted(mapped)


def _check_safe_string(value: object) -> str:
    if type(value) is not str:
        raise GatePayloadError("PAYLOAD_REJECTED")
    if not 1 <= len(value) <= MAX_STRING_LENGTH:
        raise GatePayloadError("PAYLOAD_REJECTED")
    if not value.isascii():
        raise GatePayloadError("PAYLOAD_REJECTED")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise GatePayloadError("PAYLOAD_REJECTED")
    if any(ch in value for ch in ("@", "/", "\\", ":")):
        raise GatePayloadError("PAYLOAD_REJECTED")
    if VAT_RE.search(value) or IBAN_RE.search(value):
        raise GatePayloadError("PAYLOAD_REJECTED")
    return value


def serialize_and_verify_payload(
    payload: dict[str, Any],
    *,
    allowed_codes: Collection[str] = DEFAULT_ALLOWED_RULE_CODES,
) -> bytes:
    """Self-verify strict <= 16 KiB zero-PII contract before any byte leaves the runner."""
    if type(payload) is not dict or set(payload) != RUN_FIELDS:
        raise GatePayloadError("PAYLOAD_REJECTED")
    if type(payload["schema_version"]) is not int or payload["schema_version"] != 1:
        raise GatePayloadError("PAYLOAD_REJECTED")

    run_id = _check_safe_string(payload["run_id"])
    project_id = _check_safe_string(payload["project_id"])
    if UUID4_RE.fullmatch(run_id) is None or UUID4_RE.fullmatch(project_id) is None:
        raise GatePayloadError("PAYLOAD_REJECTED")

    rule_id = _check_safe_string(payload["rule_version_id"])
    if RULE_ID_RE.fullmatch(rule_id) is None:
        raise GatePayloadError("PAYLOAD_REJECTED")

    commit = payload["commit_sha_short"]
    if commit is not None:
        commit_s = _check_safe_string(commit)
        if COMMIT_RE.fullmatch(commit_s) is None:
            raise GatePayloadError("PAYLOAD_REJECTED")

    lane = _check_safe_string(payload["lane"])
    status = _check_safe_string(payload["status"])
    source = _check_safe_string(payload["source"])
    if lane not in ("main", "pr") or status not in ("pass", "fail", "error") or source != "local_ci":
        raise GatePayloadError("PAYLOAD_REJECTED")

    passed = payload["passed_count"]
    failed = payload["failed_count"]
    if type(passed) is not int or type(failed) is not int:
        raise GatePayloadError("PAYLOAD_REJECTED")
    if not (0 <= passed <= MAX_DOCUMENTS and 0 <= failed <= MAX_DOCUMENTS and passed + failed <= MAX_DOCUMENTS):
        raise GatePayloadError("PAYLOAD_REJECTED")

    codes = payload["error_codes"]
    if type(codes) is not list or len(codes) > MAX_ERROR_CODES:
        raise GatePayloadError("PAYLOAD_REJECTED")
    allowed_set = set(allowed_codes)
    seen: set[str] = set()
    for c in codes:
        cs = _check_safe_string(c)
        if CODE_RE.fullmatch(cs) is None or cs not in allowed_set or cs in seen:
            raise GatePayloadError("PAYLOAD_REJECTED")
        seen.add(cs)

    if status == "pass" and (passed == 0 or failed != 0 or seen):
        raise GatePayloadError("PAYLOAD_REJECTED")
    if status == "fail" and (failed == 0 or not seen):
        raise GatePayloadError("PAYLOAD_REJECTED")
    if status == "error" and (passed != 0 or failed != 0 or seen):
        raise GatePayloadError("PAYLOAD_REJECTED")

    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    if not 1 <= len(raw) <= MAX_BODY_BYTES:
        raise GatePayloadError("PAYLOAD_REJECTED")
    if b"\\" in raw:
        raise GatePayloadError("PAYLOAD_REJECTED")
    raw_text = raw.decode("ascii")
    if VAT_RE.search(raw_text) or IBAN_RE.search(raw_text):
        raise GatePayloadError("PAYLOAD_REJECTED")
    return raw


def extract_status_from_report(
    report: dict[str, Any] | None,
    *,
    project_id: str,
    rule_version_id: str,
    commit_sha: str | None,
    lane: str,
    run_id: str | None = None,
    allowed_codes: Collection[str] = DEFAULT_ALLOWED_RULE_CODES,
) -> tuple[dict[str, Any], int]:
    """Build strictly sanitized Zero-PII Gate payload from local JSON report.

    Drops ALL filenames, XML snippets, invoice messages, IBANs, VAT IDs, and custom metadata.
    Returns `(payload, doc_count)`.
    """
    rid = run_id or str(uuid.uuid4())
    short_sha = sanitize_commit_sha(commit_sha)
    if not isinstance(report, dict):
        return (
            {
                "schema_version": 1,
                "run_id": rid,
                "project_id": project_id,
                "rule_version_id": rule_version_id,
                "commit_sha_short": short_sha,
                "lane": lane,
                "status": "error",
                "passed_count": 0,
                "failed_count": 0,
                "error_codes": [],
                "source": "local_ci",
            },
            0,
        )

    results = report.get("results")
    if not isinstance(results, list):
        results = report.get("files") if isinstance(report.get("files"), list) else []

    passed_count = 0
    failed_count = 0
    raw_error_rule_ids: list[str] = []

    for item in results:
        if not isinstance(item, dict):
            continue
        findings = item.get("findings")
        err_rules_for_file: list[str] = []
        if isinstance(findings, list):
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                sev = str(finding.get("severity", "ERROR")).upper()
                if sev == "ERROR":
                    err_rules_for_file.append(str(finding.get("rule_id", "")))
        item_valid = bool(item.get("valid", len(err_rules_for_file) == 0))
        item_err_cnt = int(item.get("errorCount", len(err_rules_for_file)))
        if item_valid and item_err_cnt == 0 and not err_rules_for_file:
            passed_count += 1
        else:
            failed_count += 1
            if err_rules_for_file:
                raw_error_rule_ids.extend(err_rules_for_file)
            else:
                raw_error_rule_ids.append("SCHEMATRON-UNMAPPED")

    doc_count = passed_count + failed_count
    if doc_count == 0:
        status = "error"
        error_codes: list[str] = []
    elif failed_count > 0:
        status = "fail"
        error_codes = normalize_error_codes(raw_error_rule_ids, allowed_codes=allowed_codes)
        if not error_codes:
            error_codes = ["SCHEMATRON-UNMAPPED"]
    else:
        status = "pass"
        error_codes = []

    payload = {
        "schema_version": 1,
        "run_id": rid,
        "project_id": project_id,
        "rule_version_id": rule_version_id,
        "commit_sha_short": short_sha,
        "lane": lane,
        "status": status,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "error_codes": error_codes,
        "source": "local_ci",
    }
    return payload, doc_count


def _default_https_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_s: float,
) -> tuple[int, bytes]:
    """Lazy-imported stdlib HTTPS transport with redirects HARD-DISABLED."""
    import socket
    import urllib.error
    import urllib.request

    class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req: Any, fp: Any, code: int, msg: str, hdrs: Any, newurl: str) -> Any:
            raise GateTransportError(f"HTTP redirect ({code}) blocked by endpoint pinning.")

    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200))
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise GateTransportError("Gate response exceeded maximum size.")
            return status, data
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        if 300 <= status < 400:
            raise GateTransportError(f"HTTP redirect ({status}) blocked by endpoint pinning.") from exc
        data = exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        return status, data
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise GateTransportError(f"Network error contacting Release Gate: {type(exc).__name__}") from exc


def _parse_json_response(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise GateTransportError("Gate response exceeded size limit.")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise GateTransportError("Invalid JSON response from Release Gate.") from exc
    if not isinstance(obj, dict):
        raise GateTransportError("Unexpected non-object JSON response from Release Gate.")
    return obj


def _send_with_single_retry(
    transport: TransportFn,
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_s: float,
) -> tuple[int, bytes]:
    """Execute request with at most 1 idempotent retry on transient failure within timeout budget."""
    deadline = time.monotonic() + max(1.0, float(timeout_s))
    last_err: Exception | None = None
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0.15:
            break
        try:
            status, data = transport(method, url, headers, body, remaining)
            if status in (502, 503, 504) and attempt == 0 and (deadline - time.monotonic()) > 0.5:
                time.sleep(min(0.25, max(0.0, (deadline - time.monotonic()) / 4.0)))
                continue
            return status, data
        except GateTransportError as exc:
            last_err = exc
            if "redirect" in str(exc).lower():
                raise
            if attempt == 0 and (deadline - time.monotonic()) > 0.5:
                time.sleep(min(0.25, max(0.0, (deadline - time.monotonic()) / 4.0)))
                continue
            raise
    if last_err is not None:
        raise last_err
    raise GateTransportError("Request exceeded gate-timeout-sec budget.")


def _render_free_summary_note() -> str:
    return (
        f"\n[Release Gate]({RELEASE_GATE_LANDING_URL}) · Änderungen seit dem letzten Release "
        "und Monatsprotokolle verfolgen (lokale Prüfung bleibt 100 % kostenfrei & offline).\n"
    )


def _render_fork_summary_note() -> str:
    return "\nRelease Gate · Für diesen externen Pull Request wurde nur lokal geprüft.\n"


def _render_paid_summary(
    *,
    payload: dict[str, Any],
    doc_count: int,
    response: dict[str, Any],
    xrechnung_version: str = "3.0.2",
) -> str:
    is_reg = bool(response.get("is_regression"))
    rule_changed = bool(response.get("rule_changed"))
    b_diff = response.get("baseline_diff") if isinstance(response.get("baseline_diff"), dict) else {}
    new_codes = [str(c) for c in (b_diff.get("new_error_codes") or []) if isinstance(c, str)]
    if is_reg and not new_codes:
        new_codes = [str(c) for c in payload.get("error_codes", []) if isinstance(c, str)]
    resolved_codes = [str(c) for c in (b_diff.get("resolved_error_codes") or []) if isinstance(c, str)]

    rule_label = f"XRechnung {xrechnung_version} · {'geändert' if rule_changed else 'unverändert'}"
    passed = int(payload["passed_count"])
    failed = int(payload["failed_count"])

    if is_reg:
        lines = [
            "",
            "### E-Rechnung Release Gate · Regression erkannt",
            "",
            f"**{doc_count} Exporte geprüft · {passed} bestanden · {failed} fehlgeschlagen**",
            "",
        ]
        if new_codes:
            lines.append(f"+{len(new_codes)} neue Fehlercodes: {', '.join(new_codes)}")
            for code in new_codes:
                lines.append(f"- {code}")
            lines.append("")
        lines.extend(
            [
                f"Regelstand: {rule_label}",
                "Freigabeempfehlung: blockieren",
                "",
                f"[Projektverlauf und Monatsprotokoll öffnen]({RELEASE_GATE_PORTAL_URL})",
                "",
            ]
        )
        return "\n".join(lines)

    if payload["status"] == "pass":
        lines = [
            "",
            "### E-Rechnung Release Gate · Bestanden",
            "",
            f"**{doc_count} Exporte geprüft · {passed} bestanden**",
            "",
            "Keine neuen Validierungsfehler.",
        ]
        if resolved_codes:
            lines.append(f"{len(resolved_codes)} bisherige Fehlercodes behoben: {', '.join(resolved_codes)}")
        lines.extend(
            [
                "",
                f"Regelstand: XRechnung {xrechnung_version}",
                "Freigabeempfehlung: freigeben",
                "",
            ]
        )
        return "\n".join(lines)

    lines = [
        "",
        "### E-Rechnung Release Gate · Prüfung gemeldet",
        "",
        f"**{doc_count} Exporte geprüft · {passed} bestanden · {failed} fehlgeschlagen**",
        f"Regelstand: {rule_label}",
        f"Freigabeempfehlung: {'blockieren' if failed > 0 else 'prüfen'}",
        "",
        f"[Projektverlauf und Monatsprotokoll öffnen]({RELEASE_GATE_PORTAL_URL})",
        "",
    ]
    return "\n".join(lines)


def _write_github_output(outputs: dict[str, str], env: dict[str, str]) -> None:
    out_path = env.get("GITHUB_OUTPUT", "").strip()
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as fh:
        for k, v in outputs.items():
            fh.write(f"{k}={v}\n")


def _append_step_summary(markdown: str, env: dict[str, str]) -> None:
    sum_path = env.get("GITHUB_STEP_SUMMARY", "").strip()
    if not sum_path or not markdown:
        return
    with Path(sum_path).open("a", encoding="utf-8") as fh:
        fh.write(markdown)


def _load_github_event(env: dict[str, str]) -> dict[str, Any] | None:
    ev_path = env.get("GITHUB_EVENT_PATH", "").strip()
    if not ev_path:
        return None
    p = Path(ev_path)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _load_report(report_path: str) -> dict[str, Any] | None:
    rp = (report_path or "").strip()
    if not rp:
        return None
    p = Path(rp)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def run_release_gate(
    *,
    api_key: str,
    project_id: str,
    endpoint: str,
    fail_on_regression_raw: str,
    gate_timeout_sec_raw: str,
    gate_error_mode_raw: str,
    report_path: str,
    local_exit_code: int = 0,
    rule_version_id: str = "",
    env: dict[str, str] | None = None,
    transport: TransportFn | None = None,
) -> dict[str, Any]:
    """Execute Release Gate step with Free/Paid isolation, Fork-PR guard, and strict Zero-PII."""
    proc_env = os.environ if env is None else env
    outputs = {
        "gate_reported": "false",
        "gate_regression": "false",
        "gate_run_id": "",
        "gate_rule_changed": "false",
        "gate_new_error_codes": "",
    }

    cleaned_key = (api_key or "").strip()

    # 1. FREE MODE — Guaranteed ZERO network calls!
    if not cleaned_key:
        _append_step_summary(_render_free_summary_note(), proc_env)
        _write_github_output(outputs, proc_env)
        exit_code = determine_exit_code(
            local_exit_code=local_exit_code,
            gate_configured=False,
            reporting_state="skipped",
            is_regression=False,
            fail_on_regression=False,
            gate_error_mode="open",
        )
        return {
            "mode": "free",
            "reporting_state": "skipped",
            "exit_code": exit_code,
            "outputs": outputs,
        }

    # Immediately mask API key in GitHub Actions logs (newline/workflow-command injection safe)
    for _ln in cleaned_key.splitlines():
        if _ln.strip():
            _esc = _ln.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::add-mask::{_esc}")

    # 2. FORK-PR PROTECTION — Fork PRs stay strictly local-only (0 network calls)
    event_name = proc_env.get("GITHUB_EVENT_NAME", "push").strip() or "push"
    event_data = _load_github_event(proc_env) if event_name in ("pull_request", "pull_request_target") else None
    if not allow_gate_upload(event_name, event_data):
        _append_step_summary(_render_fork_summary_note(), proc_env)
        _write_github_output(outputs, proc_env)
        exit_code = determine_exit_code(
            local_exit_code=local_exit_code,
            gate_configured=False,
            reporting_state="fork_skipped",
            is_regression=False,
            fail_on_regression=False,
            gate_error_mode="open",
        )
        return {
            "mode": "fork_skipped",
            "reporting_state": "fork_skipped",
            "exit_code": exit_code,
            "outputs": outputs,
        }

    # 3. STRICT INPUT & ENDPOINT PINNING VALIDATION (before any network call!)
    try:
        pinned_runs_url = validate_pinned_endpoint(endpoint)
        validated_key = validate_api_key_format(cleaned_key)
        fail_on_regression = validate_bool_input(fail_on_regression_raw, "fail-on-regression")
        timeout_sec = validate_timeout_sec(gate_timeout_sec_raw)
        error_mode = validate_error_mode(gate_error_mode_raw)

        cleaned_project = (project_id or "").strip()
        if cleaned_project and UUID4_RE.fullmatch(cleaned_project) is None:
            raise GateConfigError("Invalid gate-project: expected lowercase UUIDv4.")

        cleaned_rule_id = (rule_version_id or "").strip()
        if cleaned_rule_id and RULE_ID_RE.fullmatch(cleaned_rule_id) is None:
            raise GateConfigError("Invalid gate-rule-version: expected rv_<digits>.")
    except GateConfigError as exc:
        print(f"::error::Release Gate configuration error: {exc}")
        _write_github_output(outputs, proc_env)
        exit_code = determine_exit_code(
            local_exit_code=local_exit_code,
            gate_configured=True,
            reporting_state="configuration_error",
            is_regression=False,
            fail_on_regression=True,
            gate_error_mode="closed",
        )
        return {
            "mode": "paid",
            "reporting_state": "configuration_error",
            "error": str(exc),
            "exit_code": exit_code,
            "outputs": outputs,
        }

    tx_fn: TransportFn = transport if transport is not None else _default_https_transport
    auth_headers_get = {
        "Authorization": f"Bearer {validated_key}",
        "Accept": "application/json",
        "User-Agent": "liebreich-xrechnung-en16931-action/1.2.0",
    }

    # 4. OPTIONAL POLICY DISCOVERY (auto-resolve project_id and/or active rule_version_id)
    effective_project = cleaned_project
    effective_rule_id = cleaned_rule_id or DEFAULT_RULE_VERSION_ID
    xrechnung_version = "3.0.2"
    if not effective_project or not cleaned_rule_id:
        try:
            p_status, p_raw = _send_with_single_retry(
                tx_fn,
                method="GET",
                url=PINNED_POLICY_ENDPOINT,
                headers=auth_headers_get,
                body=None,
                timeout_s=float(timeout_sec),
            )
            if p_status == 200:
                p_obj = _parse_json_response(p_raw)
                pol_proj = p_obj.get("project_id")
                pol_rule = p_obj.get("rule") if isinstance(p_obj.get("rule"), dict) else {}
                if not effective_project and isinstance(pol_proj, str) and UUID4_RE.fullmatch(pol_proj):
                    effective_project = pol_proj
                if not cleaned_rule_id and isinstance(pol_rule.get("id"), str) and RULE_ID_RE.fullmatch(pol_rule["id"]):
                    effective_rule_id = pol_rule["id"]
                if isinstance(pol_rule.get("xrechnung_version"), str) and pol_rule["xrechnung_version"]:
                    xrechnung_version = pol_rule["xrechnung_version"]
            elif p_status in (401, 403):
                print(f"::error::Release Gate authentication/authorization failed (HTTP {p_status}).")
                _write_github_output(outputs, proc_env)
                return {
                    "mode": "paid",
                    "reporting_state": "configuration_error",
                    "http_status": p_status,
                    "exit_code": determine_exit_code(
                        local_exit_code=local_exit_code,
                        gate_configured=True,
                        reporting_state="configuration_error",
                        is_regression=False,
                        fail_on_regression=fail_on_regression,
                        gate_error_mode=error_mode,
                    ),
                    "outputs": outputs,
                }
            elif p_status == 429 or p_status >= 500:
                print(f"::warning::Release Gate policy temporarily unavailable (HTTP {p_status}).")
                _write_github_output(outputs, proc_env)
                return {
                    "mode": "paid",
                    "reporting_state": "temporary_failure",
                    "http_status": p_status,
                    "exit_code": determine_exit_code(
                        local_exit_code=local_exit_code,
                        gate_configured=True,
                        reporting_state="temporary_failure",
                        is_regression=False,
                        fail_on_regression=fail_on_regression,
                        gate_error_mode=error_mode,
                    ),
                    "outputs": outputs,
                }
            else:
                print(f"::error::Release Gate policy rejected request (HTTP {p_status}).")
                _write_github_output(outputs, proc_env)
                return {
                    "mode": "paid",
                    "reporting_state": "configuration_error",
                    "http_status": p_status,
                    "exit_code": determine_exit_code(
                        local_exit_code=local_exit_code,
                        gate_configured=True,
                        reporting_state="configuration_error",
                        is_regression=False,
                        fail_on_regression=fail_on_regression,
                        gate_error_mode=error_mode,
                    ),
                    "outputs": outputs,
                }
        except GateTransportError as exc:
            print(f"::warning::Release Gate policy unreachable: {exc}")
            _write_github_output(outputs, proc_env)
            return {
                "mode": "paid",
                "reporting_state": "temporary_failure",
                "error": str(exc),
                "exit_code": determine_exit_code(
                    local_exit_code=local_exit_code,
                    gate_configured=True,
                    reporting_state="temporary_failure",
                    is_regression=False,
                    fail_on_regression=fail_on_regression,
                    gate_error_mode=error_mode,
                ),
                "outputs": outputs,
            }

    if not effective_project or UUID4_RE.fullmatch(effective_project) is None:
        print("::error::Release Gate configuration error: gate-project UUIDv4 missing and could not be resolved.")
        _write_github_output(outputs, proc_env)
        return {
            "mode": "paid",
            "reporting_state": "configuration_error",
            "exit_code": determine_exit_code(
                local_exit_code=local_exit_code,
                gate_configured=True,
                reporting_state="configuration_error",
                is_regression=False,
                fail_on_regression=fail_on_regression,
                gate_error_mode=error_mode,
            ),
            "outputs": outputs,
        }

    # 5. STRICT ZERO-PII PAYLOAD EXTRACTION & SELF-VALIDATION
    lane = "pr" if event_name == "pull_request" else "main"
    report_obj = _load_report(report_path)
    try:
        payload, doc_count = extract_status_from_report(
            report_obj,
            project_id=effective_project,
            rule_version_id=effective_rule_id,
            commit_sha=proc_env.get("GITHUB_SHA"),
            lane=lane,
        )
        raw_body = serialize_and_verify_payload(payload)
    except GatePayloadError as exc:
        print(f"::error::Release Gate outbound payload rejected locally: {exc}")
        _write_github_output(outputs, proc_env)
        return {
            "mode": "paid",
            "reporting_state": "configuration_error",
            "error": str(exc),
            "exit_code": determine_exit_code(
                local_exit_code=local_exit_code,
                gate_configured=True,
                reporting_state="configuration_error",
                is_regression=False,
                fail_on_regression=fail_on_regression,
                gate_error_mode=error_mode,
            ),
            "outputs": outputs,
        }

    # 6. HTTPS POST TO PINNED ENDPOINT (1 idempotent retry with identical run_id & body)
    post_headers = {
        "Authorization": f"Bearer {validated_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "liebreich-xrechnung-en16931-action/1.2.0",
    }
    try:
        http_status, resp_bytes = _send_with_single_retry(
            tx_fn,
            method="POST",
            url=pinned_runs_url,
            headers=post_headers,
            body=raw_body,
            timeout_s=float(timeout_sec),
        )
    except GateTransportError as exc:
        print(f"::warning::Release Gate reporting failed temporarily: {exc}")
        _write_github_output(outputs, proc_env)
        return {
            "mode": "paid",
            "reporting_state": "temporary_failure",
            "error": str(exc),
            "payload": payload,
            "exit_code": determine_exit_code(
                local_exit_code=local_exit_code,
                gate_configured=True,
                reporting_state="temporary_failure",
                is_regression=False,
                fail_on_regression=fail_on_regression,
                gate_error_mode=error_mode,
            ),
            "outputs": outputs,
        }

    if http_status in (401, 403, 409, 422):
        print(f"::error::Release Gate rejected run (HTTP {http_status}).")
        _write_github_output(outputs, proc_env)
        return {
            "mode": "paid",
            "reporting_state": "configuration_error",
            "http_status": http_status,
            "payload": payload,
            "exit_code": determine_exit_code(
                local_exit_code=local_exit_code,
                gate_configured=True,
                reporting_state="configuration_error",
                is_regression=False,
                fail_on_regression=fail_on_regression,
                gate_error_mode=error_mode,
            ),
            "outputs": outputs,
        }

    if http_status not in (200, 201):
        print(f"::warning::Release Gate temporarily unavailable (HTTP {http_status}).")
        _write_github_output(outputs, proc_env)
        return {
            "mode": "paid",
            "reporting_state": "temporary_failure",
            "http_status": http_status,
            "payload": payload,
            "exit_code": determine_exit_code(
                local_exit_code=local_exit_code,
                gate_configured=True,
                reporting_state="temporary_failure",
                is_regression=False,
                fail_on_regression=fail_on_regression,
                gate_error_mode=error_mode,
            ),
            "outputs": outputs,
        }

    try:
        resp_obj = _parse_json_response(resp_bytes)
    except GateTransportError as exc:
        print(f"::warning::Release Gate returned unreadable response: {exc}")
        _write_github_output(outputs, proc_env)
        return {
            "mode": "paid",
            "reporting_state": "temporary_failure",
            "http_status": http_status,
            "error": str(exc),
            "exit_code": determine_exit_code(
                local_exit_code=local_exit_code,
                gate_configured=True,
                reporting_state="temporary_failure",
                is_regression=False,
                fail_on_regression=fail_on_regression,
                gate_error_mode=error_mode,
            ),
            "outputs": outputs,
        }

    is_regression = bool(resp_obj.get("is_regression", False))
    rule_changed = bool(resp_obj.get("rule_changed", False))
    accepted_run_id = str(resp_obj.get("run_id") or payload["run_id"])
    b_diff = resp_obj.get("baseline_diff") if isinstance(resp_obj.get("baseline_diff"), dict) else {}
    new_codes = [str(c) for c in (b_diff.get("new_error_codes") or []) if isinstance(c, str)]
    if is_regression and not new_codes:
        new_codes = [str(c) for c in payload.get("error_codes", []) if isinstance(c, str)]

    outputs["gate_reported"] = "true"
    outputs["gate_regression"] = "true" if is_regression else "false"
    outputs["gate_run_id"] = accepted_run_id
    outputs["gate_rule_changed"] = "true" if rule_changed else "false"
    outputs["gate_new_error_codes"] = ",".join(new_codes)

    _append_step_summary(
        _render_paid_summary(
            payload=payload,
            doc_count=doc_count,
            response=resp_obj,
            xrechnung_version=xrechnung_version,
        ),
        proc_env,
    )
    _write_github_output(outputs, proc_env)

    if is_regression:
        codes_text = ", ".join(new_codes) if new_codes else ", ".join(payload["error_codes"])
        print(f"::error::Release Gate regression detected (+{len(new_codes) or len(payload['error_codes'])} neue Fehlercodes: {codes_text})")
    else:
        print(f"Release Gate accepted run_id={accepted_run_id} status={payload['status']} regression=false")

    exit_code = determine_exit_code(
        local_exit_code=local_exit_code,
        gate_configured=True,
        reporting_state="accepted",
        is_regression=is_regression,
        fail_on_regression=fail_on_regression,
        gate_error_mode=error_mode,
    )
    return {
        "mode": "paid",
        "reporting_state": "accepted",
        "http_status": http_status,
        "payload": payload,
        "response": resp_obj,
        "doc_count": doc_count,
        "exit_code": exit_code,
        "outputs": outputs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Optional Zero-PII Release Gate Reporter")
    default_key = os.environ.get("INPUT_RELEASE_GATE_API_KEY", "").strip() or os.environ.get("INPUT_GATE_API_KEY", "").strip()
    parser.add_argument("--api-key", default=default_key)
    parser.add_argument("--gate-project", default=os.environ.get("INPUT_GATE_PROJECT", ""))
    parser.add_argument("--gate-endpoint", default=os.environ.get("INPUT_GATE_ENDPOINT", PINNED_PRODUCTION_ENDPOINT))
    parser.add_argument("--fail-on-regression", default=os.environ.get("INPUT_FAIL_ON_REGRESSION", "true"))
    parser.add_argument("--gate-timeout-sec", default=os.environ.get("INPUT_GATE_TIMEOUT_SEC", "10"))
    parser.add_argument("--gate-error-mode", default=os.environ.get("INPUT_GATE_ERROR_MODE", "open"))
    parser.add_argument("--gate-rule-version", default=os.environ.get("INPUT_GATE_RULE_VERSION", ""))
    parser.add_argument("--report-path", default=os.environ.get("INPUT_REPORT_PATH", "xrechnung-en16931-report.json"))
    parser.add_argument("--local-outcome", default=os.environ.get("INPUT_LOCAL_OUTCOME", "success"))
    args = parser.parse_args(argv)

    local_exit_code = 0 if str(args.local_outcome).strip().lower() == "success" else 1
    result = run_release_gate(
        api_key=args.api_key,
        project_id=args.gate_project,
        endpoint=args.gate_endpoint,
        fail_on_regression_raw=args.fail_on_regression,
        gate_timeout_sec_raw=args.gate_timeout_sec,
        gate_error_mode_raw=args.gate_error_mode,
        report_path=args.report_path,
        local_exit_code=local_exit_code,
        rule_version_id=args.gate_rule_version,
    )
    return int(result["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
