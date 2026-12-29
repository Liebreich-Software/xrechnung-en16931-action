#!/usr/bin/env python3
"""Post or update a sticky Pull Request Compliance Badge comment (Zero-Dep stdlib)."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

STICKY_MARKER = "<!-- liebreich-xrechnung-en16931-gate -->"
VALIDATOR_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/"
KOSIT_REPORT_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#kosit-bridge-title"
KOSIT_SAMPLE_URL = "https://liebreichsoftware.com/beispiele/kosit-pruefbericht-muster.html?src=gh-action"
DIAGNOSE_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#diagnose-ohne-rechnung"
RULE_DOCS_URL = "https://liebreichsoftware.com/tools/de/xrechnung-fehler/?src=gh-action"
FIX_PACK_URL = "https://liebreichsoftware.com/de/e-rechnung-48h-fix/?src=gh-action"
ACTION_URL = "https://github.com/Liebreich-Software/xrechnung-en16931-action"

try:
    from validate_xrechnung import resolve_rule_doc_url  # type: ignore
except ImportError:
    def resolve_rule_doc_url(rule_id: str, context: str = "") -> str:
        return RULE_DOCS_URL


def _esc_md(text: Any, max_len: int = 120) -> str:
    s = str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    s = " ".join(s.split())
    return s[:max_len] + ("…" if len(s) > max_len else "")


def render_pr_comment(report: dict[str, Any]) -> str:
    """Build deterministic Markdown PR comment with compliance badge & error table."""
    valid = bool(report.get("valid", False))
    files_checked = int(report.get("filesChecked", len(report.get("files") or [])))
    errors = int(report.get("errorCount", 0))
    warnings = int(report.get("warningCount", 0))
    profile = _esc_md(report.get("profile") or "auto", 40)

    if valid:
        badge_url = "https://img.shields.io/badge/EN_16931_%2F_XRechnung_3.0.2-PASS-16a34a?style=flat-square"
        status_line = f"**PASS** — `{files_checked}` invoice file(s) passed zero-egress EN 16931 / XRechnung 3.0.2 validation (`0` errors, `{warnings}` warnings)."
    else:
        badge_url = f"https://img.shields.io/badge/EN_16931_%2F_XRechnung_3.0.2-FAIL_({errors}_errors)-dc2626?style=flat-square"
        status_line = f"**FAIL** — `{errors}` error(s) and `{warnings}` warning(s) across `{files_checked}` invoice file(s) (`profile={profile}`)."

    lines: list[str] = [
        STICKY_MARKER,
        f"### [![XRechnung EN 16931 Gate]({badge_url})]({ACTION_URL})",
        "",
        status_line,
        "",
        "> **100% Zero-Egress (GDPR / GoBD-safe):** Validated locally inside your GitHub Actions runner — 0 bytes of invoice data left CI.",
        "",
    ]

    all_rows: list[tuple[str, str, str, str, str, str]] = []
    for fobj in report.get("files") or report.get("results") or []:
        fname = _esc_md(fobj.get("file", "invoice"), 60)
        for fd in fobj.get("findings") or []:
            sev = _esc_md(fd.get("severity", "ERROR"), 12)
            rid = _esc_md(fd.get("rule_id", "RULE"), 32)
            bt = _esc_md(fd.get("bt", "—"), 24)
            msg = _esc_md(fd.get("message") or fd.get("title") or "", 110)
            doc_url = str(fd.get("doc_url") or resolve_rule_doc_url(rid, f"{bt} {msg}"))
            all_rows.append((fname, sev, rid, bt, msg, doc_url))

    if all_rows:
        lines.extend([
            "| File | Severity | Rule | BT | Finding |",
            "|---|---|---|---|---|",
        ])
        for fname, sev, rid, bt, msg, doc_url in all_rows[:25]:
            icon = "🔴" if sev == "ERROR" else "🟡"
            lines.append(f"| `{fname}` | {icon} {sev} | [`{rid}`]({doc_url}) | `{bt}` | {msg} |")
        if len(all_rows) > 25:
            lines.append(f"\n*Showing first 25 of {len(all_rows)} findings. Full list in SARIF / JSON artifact.*")
        lines.append("")

    if not valid:
        first_err_code = next((rid for _fn, sev, rid, _bt, _msg, _u in all_rows if sev == "ERROR" and rid and rid != "RULE"), "")
        if first_err_code:
            from urllib.parse import quote
            diag_url = f"{VALIDATOR_URL}?code={quote(first_err_code, safe='')}&src=gh-action#diagnose-ohne-rechnung"
        else:
            diag_url = DIAGNOSE_URL
        lines.extend([
            "**Ready for the `01.01.2027` German B2B E-Rechnung Mandate?**",
            f"- Free zero-storage KoSIT v1.6.3 Browser Auto-Fix (German Server-RAM · up to 6 MB PDF / 2 MB XML) & KoSIT Report (€19 final, § 19 UStG): [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/]({KOSIT_REPORT_URL}) · [Sample signed report]({KOSIT_SAMPLE_URL}) · [23 Error Guides]({RULE_DOCS_URL})",
            f"- Hit a single error and cannot upload the invoice? [19 € Single-Error Diagnosis without invoice upload (§ 19 UStG final price)]({diag_url})",
            f"- Local offline CLI (zero-egress): `npx -y liebreich-mcp-compliance xrechnung-local <invoice.xml|pdf>`",
            f"- Need a rejected ERP export fixed in 48h? [48h Fix Pack — up to 5 anonymized sample files, CI-Check & 30-day regression check, €390 final price (§ 19 UStG, Stripe or B2B invoice)]({FIX_PACK_URL})",
            "",
        ])
    else:
        lines.extend([
            f"<sub>Validated by [Liebreich XRechnung & EN 16931 Action]({ACTION_URL}) · [Free Web Validator]({VALIDATOR_URL}) · [Rule Reference]({RULE_DOCS_URL})</sub>",
        ])

    return "\n".join(lines).strip() + "\n"


def extract_pr_number(event_path: str) -> int | None:
    if not event_path or not Path(event_path).is_file():
        return None
    try:
        ev = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except Exception:
        return None
    pr = ev.get("pull_request")
    if isinstance(pr, dict) and isinstance(pr.get("number"), int):
        return pr["number"]
    issue = ev.get("issue")
    if isinstance(issue, dict) and isinstance(issue.get("number"), int) and issue.get("pull_request"):
        return issue["number"]
    return None


def upsert_pr_comment(
    *,
    repo: str,
    pr_number: int,
    token: str,
    body: str,
    api_base: str = "https://api.github.com",
) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "liebreich-xrechnung-en16931-action/1.1.0",
        "Content-Type": "application/json",
    }
    base = api_base.rstrip("/")
    list_url = f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    req = urllib.request.Request(list_url, headers=headers)
    existing_id: int | None = None
    with urllib.request.urlopen(req, timeout=20) as resp:
        comments = json.loads(resp.read().decode("utf-8"))
        for c in comments:
            if isinstance(c, dict) and STICKY_MARKER in str(c.get("body") or ""):
                existing_id = int(c["id"])
                break

    payload = json.dumps({"body": body}).encode("utf-8")
    if existing_id is not None:
        url = f"{base}/repos/{repo}/issues/comments/{existing_id}"
        method = "PATCH"
    else:
        url = f"{base}/repos/{repo}/issues/{pr_number}/comments"
        method = "POST"

    req2 = urllib.request.Request(url, method=method, data=payload, headers=headers)
    with urllib.request.urlopen(req2, timeout=20) as resp2:
        out = json.loads(resp2.read().decode("utf-8"))
        return {"action": "updated" if existing_id else "created", "id": out.get("id"), "url": out.get("html_url")}


def main() -> int:
    if os.environ.get("INPUT_COMMENT_ON_PR", "false").strip().lower() != "true":
        return 0
    report_path = os.environ.get("INPUT_REPORT_PATH") or "xrechnung-en16931-report.json"
    if not Path(report_path).is_file():
        print(f"PR comment skipped: report file not found at {report_path}")
        return 0
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = os.environ.get("INPUT_GITHUB_TOKEN", "").strip() or os.environ.get("GITHUB_TOKEN", "").strip()
    pr_num = extract_pr_number(os.environ.get("GITHUB_EVENT_PATH", ""))
    if not repo or not token or not pr_num:
        print("PR comment skipped: not a pull_request event or missing GITHUB_TOKEN.")
        return 0

    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    body = render_pr_comment(report)
    try:
        res = upsert_pr_comment(
            repo=repo,
            pr_number=pr_num,
            token=token,
            body=body,
            api_base=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
        )
        print(f"Sticky PR compliance badge comment {res['action']} on PR #{pr_num}: {res.get('url')}")
    except urllib.error.HTTPError as exc:
        # Fail-open on fork PRs lacking pull-requests: write permission
        print(f"::warning::Could not post PR compliance badge comment (HTTP {exc.code}; add 'pull-requests: write' permission if desired).")
    except Exception as exc:
        print(f"::warning::Could not post PR compliance badge comment: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
