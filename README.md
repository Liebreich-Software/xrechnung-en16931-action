# XRechnung & EN 16931 E-Invoice Validator (GitHub Action)

Zero-egress CI/CD validation gate for **XRechnung 3.0.2** (UBL 2.1 & UN/CEFACT CII), **ZUGFeRD 2.3 / Factur-X PDFs**, and **EU EN 16931** electronic invoices — built for the **`01.01.2027` German B2B E-Rechnung Mandate**.

- **100% Local & Zero-Egress (GDPR / GoBD-safe):** Pure Python 3 standard-library engine — zero JVM startup, zero `pip install`, zero external HTTP calls during validation. No customer invoice data ever leaves your GitHub Actions runner.
- **Sticky PR Compliance Badge (`comment-on-pr: true`):** Automatically posts/updates one clean Pull Request comment with a PASS/FAIL compliance badge, clickable `BR-DE-*`/`BR-CO-*` rule table, and exact remediation tips.
- **Native GitHub DX:** Inline PR `::error` / `::warning` annotations, **SARIF 2.1.0** for GitHub Code Scanning, JSON artifact output, and a Markdown Job Summary.

---

## Quick Start (`.github/workflows/erechnung-check.yml`)

```yaml
name: E-Invoice EN 16931 / XRechnung Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write # only needed if comment-on-pr: true
  security-events: write # only needed for SARIF Code Scanning upload

jobs:
  validate-invoices:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Validate XRechnung 3.0 & ZUGFeRD PDFs
        uses: Liebreich-Software/xrechnung-en16931-action@v1
        with:
          files: "invoices/**/*.xml,invoices/**/*.pdf"
          profile: "auto" # auto | xrechnung-3.0 | en16931
          fail-on-error: "true"
          comment-on-pr: "true"
          sarif-path: "xrechnung-en16931-report.sarif"
          report-path: "xrechnung-en16931-report.json"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: xrechnung-en16931-report.sarif
```

---

## Run Locally Without CI (100% Zero-Egress CLI & Browser Tools)

```bash
# Node.js 18+ (zero dependencies, 100% local offline check)
npx -y liebreich-mcp-compliance xrechnung-local ./invoice.xml
npx -y liebreich-mcp-compliance xrechnung-local ./zugferd-invoice.pdf

# Python 3.9+ (zero dependencies, 100% local offline check)
pip install liebreich
liebreich xrechnung-local ./invoice.xml
```

- **Free Browser Validator (RAM-only, 0 storage):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
- **100% Browser-Local Offline Validator (0 bytes uploaded):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/)
- **German Error Code Reference (`BR-DE-*`, `BR-CO-*`):** [liebreichsoftware.com/tools/de/xrechnung-fehler/](https://liebreichsoftware.com/tools/de/xrechnung-fehler/)

---

## Rules Checked (EN 16931 + XRechnung 3.0.2 KoSIT)

| Rule / Category | Business Term | What It Catches |
|---|---|---|
| `XML-XXE-GUARD` | Security | Blocks `<!DOCTYPE>` / `<!ENTITY>` XXE injection payloads |
| `BR-DE-15` / `BR-DE-15-CHECKSUM` | `BT-10` | Missing BuyerReference or invalid Leitweg-ID Mod-97 check digit |
| `BR-DE-1` / `BR-DE-2` | `BT-31`, `BT-41..43` | Missing seller payment instructions or seller contact name/phone/email |
| `BR-DE-17` / `BR-DE-21` | `BT-3`, `BT-24` | Unsupported XRechnung 3.0.2 invoice type code or CustomizationID |
| `BR-CO-10`, `BR-CO-13`, `BR-CO-15` | `BT-106..115` | Exact decimal line sums, tax exclusive, tax inclusive & payable mismatches |
| `IBAN-MOD97` | `BT-84` | ISO 13616 Mod-97 IBAN checksum errors |
| `ZUGFERD-PDF` | PDF/A-3 | Extracts & validates embedded FlateDecode CII/UBL XML from hybrid PDFs |

---

## Inputs & Outputs

| Input | Default | Description |
|---|---|---|
| `files` | `**/*.xml` | Comma/newline-separated glob patterns (`.xml` and ZUGFeRD/Factur-X `.pdf`) |
| `profile` | `auto` | `auto` (detects XRechnung 3.0 vs EN 16931), `xrechnung-3.0`, or `en16931` |
| `fail-on-error` | `true` | Fail step when any `ERROR` rule triggers |
| `fail-on-warning` | `false` | Also fail step when `WARNING` rules trigger |
| `comment-on-pr` | `false` | Post/update sticky PR comment with compliance badge & rule table |
| `github-token` | `${{ github.token }}` | Token used only when `comment-on-pr: true` |
| `sarif-path` | `xrechnung-en16931-report.sarif` | Output path for SARIF 2.1.0 report |
| `report-path` | `xrechnung-en16931-report.json` | Output path for JSON report |

---

## Rejected E-Invoice Before `01.01.2027`? (Self-Serve 48h Export Fix)

If DATEV, Lexware, sevDesk, Peppol, or public-sector portals reject your ERP export:
- **48h Sample Invoice Diagnosis & Corrected XML + KoSIT Report:** **€390 fixed final price** (final price per § 19 UStG, no VAT charged; 100% credited toward full ERP source-code rescue) -> [Order Self-Serve 48h Fix Pack](https://liebreichsoftware.com/de/fixpaket-48h.html?paket=erechnung-fix-390#rechnungskauf-anfrage)
- **IDE Plugins (IntelliJ / WebStorm / Rider / PhpStorm):** [5 Live JetBrains Marketplace Plugins](https://liebreichsoftware.com/apps/#jetbrains-marketplace) · [19 Live Atlassian Forge Cloud Apps](https://liebreichsoftware.com/apps/)

*Technical EN 16931 validation only — not legal or tax advice.*
