# XRechnung & EN 16931 E-Invoice Validator (GitHub Action)

[![XRechnung 3.0.2 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=xrechnung&lang=de)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
[![EU CRA Art. 14 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=cra)](https://liebreichsoftware.com/tools/cra-sbom-check/)

Zero-egress CI/CD validation gate for **XRechnung 3.0** (`3.0.2`, UBL 2.1 & UN/CEFACT CII), **ZUGFeRD 2.3 / Factur-X PDFs**, and **EU EN 16931** electronic invoices — built for the German **E-Rechnung 2027** mandate (`01.01.2027`) with **KoSIT** v1.6.3 validation & fix guides.

*DE:* **XRechnung 3.0**, **ZUGFeRD 2.3**, **EN 16931** & **E-Rechnung 2027** GitHub Action (`0 Byte` Upload, lokale Prüfung auf dem CI-Runner, exakte **0-Cent**-Toleranz für `BR-CO-10`–`17`, `BR-S-08`/`BR-S-09`, optionaler Online-**KoSIT**-Prüfbericht).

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

## XRechnung abgelehnt? Executed `BR-CO-10` Proof & Single-Error Diagnosis (`01.01.2027`)

This GitHub Action runs **100% locally offline** on your runner (pure Python pre-check, `0` bytes egress). Real KoSIT v1.6.3 negative-control check:
- `cases/06_br_co_10/invalid.xml` (`BT-131 = 199.99` vs `BT-106 = 200.00`) → **`HTTP 406 REJECTED` (`BR-CO-10`)**
- `cases/06_br_co_10/valid.xml` (`BT-131 = 200.00 == BT-106 = 200.00`) → **`HTTP 200 ACCEPTED` (`0` errors, `0` warnings)**

- **Kein Upload der Originalrechnung nötig:** [19 € Einzelfehler-Diagnose (`BR-CO-10` vorausgefüllt · Endpreis nach § 19 UStG)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?code=BR-CO-10&src=oss-br-co-10#diagnose-ohne-rechnung)

- **Free Zero-Storage KoSIT v1.6.3 Browser Auto-Fix (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · `0` disk storage · `26` canonical EN 16931 Auto-Fix rules):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action)
- **`19 €` Einzelfehler-Diagnose ohne Rechnungs-Upload** *(Endpreis gemäß § 19 UStG, keine USt.-Ausweisung — submit only the error code/snippet, `0` customer invoice uploaded)*: [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#diagnose-ohne-rechnung)
- **`19 €` signierter KoSIT-Prüfbericht** *(3 Prüfläufe, HTML/PDF + rohes KoSIT-XML + Ed25519-Siegel, RAM-only · wird bei `REJECTED` binnen 14 Tagen auf das 390-€-Fixpaket angerechnet · Endpreis gemäß § 19 UStG)*: [Direkt bestellen (`#b2b-audit-order-form`)](https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=kosit-pruefbericht-19&src=gh-action#b2b-audit-order-form)
- **`390 €` 48h-Fixpaket** *(bis zu 5 anonymisierte Musterdateien, CI-Check, 30 Tage Regression-Check, Stripe oder B2B-Rechnung · Endpreis gemäß § 19 UStG)*: [Direkt bestellen (`#b2b-audit-order-form`)](https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=erechnung-fix-390&src=gh-action#b2b-audit-order-form) · [Übersicht](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) · [EN Overview](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/?src=gh-action)
- **`23` German Error-Fix Guides (`BR-DE-*`, `BR-CO-*`, `PEPPOL-*`):** [liebreichsoftware.com/tools/de/xrechnung-fehler/](https://liebreichsoftware.com/tools/de/xrechnung-fehler/?src=gh-action)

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

- **Free Online Web Validator (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · 0 disk storage):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
- **19 € Technical Single-Error Diagnosis (0 invoice upload · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)
- **100% Browser-Local Offline Pre-Check (0 bytes uploaded):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/)
- **23 German Error-Fix Guides & 26 EN 16931 Auto-Fix Rules (`BR-DE-*`, `BR-CO-*`, `PEPPOL-*`):** [liebreichsoftware.com/tools/de/xrechnung-fehler/](https://liebreichsoftware.com/tools/de/xrechnung-fehler/)

---

## Local Zero-Egress Pre-Check Rules (EN 16931 + XRechnung 3.0.2)

*This Action performs fast zero-egress local pre-checks in pure Python (no JVM). For full **Open-Source KoSIT v1.6.3 Validator** Schematron verification (up to 6 MB ZUGFeRD PDF / 2 MB XML, German Server-RAM, 0 disk storage), use our online validator below.*

| Rule / Category | Business Term | What It Catches |
|---|---|---|
| `XML-XXE-GUARD` | Security | Blocks `<!DOCTYPE>` / `<!ENTITY>` XXE injection payloads |
| `BR-DE-15` / `BR-DE-15-CHECKSUM` | `BT-10` | Missing BuyerReference or invalid Leitweg-ID Mod-97 check digit |
| `BR-DE-1` / `BR-DE-2` | `BT-31`, `BT-41..43` | Missing seller payment instructions or seller contact name/phone/email |
| `BR-DE-17` / `BR-DE-21` | `BT-3`, `BT-24` | Unsupported XRechnung 3.0.2 invoice type code or CustomizationID |
| `BR-CO-10`–`17`, `BR-S-08`, `BR-S-09` | `BT-106..117` | Exact **0-cent** decimal line sums, BG-23 VAT taxable bases (`sum(BT-131) + BG-21 - BG-20`), tax amounts (`HALF_UP`/`HALF_EVEN`), gross & payable totals |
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
| `release-gate-api-key` | `""` | Optional Liebreich Release Gate API key (`lrg_live_...`); leave empty for **0 network calls** |
| `gate-project` | `""` | Optional Release Gate project UUIDv4 (auto-resolved from key policy if omitted) |
| `gate-endpoint` | `https://liebreichsoftware.com/api/v1/gate/runs` | Pinned HTTPS endpoint (non-pinned URLs are rejected before any request) |
| `fail-on-regression` | `true` | Fail step (`exit 1`) when Release Gate detects new error codes versus the green baseline |
| `gate-error-mode` | `open` | Behavior on transient Release Gate outage (`open` = warn & continue, `closed` = fail `exit 2`) |
| `gate-timeout-sec` | `10` | HTTP timeout in seconds (`1–30`) for Release Gate reporting |

---

## Optional: 60-Second Upgrade to Liebreich E-Rechnung Release Gate (Zero-PII History & Regression Diffs)

Validation always stays **100% local on your runner**. When `release-gate-api-key` is empty (the default), the Action makes **zero network calls**.

When you want baseline regression blocking (`+2 neue Fehlercodes: BR-CO-10, BR-DE-15`), monthly audit logs, and status badges across ERP releases, add one secret (`LIEBREICH_GATE_KEY`) and two lines:

```yaml
      - name: Validate XRechnung 3.0 & Track Release Regressions
        uses: Liebreich-Software/xrechnung-en16931-action@v1
        with:
          files: "invoices/**/*.xml,invoices/**/*.pdf"
          release-gate-api-key: ${{ secrets.LIEBREICH_GATE_KEY }}
          gate-project: ${{ vars.LIEBREICH_GATE_PROJECT }} # optional
          fail-on-regression: "true"
          gate-error-mode: "open" # or "closed" for strict release branches
```

- **Strict Zero-PII Guarantee:** Only a sanitized `<= 16 KiB` ASCII JSON status payload leaves the runner (`commit_sha_short`, `passed_count`, `failed_count`, allowlisted rule codes like `BR-CO-10`). **Zero XMLs, zero IBANs, zero VAT IDs, zero customer filenames** are ever transmitted.
- **Fork-PR Safe & Endpoint-Pinned:** External fork PRs automatically run in local-only Free Mode; redirects and non-pinned endpoints are blocked client-side.
- **Transparent Final Prices (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** Starter **99 €/mo** · Team **199 €/mo** -> [liebreichsoftware.com/de/e-rechnung-release-gate/](https://liebreichsoftware.com/de/e-rechnung-release-gate/?src=gh-action)

---

## KoSIT Validator Report (`19 €`), No-Invoice Diagnosis (`19 €`), 48h Fix (`390 €`) & IDE/Cloud Suite

Need full **Open-Source KoSIT v1.6.3 Validator** proof (German Server-RAM, up to 6 MB ZUGFeRD PDF / 2 MB XML, 0 disk storage) for your tax advisor (Steuerberater), DATEV, or auditor — or fixing a rejected ERP export ahead of `01.01.2027`?
- **19 € Technical Single-Error Diagnosis (No Invoice Upload · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** Submit only the error code/snippet (0 customer data uploaded) for an exact root-cause & XML/ERP fix -> [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)
- **Open-Source KoSIT v1.6.3 Validator Report (`XRechnung 3.0.2` · 3 Runs · RAM-Only · Zero-Storage · Ed25519 Seal):** **19 € final price (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.)** — printable HTML/PDF + raw KoSIT XML (100% credited toward the 390 € 48h fix if `REJECTED`) -> [Online Validator & 19 € KoSIT Report](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#kosit-bridge-title)
- **48h Fixpaket (bis zu 5 anonymisierte Musterdateien, CI-Check, 30 Tage Regression-Check, Stripe oder B2B-Rechnung):** **390 € fixed final price (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.)** -> [DE 48h Fixpaket](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) · [Germany E-Invoicing 2027 48h Fix (EN)](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/)
- **JetBrains Marketplace IDE Plugins (`v2027.1.1` · 5 Live · 100% Offline, Zero Egress — IntelliJ / PhpStorm / WebStorm / Rider / PyCharm):**
  - [XRechnung 3.0 & ZUGFeRD Validator Lite (FREE · #37588)](https://plugins.jetbrains.com/plugin/37588-xrechnung-3-0--zugferd-validator-lite) · [XRechnung 3.0 Pro (#37131)](https://plugins.jetbrains.com/plugin/37131-xrechnung-3-0--zugferd-en-16931-live-validator) · [ZeroLeak Secret & PII Guard (#37129)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard) · [BFSG & WCAG 2.2 AA Live Guard (#37130)](https://plugins.jetbrains.com/plugin/37130-bfsg--wcag-2-2-aa-live-guard) · [NIS2 & DORA Live Guard (#37721)](https://plugins.jetbrains.com/plugin/37721-nis2--dora-live-compliance-guard) · [All IDE Plugins](https://liebreichsoftware.com/apps/#jetbrains-marketplace)
- **Atlassian `Runs on Atlassian` Suite — Connect EOS `31.01.2027` Ready (`19/19` Live Zero-Egress Forge Apps):**
  - [Atlassian Connect EOS (`31.01.2027`) Migration Hub](https://liebreichsoftware.com/atlassian-connect-eos-migration/) · [20% DACH Atlassian Solution Partner Hub (Free 1–10u Sandbox)](https://liebreichsoftware.com/de/partner/atlassian/) · [Zero-Egress Trust Center](https://liebreichsoftware.com/trust/) · [DORA Resilience Copilot](https://liebreichsoftware.com/apps/dora-resilience/)

*Technical EN 16931 validation only — not legal or tax advice.*
