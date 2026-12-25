# XRechnung & EN 16931 E-Invoice Validator (GitHub Action)

Zero-egress CI/CD validation gate for **XRechnung 3.0.2** (UBL 2.1 & UN/CEFACT CII), **ZUGFeRD 2.3 / Factur-X PDFs**, and **EU EN 16931** electronic invoices.

- **100% Local & Zero-Egress (GDPR / GoBD-safe):** Pure Python 3 standard-library engine — zero JVM startup, zero `pip install`, zero external HTTP calls. No customer invoice data ever leaves your GitHub Actions runner.
- **Ready for the `01.01.2027` German B2B E-Rechnung Mandate:** Starting January 1, 2027, German businesses with > 800,000 EUR prior-year revenue must issue structured EN 16931 e-invoices (XRechnung / ZUGFeRD) for domestic B2B transactions. Catch `BR-DE-*` and `BR-CO-*` export bugs in CI before DATEV, Lexware, sevDesk, or public-sector portals reject your invoices.
- **Native GitHub DX:** Inline PR `::error` / `::warning` annotations, **SARIF 2.1.0** output for GitHub Code Scanning, JSON artifact output, and a Markdown Job Summary.

---

## Quick Start (`.github/workflows/erechnung-check.yml`)

```yaml
name: E-Invoice EN 16931 / XRechnung Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  validate-invoices:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Validate XRechnung 3.0 & ZUGFeRD PDFs
        uses: liebreich-software/xrechnung-en16931-action@v1
        with:
          files: "invoices/**/*.xml,invoices/**/*.pdf"
          profile: "auto" # auto | xrechnung-3.0 | en16931
          fail-on-error: "true"
          sarif-path: "xrechnung-en16931-report.sarif"
          report-path: "xrechnung-en16931-report.json"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: xrechnung-en16931-report.sarif
```

---

## Deterministic Rule Coverage

| Rule Group | Business Terms | Checks Executed Offline |
|---|---|---|
| **XML Security & Syntax** | `XML`, `ROOT` | Rejects `<!DOCTYPE>` / `<!ENTITY>` (XXE guard), verifies well-formed UBL 2.1 (`Invoice`/`CreditNote`), UN/CEFACT CII (`CrossIndustryInvoice`), or embedded PDF/A-3 XML stream (`ZUGFeRD` / `Factur-X`) |
| **Core EN 16931 Header** | `BT-1`, `BT-2`, `BT-3`, `BT-5`, `BT-24` | `BR-01`..`BR-05` — CustomizationID, invoice number, valid ISO date, TypeCode, ISO 4217 currency |
| **Seller & Buyer Parties** | `BT-27`, `BT-31`/`32`, `BT-40`, `BT-44`, `BT-55` | `BR-06`, `BR-07`, `BR-09`, `BR-11`, `BR-S-02` — legal names, ISO country codes, VAT / tax registration |
| **XRechnung 3.0 (`BR-DE`)** | `BG-6`, `BG-16`, `BT-10`, `BT-37`/`38`, `BT-41`..`43`, `BT-52`/`53`, `BT-81`, `BT-84` | `BR-DE-1`, `BR-DE-2`..`BR-DE-9`, `BR-DE-15` (**full ISO 7064 Mod 97-10 Leitweg-ID checksum**), `BR-DE-17` (allowed TypeCodes), `BR-DE-21` (3.0 URN), `BR-DE-23-a` (**ISO 13616 Mod-97 IBAN checksum**) |
| **Exact Cent Arithmetic (`BR-CO` / `BR-S`)** | `BT-106`..`BT-117`, `BG-23`, `BG-25` | Exact `Decimal` verification of `BR-12`..`BR-16`, `BR-CO-10` (line sum), `BR-CO-11`/`12` (allowances/charges), `BR-CO-13` (tax-exclusive total), `BR-CO-14` & `BR-S-08`/`09` (VAT breakdown), `BR-CO-15` (gross total), `BR-CO-16` (amount due) |

> **Scope Note:** This fast pre-flight CI gate catches the highest-frequency KoSIT / Peppol / DATEV rejection causes deterministically in milliseconds. Keep official KoSIT Schematron validation as your final regulatory sign-off where legally mandated.

---

## Inputs & Outputs

### Inputs

| Input | Default | Description |
|---|---|---|
| `files` | `**/*.xml` | Comma- or newline-separated glob patterns (`.xml` and ZUGFeRD/Factur-X `.pdf`) |
| `profile` | `auto` | `auto` (detects XRechnung from `BT-24`), `xrechnung-3.0`, or `en16931` |
| `fail-on-error` | `true` | Fail CI step on any `ERROR` finding |
| `fail-on-warning` | `false` | Fail CI step on any `WARNING` finding |
| `sarif-path` | `xrechnung-en16931-report.sarif` | Output path for SARIF 2.1.0 report (empty string disables) |
| `report-path` | `xrechnung-en16931-report.json` | Output path for JSON validation report (empty string disables) |

### Outputs

`valid`, `files-checked`, `error-count`, `warning-count`, `report-path`, `sarif-path`.

---

## Browser Validator & 48h ERP Export Fix Pack (DE / EN)

- **Free Zero-Egress Browser Validator (100% client-side, zero upload):**
  [https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
- **Stuck on a broken ERP / SAP / DATEV / Lexware XML export before `01.01.2027`?**
  **48h XRechnung / ZUGFeRD Export Error Diagnosis & Fix Pack (`erechnung-fix-390`) — 390 € Endpreis gemäß § 19 UStG (€390 final price, VAT-exempt small business under § 19 UStG):** root-cause diagnosis & validated XML correction for 1 anonymized sample invoice in 48 hours (100% credited toward full ERP rescue).
  Order directly via Stripe or B2B invoice: [https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=erechnung-fix-390](https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=erechnung-fix-390)

## License

MIT — Copyright (c) 2026 Liebreich Software.
