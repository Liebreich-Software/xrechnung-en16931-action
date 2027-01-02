# XRechnung & EN 16931 E-Invoice Validator (GitHub Action)

[![XRechnung 3.0.2 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=xrechnung&lang=de)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
[![EU CRA Art. 14 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=cra)](https://liebreichsoftware.com/tools/cra-sbom-check/)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Install%20Action-238636.svg)](https://github.com/marketplace/actions/xrechnung-en-16931-e-invoice-validator)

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

## Verified `BR-CO-10` Negative-Control Parity (KoSIT v1.6.3)

This GitHub Action runs **100% locally offline** on your runner (pure Python pre-check, `0` bytes egress) with verified parity against the Open-Source **KoSIT v1.6.3 Validator**:
- `cases/06_br_co_10/invalid.xml` (`BT-131 = 199.99` vs `BT-106 = 200.00`) → **`HTTP 406 REJECTED` (`BR-CO-10`)**
- `cases/06_br_co_10/valid.xml` (`BT-131 = 200.00 == BT-106 = 200.00`) → **`HTTP 200 ACCEPTED` (`0` errors, `0` warnings)**

---

## Run Locally Without CI (100% Free Zero-Egress CLI & Browser Tools)

```bash
# Node.js 18+ (zero dependencies, 100% local offline check)
npx -y liebreich-mcp-compliance xrechnung-local ./invoice.xml
npx -y liebreich-mcp-compliance xrechnung-local ./zugferd-invoice.pdf

# Python 3.9+ (zero dependencies, 100% local offline check)
pip install liebreich
liebreich xrechnung-local ./invoice.xml
```

- **Free Browser-Local Offline Pre-Check (`0` bytes uploaded):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/?src=gh-action)
- **Free Zero-Storage KoSIT v1.6.3 Browser Auto-Fix (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · `0` disk storage · `26` canonical EN 16931 Auto-Fix rules):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?lang=en&src=gh-action](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?lang=en&src=gh-action)
- **`243` German Error-Fix Guides (`BR-DE-*`, `BR-CO-*`, `PEPPOL-*`):** [liebreichsoftware.com/tools/de/xrechnung-fehler/](https://liebreichsoftware.com/tools/de/xrechnung-fehler/?src=gh-action)

---

## Local Zero-Egress Pre-Check Rules (EN 16931 + XRechnung 3.0.2)

*This Action performs fast zero-egress local pre-checks in pure Python (no JVM). For full Open-Source KoSIT v1.6.3 Schematron verification (German Server-RAM, up to 6 MB ZUGFeRD PDF / 2 MB XML, `0` disk storage), use the free web validator above.*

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

## CI Failed? Optional KoSIT v1.6.3 Proof (`19 €`) & Zero-PII Release Gate

Validation always stays **100% local on your runner** (`0` network calls by default). Only if a CI check fails and you need signed Schematron evidence for DATEV / Steuerberater, a quick single-error fix without uploading customer invoices, or cross-release regression tracking:

- **KoSIT v1.6.3 Validator Report or No-Invoice Single-Error Diagnosis (`19 €` final price · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):**
  - Signed Open-Source KoSIT v1.6.3 report (`XRechnung 3.0.2`, 3 runs, RAM-only, `0` disk storage, Ed25519 seal, HTML/PDF + raw KoSIT XML; 100% credited within 14 days toward the `390 €` 48h fix if `REJECTED`) → [KoSIT Report (`#kosit-bridge-title`)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#kosit-bridge-title) · [Sample Signed Report (A4)](https://liebreichsoftware.com/beispiele/kosit-pruefbericht-muster.html?src=gh-action) · [Direct Order](https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=kosit-pruefbericht-19&src=gh-action#b2b-audit-order-form)
  - Cannot upload the customer invoice? Submit only the error code/snippet for an exact XML/ERP fix → [No-Upload Diagnosis (`#diagnose-ohne-rechnung`)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?src=gh-action#diagnose-ohne-rechnung)
- **Air-Gapped Self-Host Docker Kit (`490 €/yr` Single Company · `1,490 €/yr` Agency, Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** Run XRechnung 3.0.2 / ZUGFeRD 2.3 + KoSIT v1.6.3 inside your own VPC (`internal: true`, `0` host ports on KoSIT) → [Liebreich-Software/liebreich-selfhost-kit](https://github.com/Liebreich-Software/liebreich-selfhost-kit)
- **48h ERP Fix Pack (`390 €` fixed final price · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** Up to 5 anonymized sample files, CI-Check & 30-day regression check (Stripe or B2B invoice) → [DE Overview](https://liebreichsoftware.com/de/e-rechnung-48h-fix/?src=gh-action) · [EN Overview](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/?src=gh-action) · [Direct Order](https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=erechnung-fix-390&src=gh-action#b2b-audit-order-form)
- **Optional Liebreich E-Rechnung Release Gate (`99 €/mo` Starter · `199 €/mo` Team · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** Add `release-gate-api-key: ${{ secrets.LIEBREICH_GATE_KEY }}` for baseline regression blocking (`+2 neue Fehlercodes: BR-CO-10, BR-DE-15`), monthly audit logs, and status badges. Strict **Zero-PII** (`<= 16 KiB` ASCII JSON of counts & rule codes only — zero XMLs, IBANs, VAT IDs, or filenames; fork-PR safe & endpoint-pinned) → [liebreichsoftware.com/de/e-rechnung-release-gate/](https://liebreichsoftware.com/de/e-rechnung-release-gate/?src=gh-action)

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

---

## Liebreich Zero-Egress IDE & Cloud Suite

- **Need real local KoSIT Validator v1.6.3 (JVM, SHA-256 pinned, XSD + Schematron) in CI?** Use [`Liebreich-Software/xrechnung-kosit-action@v1`](https://github.com/Liebreich-Software/xrechnung-kosit-action).
- **Companion Zero-Egress EU CRA SBOM & Leak Action (`v1`):**
  - [`Liebreich-Software/cra-sbom-guard-action@v1`](https://github.com/Liebreich-Software/cra-sbom-guard-action) — CycloneDX 1.6 & SPDX 2.3 SBOM, offline CISA KEV / ENISA EUVD snapshot, 90d vs 3,652d Annex VII retention-gap check & redacted secret scanner (`0` runtime deps, `0` egress) · [CRA-Vault GitHub App](https://liebreichsoftware.com/apps/cra-vault-github/)
- **JetBrains Marketplace IDE Plugins (`8` Live · 100% Offline, Zero Egress — IntelliJ / PhpStorm / WebStorm / Rider / PyCharm):**
  - [XRechnung 3.0 & ZUGFeRD Validator Lite (FREE · #37588)](https://plugins.jetbrains.com/plugin/37588-xrechnung-3-0--zugferd-validator-lite) · [XRechnung 3.0 Pro (#37131)](https://plugins.jetbrains.com/plugin/37131-xrechnung-3-0--zugferd-en-16931-live-validator) · [ZeroLeak Secret & PII Guard (#37129)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard) · [ZeroLeak Guard Lite (FREE · #37739)](https://plugins.jetbrains.com/plugin/37739-zeroleak-secret--pii-guard-lite) · [BFSG & WCAG 2.2 AA Live Guard (#37130)](https://plugins.jetbrains.com/plugin/37130-bfsg--wcag-2-2-aa-live-guard) · [BFSG Guard Lite (FREE · #37740)](https://plugins.jetbrains.com/plugin/37740-bfsg--wcag-2-2-aa-guard-lite) · [NIS2 & DORA Live Compliance Guard (#37721)](https://plugins.jetbrains.com/plugin/37721-nis2--dora-live-compliance-guard) · [dbt Studio (#37929)](https://plugins.jetbrains.com/plugin/37929-dbt-studio) · [All IDE Plugins](https://liebreichsoftware.com/apps/jetbrains/)
- **Atlassian `Runs on Atlassian` Suite — Connect EOS `31.01.2027` Ready (`19/19` Live Zero-Egress Forge Apps):**
  - [Atlassian Connect EOS (`31.01.2027`) Migration Hub](https://liebreichsoftware.com/atlassian-connect-eos-migration/) · [20% DACH Atlassian Solution Partner Hub (Free 1–10u Sandbox)](https://liebreichsoftware.com/de/partner/atlassian/) · [Zero-Egress Trust Center](https://liebreichsoftware.com/trust/) · [DORA Resilience Copilot](https://liebreichsoftware.com/apps/dora-resilience/)

*Technical EN 16931 validation only — not legal or tax advice.*
---

## Enterprise Security, Zero-Egress Trust Pack & B2B Partner Kit

Evaluating this repository for enterprise procurement, CISO review, or agency/ERP integration? Download our primary-source verification pack in one click:

- **1-Page Zero-Egress Security & GDPR AVV (PDF):** [liebreich-zero-egress-security-avv-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf)
- **2-Page Enterprise CAIQ-Lite v4.0.3 (PDF):** [liebreich-enterprise-caiq-lite-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf)
- **CycloneDX 1.5 SBOM Index — 40 Artifacts (JSON):** [liebreich-sbom-index-2027.json](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json)
- **1-Page B2B2B Agency, ERP & Sovereign KYB Partner Kit (PDF):** [liebreich-b2b2b-agency-api-partner-kit-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-b2b2b-agency-api-partner-kit-2027.pdf)
- **Security Policy & Direct Support:** [SECURITY.md](SECURITY.md) · `support@liebreichsoftware.com` · [liebreichsoftware.com/security.html](https://liebreichsoftware.com/security.html)

© 2027 Liebreich Software · Technical compliance engineering (no legal or tax advice, § 2 RDG; direct EUR prices final per § 19 UStG).

- **Empirical KoSIT v1.6.3 Validator Benchmark Study (`XPTY0004` & Blindspots, DE):** [liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/](https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/)
