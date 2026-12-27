<div align="center">

# DroidAudit v0.4

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Android](https://img.shields.io/badge/Android-3DDC84?style=for-the-badge&logo=android&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-Mobile%20Top%2010-000000?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

</div>

An open-source Python CLI static vulnerability scanner and optional Gemini AI security auditor for Android APKs, mapped to the **OWASP Mobile Top 10**.

## Features

- **AndroidManifest.xml Security Analysis (M1, M5, M8, M9):** Detects `android:debuggable="true"`, `android:allowBackup="true"`, `android:usesCleartextTraffic="true"`, unprotected exported components (Activities, Services, Receivers, Providers), and high-risk permissions.
- **Network Security Config Audit (M5):** Inspects `res/xml/*` network security configuration files (plaintext and binary AXML) for `<base-config>` or `<domain-config>` rules leaving `cleartextTrafficPermitted="true"` enabled.
- **Flutter Binary Hardening Check (M7):** Scans `lib/*/libapp.so` in Flutter APKs for exposed Dart package/source paths (`package:.../*.dart`) indicating a release built without `--obfuscate`.
- **Hardcoded Secrets & Endpoints Hunter (M1, M5):** Scans DEX, assets, and binaries for exposed API keys, tokens, credentials, and unencrypted `http://` endpoints with false-positive filtering.
- **Optional Gemini AI Security Auditor (`--ai`):** Generates prioritized remediation guidance and executive risk summaries using Google Gemini.
- **Markdown Report Export (`--report`):** Saves clean, shareable audit reports to `reports/`.

## Project Structure

```text
DroidAudit/
├── droidaudit.py                        # CLI entrypoint & Rich terminal dashboard
├── scanner/
│   ├── detectors/
│   │   ├── manifest_analyzer.py         # AndroidManifest.xml OWASP checks
│   │   ├── secret_scanner.py            # DEX/assets secret & URL scanner
│   │   └── hardening_scanner.py         # network_security_config & Flutter libapp.so checks
│   ├── auditor/                         # Optional Gemini AI analysis module
│   └── reports/                         # Markdown report generator
├── tests/
│   ├── test_scanner.py                  # Core scanner, masking & report unit tests
│   └── test_hardening.py                # Network security config & Flutter obfuscation tests
└── requirements.txt
```

## Installation

```bash
git clone https://github.com/natifeyera16-byte/DroidAudit.git
cd DroidAudit
pip install -r requirements.txt
```

## Usage

Run a quick demo scan using the bundled sample APK:

```bash
python droidaudit.py --demo
```

Scan any target APK file:

```bash
python droidaudit.py path/to/app.apk
```

Run a full scan with Gemini AI analysis and report export:

```bash
export GEMINI_API_KEY="your_api_key_here"
python droidaudit.py path/to/app.apk --ai --report
```

## Running Tests

```bash
pytest -o pythonpath=. -v
```

## Sample Report

A full sample output generated against **F-Droid v2.0.3** (642 internal files inspected, Security Score: 58/100) is available in [`reports/org.fdroid.fdroid_audit.md`](reports/org.fdroid.fdroid_audit.md).

## Disclaimer

DroidAudit is intended for defensive security research, developer self-auditing, and authorized testing only. Do not analyze applications without permission.

## License

This project is licensed under the [MIT License](LICENSE).
