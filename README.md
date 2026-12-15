# DroidAudit

DroidAudit is an open-source Android APK static vulnerability scanner and AI-assisted security auditor mapped to the OWASP Mobile Top 10.

It inspects Android application packages without executing them, flags manifest misconfigurations, scans DEX bytecode, assets, and Flutter native binaries (`libapp.so`) for hardcoded secrets, exports clean Markdown audit reports, and optionally generates attack scenarios and remediation patches using the Gemini API.

## Features

- **Manifest Security Analysis:** Checks `AndroidManifest.xml` for `android:debuggable`, `usesCleartextTraffic`, `allowBackup`, unprotected exported components (Activities, Services, Broadcast Receivers, Content Providers), high-risk permissions, and outdated target SDK versions.
- **Secret and Endpoint Scanner:** Inspects `.dex`, `.arsc`, `.xml`, `.json`, `.env`, `assets/`, and Flutter `libapp.so` binaries for exposed AWS keys, private keys, Stripe live keys, GitHub tokens, Google/Firebase API keys, Firebase Realtime Database URLs, JWTs, and unencrypted HTTP endpoints.
- **Weighted Security Score:** Calculates a 0 to 100 security score based on finding severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- **Gemini AI Auditor (`--ai`):** Sends static findings to the Gemini API to produce an executive risk summary, a realistic attack scenario, and concrete XML or code fixes.
- **Markdown Report Export (`--report`):** Saves structured `.md` security assessment reports to the `reports/` directory.

## Project Structure

```text
DroidAudit/
├── droidaudit.py                       # CLI entry point and terminal output
├── requirements.txt                    # Python dependencies
├── reports/
│   └── org.fdroid.fdroid_audit.md      # Sample audit report (F-Droid v2.0.3)
└── scanner/
    ├── detectors/
    │   ├── manifest_analyzer.py        # AndroidManifest.xml and OWASP checks
    │   └── secret_scanner.py           # DEX, assets, and binary secret hunter
    ├── auditor/
    │   └── ai_auditor.py               # Gemini API integration
    └── reports/
        └── report_generator.py         # Markdown report builder
