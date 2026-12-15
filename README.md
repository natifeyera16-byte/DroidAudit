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
├── droidaudit.py
├── requirements.txt
├── reports/
│   └── org.fdroid.fdroid_audit.md
└── scanner/
    ├── detectors/
    │   ├── manifest_analyzer.py
    │   └── secret_scanner.py
    ├── auditor/
    │   └── ai_auditor.py
    └── reports/
        └── report_generator.py
```

## Installation

```bash
git clone [https://github.com/natifeyera16-byte/DroidAudit.git](https://github.com/natifeyera16-byte/DroidAudit.git)
cd DroidAudit
pip install -r requirements.txt
```

## Usage

Run a quick demo scan against F-Droid:

```bash
python droidaudit.py --demo
```

Scan a local APK and save a Markdown report:

```bash
python droidaudit.py path/to/app.apk --report
```

Run a full scan with Gemini AI analysis and report export:

```bash
export GEMINI_API_KEY="your_api_key_here"
python droidaudit.py path/to/app.apk --ai --report
```

## Sample Report

A full sample output generated against **F-Droid v2.0.3** (642 internal files inspected, Security Score: 58/100) is available in [`reports/org.fdroid.fdroid_audit.md`](reports/org.fdroid.fdroid_audit.md).

## Disclaimer

DroidAudit is intended for defensive security research, developer self-auditing, and authorized testing only. Do not analyze applications without permission.

## License

This project is licensed under the [MIT License](LICENSE).
