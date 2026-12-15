# DroidAudit Security Assessment Report

**Generated:** 2026-12-15 05:35 UTC  
**Tool:** DroidAudit v0.3

## Target Application Metadata

| Field | Value |
| --- | --- |
| App Name | F-Droid |
| Package Name | `org.fdroid.fdroid` |
| Version | 2.0.3 (Code 2000053) |
| Android SDK | Min 24 / Target 37 |
| Permissions Requested | 30 |
| Internal Files Inspected | 642 |
| Security Score | **58/100** |

## Static Security Findings (5)

| Severity | Issue | OWASP Category | Details | Recommendation |
| --- | --- | --- | --- | --- |
| **HIGH** | Cleartext HTTP Traffic Allowed | M5: Insecure Communication | android:usesCleartextTraffic is enabled, allowing unencrypted HTTP connections vulnerable to MITM attacks. | Set android:usesCleartextTraffic='false' and enforce HTTPS via Network Security Config. |
| **MEDIUM** | Application Backup Enabled | M9: Insecure Data Storage | android:allowBackup is not explicitly disabled, allowing local app data extraction via ADB. | Set android:allowBackup='false' or configure strict backup rules. |
| **MEDIUM** | Unprotected Exported Activitys (3) | M8: Security Misconfiguration | Publicly accessible without permission guards: PanicActivity, PanicResponderActivity, MainActivity | Set android:exported='false' or enforce signature-level permissions on sensitive activitys. |
| **MEDIUM** | High-Risk Permissions Requested (3) | M1: Improper Credential / Privilege Usage | Requested sensitive permissions: CAMERA, REQUEST_INSTALL_PACKAGES, WRITE_EXTERNAL_STORAGE | Apply the principle of least privilege and remove unused permissions. |
| **LOW** | Cleartext HTTP Endpoints Found (16) | M5: Insecure Communication | Unencrypted URLs embedded in binary/assets: http://127.0.0.1, http://dotsrccccbidkzg7oc7oj4ugxrlfbt64qebyunxbrgqhxiwj3nl6vcad.onion/fdroid/archive, http://dotsrccccbidkzg7oc7oj4ugxrlfbt64qebyunxbrgqhxiwj3nl6vcad.onion/fdroid/repo, http://example.net (+12 more) | Upgrade hardcoded HTTP endpoints to HTTPS with certificate pinning where appropriate. |
