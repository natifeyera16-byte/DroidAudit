# DroidAudit Security Assessment Report

**Generated:** 2026-12-15 07:03 UTC  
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
| **MEDIUM** | Unprotected Exported Activities (3) | M8: Security Misconfiguration | Publicly accessible without permission guards: PanicActivity, PanicResponderActivity, MainActivity | Set android:exported='false' or enforce signature-level permissions on sensitive activities. |
| **MEDIUM** | High-Risk Permissions Requested (3) | M1: Improper Credential / Privilege Usage | Requested sensitive permissions: CAMERA, REQUEST_INSTALL_PACKAGES, WRITE_EXTERNAL_STORAGE | Apply the principle of least privilege and remove unused permissions. |
| **LOW** | Cleartext HTTP Endpoints Found (14) | M5: Insecure Communication | Unencrypted URLs embedded in binary/assets: http://dotsrccccbidkzg7oc7oj4ugxrlfbt64qebyunxbrgqhxiwj3nl6vcad.onion/fdroid/archive, http://dotsrccccbidkzg7oc7oj4ugxrlfbt64qebyunxbrgqhxiwj3nl6vcad.onion/fdroid/repo, http://fdroidorg6cooksyluodepej4erfctzk7rrjpjbbr6wx24jh3lqyfwyd.onion/fdroid/archive, http://fdroidorg6cooksyluodepej4erfctzk7rrjpjbbr6wx24jh3lqyfwyd.onion/fdroid/repo (+10 more) | Upgrade hardcoded HTTP endpoints to HTTPS with certificate pinning where appropriate. |

## AI Security Audit (Gemini)

1. **Executive Risk Summary**: 
The F-Droid application (v2.0.3) presents a moderate-to-high security risk, reflected in a score of 58/100. The application's core architecture relies heavily on cleartext communications and permissive configurations (`usesCleartextTraffic`, hardcoded HTTP endpoints) alongside broad exported activities and high-risk permissions. While some configurations reflect its functional requirements as an alternative app store, they significantly widen the attack surface against local and network-based adversaries.

2. **Realistic Attack Scenario**: 
An attacker positioned on the same local network (e.g., public Wi-Fi) could exploit the enabled cleartext traffic (`usesCleartextTraffic='true'`) and hardcoded HTTP/Onion endpoints to perform a Man-in-the-Middle (MITM) attack. By intercepting or spoofing unencrypted update traffic, the attacker could manipulate repository metadata or force malicious updates. Simultaneously, because `android:allowBackup` is permitted, an attacker with brief physical access to the device (or via malicious ADB scripts) could extract local app databases and stored repository data. Finally, the attacker could leverage the unprotected exported `MainActivity` or `PanicResponderActivity` to launch activities unexpectedly, potentially triggering unwanted actions or destabilizing the app state.

3. **Priority Remediation & Code Fixes**:

To address the highest-risk findings, update the `AndroidManifest.xml` to disable cleartext traffic, disable backups, and properly secure exported components:

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.fdroid.fdroid">

    <application
        ...
        android:usesCleartextTraffic="false"
        android:allowBackup="false"
        android:networkSecurityConfig="@xml/network_security_config">

        <!-- Secure Exported Activities: Explicitly define exported status -->
        <activity
            android:name=".views.main.MainActivity"
            android:exported="true">
            <!-- If this should only be launched by the system/app itself, set exported="false" -->
        </activity>

        <activity
            android:name=".panic.PanicActivity"
            android:exported="false" />

        <activity
            android:name=".panic.PanicResponderActivity"
            android:exported="true"
            android:permission="info.guardianproject.panic.permission.TRIGGER">
            <!-- Enforce signature or specific permissions for external triggers -->
        </activity>

    </application>
</manifest>
```

**Network Security Configuration (`res/xml/network_security_config.xml`):**
To safely handle specific legacy needs (such as `.onion` endpoints) without globally enabling cleartext, explicitly scope or disallow cleartext traffic:

```xml
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
```
