from dataclasses import dataclass
from typing import Any
from androguard.core.apk import APK

try:
    from loguru import logger
    logger.remove()
except ImportError:
    pass

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

DANGEROUS_PERMISSIONS = {
    "READ_SMS": "Can read incoming SMS messages including OTP codes.",
    "RECEIVE_SMS": "Can intercept incoming SMS messages.",
    "SEND_SMS": "Can send SMS messages without user interaction.",
    "READ_CONTACTS": "Can access the user's contact list.",
    "ACCESS_FINE_LOCATION": "Can track precise GPS location.",
    "RECORD_AUDIO": "Can record audio through the microphone.",
    "CAMERA": "Can capture photos or video via camera.",
    "READ_CALL_LOG": "Can read call history.",
    "SYSTEM_ALERT_WINDOW": "Can draw overlays over other apps (tapjacking risk).",
    "REQUEST_INSTALL_PACKAGES": "Can request installation of arbitrary APK files.",
    "WRITE_EXTERNAL_STORAGE": "Can write to shared external storage.",
}

SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}


@dataclass
class Finding:
    title: str
    severity: str
    owasp: str
    description: str
    recommendation: str


def _is_launcher_activity(elem) -> bool:
    for intent_filter in elem.findall("intent-filter"):
        actions = [a.get(f"{ANDROID_NS}name") for a in intent_filter.findall("action")]
        categories = [c.get(f"{ANDROID_NS}name") for c in intent_filter.findall("category")]
        if (
            "android.intent.action.MAIN" in actions
            and "android.intent.category.LAUNCHER" in categories
        ):
            return True
    return False


def analyze_manifest(apk_path: str) -> dict[str, Any]:
    apk = APK(apk_path)
    findings: list[Finding] = []

    metadata = {
        "app_name": apk.get_app_name() or "Unknown",
        "package": apk.get_package() or "Unknown",
        "version_name": apk.get_androidversion_name() or "Unknown",
        "version_code": str(apk.get_androidversion_code() or "Unknown"),
        "min_sdk": str(apk.get_min_sdk_version() or "Unknown"),
        "target_sdk": str(apk.get_target_sdk_version() or "Unknown"),
        "permissions_count": len(apk.get_permissions()),
    }

    manifest_xml = apk.get_android_manifest_xml()
    if manifest_xml is not None:
        app_elem = manifest_xml.find("application")
        if app_elem is not None:
            debuggable = (app_elem.get(f"{ANDROID_NS}debuggable") or "").lower()
            if debuggable == "true":
                findings.append(
                    Finding(
                        title="Application is Debuggable",
                        severity="CRITICAL",
                        owasp="M8: Security Misconfiguration",
                        description="android:debuggable is set to true. Attackers can attach debuggers and inspect app memory.",
                        recommendation="Set android:debuggable='false' in release builds.",
                    )
                )

            cleartext = (app_elem.get(f"{ANDROID_NS}usesCleartextTraffic") or "").lower()
            if cleartext == "true":
                findings.append(
                    Finding(
                        title="Cleartext HTTP Traffic Allowed",
                        severity="HIGH",
                        owasp="M5: Insecure Communication",
                        description="android:usesCleartextTraffic is enabled, allowing unencrypted HTTP connections vulnerable to MITM attacks.",
                        recommendation="Set android:usesCleartextTraffic='false' and enforce HTTPS via Network Security Config.",
                    )
                )

            allow_backup = (app_elem.get(f"{ANDROID_NS}allowBackup") or "").lower()
            if allow_backup != "false":
                findings.append(
                    Finding(
                        title="Application Backup Enabled",
                        severity="MEDIUM",
                        owasp="M9: Insecure Data Storage",
                        description="android:allowBackup is not explicitly disabled, allowing local app data extraction via ADB.",
                        recommendation="Set android:allowBackup='false' or configure strict backup rules.",
                    )
                )

            component_types = [
                ("activity", "Activity", "MEDIUM"),
                ("service", "Service", "HIGH"),
                ("receiver", "Broadcast Receiver", "MEDIUM"),
                ("provider", "Content Provider", "HIGH"),
            ]
            for tag, label, sev in component_types:
                exposed = []
                for elem in app_elem.findall(tag):
                    exported = (elem.get(f"{ANDROID_NS}exported") or "").lower()
                    has_perm = elem.get(f"{ANDROID_NS}permission")
                    name = elem.get(f"{ANDROID_NS}name") or "unnamed"

                    if exported == "true" and not has_perm:
                        if tag == "activity" and _is_launcher_activity(elem):
                            continue
                        exposed.append(name.split(".")[-1])

                if exposed:
                    preview = ", ".join(exposed[:5])
                    if len(exposed) > 5:
                        preview += f" (+{len(exposed) - 5} more)"
                    findings.append(
                        Finding(
                            title=f"Unprotected Exported {label}s ({len(exposed)})",
                            severity=sev,
                            owasp="M8: Security Misconfiguration",
                            description=f"Publicly accessible without permission guards: {preview}",
                            recommendation=f"Set android:exported='false' or enforce signature-level permissions on sensitive {label.lower()}s.",
                        )
                    )

    # Check dangerous permissions
    flagged_perms = []
    for perm in apk.get_permissions():
        short_name = perm.split(".")[-1]
        if short_name in DANGEROUS_PERMISSIONS:
            flagged_perms.append(short_name)

    if flagged_perms:
        findings.append(
            Finding(
                title=f"High-Risk Permissions Requested ({len(flagged_perms)})",
                severity="MEDIUM",
                owasp="M1: Improper Credential / Privilege Usage",
                description="Requested sensitive permissions: " + ", ".join(sorted(set(flagged_perms))),
                recommendation="Apply the principle of least privilege and remove unused permissions.",
            )
        )

    # Check target SDK version
    try:
        target_sdk_int = int(metadata["target_sdk"])
        if target_sdk_int < 31:
            findings.append(
                Finding(
                    title=f"Outdated Target SDK (API {target_sdk_int})",
                    severity="LOW",
                    owasp="M8: Security Misconfiguration",
                    description="Targeting older Android SDKs bypasses modern OS security hardening.",
                    recommendation="Update targetSdkVersion to API 34+.",
                )
            )
    except ValueError:
        pass

    # Calculate security score (0-100)
    score = 100
    for item in findings:
        score -= SEVERITY_PENALTY.get(item.severity, 0)
    score = max(0, score)

    return {
        "metadata": metadata,
        "findings": findings,
        "score": score,
    }
