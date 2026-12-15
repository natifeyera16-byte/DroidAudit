import re
import zipfile
from typing import Any
from scanner.detectors.manifest_analyzer import Finding

MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB safety limit per internal file

SCAN_EXTENSIONS = (
    ".dex",
    ".arsc",
    ".xml",
    ".json",
    ".properties",
    ".js",
    ".txt",
    ".cfg",
    ".ini",
    ".env",
)

SECRET_PATTERNS = [
    (
        "AWS Access Key ID",
        "CRITICAL",
        "M1: Improper Credential Usage",
        re.compile(rb"AKIA[0-9A-Z]{16}"),
        "Revoke the exposed AWS key immediately and move credentials to a secure backend.",
    ),
    (
        "Private Cryptographic Key",
        "CRITICAL",
        "M10: Insufficient Cryptography",
        re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Remove embedded private keys from the APK and rotate compromised certificates.",
    ),
    (
        "Stripe Live Secret Key",
        "CRITICAL",
        "M1: Improper Credential Usage",
        re.compile(rb"sk_live_[0-9a-zA-Z]{24,}"),
        "Never embed Stripe secret keys in client apps; process payments on a server.",
    ),
    (
        "GitHub Access Token",
        "CRITICAL",
        "M1: Improper Credential Usage",
        re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),
        "Revoke the token from GitHub settings and remove it from build assets.",
    ),
    (
        "Google / Firebase API Key",
        "HIGH",
        "M1: Improper Credential Usage",
        re.compile(rb"AIza[0-9A-Za-z\-_]{35}"),
        "Restrict the API key by Android package name & SHA-1 signature in Google Cloud Console.",
    ),
    (
        "Firebase Realtime DB URL",
        "HIGH",
        "M9: Insecure Data Storage",
        re.compile(rb"https://[a-zA-Z0-9\-]+\.firebaseio\.com"),
        "Verify Firebase Security Rules to ensure unauthenticated read/write access is blocked.",
    ),
    (
        "Hardcoded JWT Token",
        "HIGH",
        "M3: Insecure Authentication/Authorization",
        re.compile(rb"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
        "Avoid hardcoding static JWT tokens; issue short-lived tokens dynamically at login.",
    ),
]

HTTP_URL_PATTERN = re.compile(
    rb"http://[a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+(?:/[a-zA-Z0-9._~/?=&%\-]{0,60})?"
)

IGNORED_HTTP_DOMAINS = (
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "www.apache.org",
    "apache.org",
    "xmlpull.org",
    "creativecommons.org",
    "www.gnu.org",
    "gnu.org",
    "opensource.org",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "10.0.2.2",
    "purl.org",
    "xml.org",
    "java.sun.com",
    "jcp.org",
    "spdx.org",
)


def _should_scan(filename: str) -> bool:
    lower = filename.lower()
    if lower.endswith(SCAN_EXTENSIONS):
        return True
    if lower.endswith("libapp.so"):
        return True
    if lower.startswith("assets/") and not lower.endswith((".png", ".jpg", ".webp", ".ttf", ".otf", ".mp3", ".mp4")):
        return True
    return False


def _mask_secret(value: str) -> str:
    if value.startswith("http://") or value.startswith("https://"):
        return value
    if len(value) <= 14:
        return value[:4] + "****"
    return f"{value[:8]}...{value[-4:]}"


def _is_ignored_url(url: str) -> bool:
    lower = url.lower()
    return any(domain in lower for domain in IGNORED_HTTP_DOMAINS)


def scan_secrets(apk_path: str) -> dict[str, Any]:
    findings: list[Finding] = []
    http_endpoints: set[str] = set()
    files_scanned = 0

    matched_secrets: dict[str, set[str]] = {}

    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > MAX_FILE_SIZE_BYTES:
                continue
            if not _should_scan(info.filename):
                continue

            try:
                data = zf.read(info.filename)
            except Exception:
                continue

            files_scanned += 1

            for name, severity, owasp, pattern, rec in SECRET_PATTERNS:
                for match in pattern.findall(data):
                    decoded = match.decode("utf-8", errors="ignore")
                    if decoded:
                        matched_secrets.setdefault(name, set()).add(
                            f"{_mask_secret(decoded)} ({info.filename})"
                        )

            for match in HTTP_URL_PATTERN.findall(data):
                url = match.decode("utf-8", errors="ignore").rstrip(".,;)/")
                if url and not _is_ignored_url(url):
                    http_endpoints.add(url)

    for name, severity, owasp, _, rec in SECRET_PATTERNS:
        hits = sorted(matched_secrets.get(name, set()))
        if hits:
            preview = ", ".join(hits[:3])
            if len(hits) > 3:
                preview += f" (+{len(hits) - 3} more)"
            findings.append(
                Finding(
                    title=f"Exposed {name} ({len(hits)})",
                    severity=severity,
                    owasp=owasp,
                    description=f"Hardcoded secret detected: {preview}",
                    recommendation=rec,
                )
            )

    sorted_urls = sorted(http_endpoints)
    if sorted_urls:
        preview_urls = ", ".join(sorted_urls[:4])
        if len(sorted_urls) > 4:
            preview_urls += f" (+{len(sorted_urls) - 4} more)"
        findings.append(
            Finding(
                title=f"Cleartext HTTP Endpoints Found ({len(sorted_urls)})",
                severity="LOW",
                owasp="M5: Insecure Communication",
                description=f"Unencrypted URLs embedded in binary/assets: {preview_urls}",
                recommendation="Upgrade hardcoded HTTP endpoints to HTTPS with certificate pinning where appropriate.",
            )
        )

    return {
        "findings": findings,
        "files_scanned": files_scanned,
        "http_endpoints": sorted_urls,
    }
