import re
import zipfile
import xml.etree.ElementTree as ET
from typing import Any

from scanner.detectors.manifest_analyzer import Finding

FLUTTER_PACKAGE_RE = re.compile(rb"package:([a-zA-Z0-9_]+)/([a-zA-Z0-9_/\.-]+\.dart)")

IGNORED_FLUTTER_PACKAGES = {
    "flutter",
    "flutter_test",
    "sky_engine",
    "typed_data",
    "collection",
    "meta",
    "vector_math",
    "material_color_utilities",
    "characters",
}


def _decode_xml(raw: bytes) -> str | None:
    """Decode plaintext XML or Android Binary XML (AXML) if androguard is available."""
    if raw.lstrip().startswith(b"<"):
        return raw.decode("utf-8", errors="ignore")

    axml_printer = None
    try:
        from androguard.core.axml import AXMLPrinter
        axml_printer = AXMLPrinter
    except ImportError:
        try:
            from androguard.core.bytecodes.axml import AXMLPrinter
            axml_printer = AXMLPrinter
        except ImportError:
            return None

    try:
        xml_out = axml_printer(raw).get_xml()
        if isinstance(xml_out, bytes):
            return xml_out.decode("utf-8", errors="ignore")
        return str(xml_out)
    except Exception:
        return None


def _check_network_security_config(zf: zipfile.ZipFile) -> list[Finding]:
    findings: list[Finding] = []
    xml_candidates = [
        name for name in zf.namelist()
        if name.startswith("res/xml/") and name.endswith(".xml")
    ]

    for entry in xml_candidates:
        try:
            info = zf.getinfo(entry)
            if info.file_size > 512 * 1024:
                continue
            raw = zf.read(entry)
        except Exception:
            continue

        xml_text = _decode_xml(raw)
        if not xml_text or "network-security-config" not in xml_text:
            continue

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            continue

        # Check <base-config cleartextTrafficPermitted="true">
        for base_cfg in root.findall(".//base-config"):
            if base_cfg.attrib.get("cleartextTrafficPermitted", "").lower() == "true":
                findings.append(
                    Finding(
                        title="Cleartext Traffic Allowed in Network Security Base Config",
                        severity="HIGH",
                        owasp="M5: Insecure Communication",
                        description=(
                            f"{entry} sets cleartextTrafficPermitted='true' in <base-config>, "
                            "allowing unencrypted HTTP traffic globally."
                        ),
                        recommendation=(
                            "Set cleartextTrafficPermitted='false' in <base-config> and enforce HTTPS."
                        ),
                    )
                )

        # Check <domain-config cleartextTrafficPermitted="true">
        exposed_domains: list[str] = []
        for domain_cfg in root.findall(".//domain-config"):
            if domain_cfg.attrib.get("cleartextTrafficPermitted", "").lower() == "true":
                for dom in domain_cfg.findall("domain"):
                    if dom.text and dom.text.strip():
                        exposed_domains.append(dom.text.strip())

        if exposed_domains:
            unique_domains = sorted(set(exposed_domains))
            preview = ", ".join(unique_domains[:5])
            extra = f" (+{len(unique_domains) - 5} more)" if len(unique_domains) > 5 else ""
            findings.append(
                Finding(
                    title=f"Cleartext Domains Allowed in Network Security Config ({len(unique_domains)})",
                    severity="MEDIUM",
                    owasp="M5: Insecure Communication",
                    description=(
                        f"{entry} explicitly permits cleartext HTTP for domain(s): {preview}{extra}. "
                        "Dev/staging overrides are often left behind after local backend testing."
                    ),
                    recommendation=(
                        "Remove cleartext domain exceptions from production network_security_config.xml "
                        "or scope them strictly to debug build variants."
                    ),
                )
            )

    return findings


def _check_flutter_obfuscation(zf: zipfile.ZipFile) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    libapp_entries = [
        name for name in zf.namelist()
        if name.startswith("lib/") and name.endswith("/libapp.so")
    ]
    if not libapp_entries:
        return findings, False

    # Prefer arm64-v8a if multiple ABIs are packaged
    target = next((n for n in libapp_entries if "arm64-v8a" in n), libapp_entries[0])
    try:
        data = zf.read(target)
    except Exception:
        return findings, True

    exposed_symbols: list[str] = []
    seen: set[str] = set()
    for match in FLUTTER_PACKAGE_RE.finditer(data):
        pkg = match.group(1).decode("utf-8", errors="ignore")
        path = match.group(2).decode("utf-8", errors="ignore")
        if pkg in IGNORED_FLUTTER_PACKAGES:
            continue
        symbol = f"package:{pkg}/{path}"
        if symbol not in seen:
            seen.add(symbol)
            exposed_symbols.append(symbol)
            if len(exposed_symbols) >= 20:
                break

    if exposed_symbols:
        preview = ", ".join(exposed_symbols[:4])
        extra = f" (+{len(exposed_symbols) - 4} more)" if len(exposed_symbols) > 4 else ""
        findings.append(
            Finding(
                title="Unobfuscated Flutter Binary (libapp.so)",
                severity="MEDIUM",
                owasp="M7: Insufficient Binary Protections",
                description=(
                    f"Flutter AOT binary ({target}) exposes readable Dart package/source paths "
                    f"({preview}{extra}), indicating the release was likely built without --obfuscate."
                ),
                recommendation=(
                    "Build Flutter releases with obfuscation enabled: "
                    "flutter build apk --release --obfuscate --split-debug-info=./debug-info"
                ),
            )
        )

    return findings, True


def scan_hardening(apk_path: str) -> dict[str, Any]:
    """Run Network Security Config and Flutter obfuscation checks on an APK."""
    findings: list[Finding] = []
    is_flutter = False

    with zipfile.ZipFile(apk_path, "r") as zf:
        findings.extend(_check_network_security_config(zf))
        flutter_findings, is_flutter = _check_flutter_obfuscation(zf)
        findings.extend(flutter_findings)

    return {
        "findings": findings,
        "is_flutter": is_flutter,
    }
