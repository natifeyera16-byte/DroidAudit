import os
import re
from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _clean_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _safe_filename(package_name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", package_name or "apk")
    return f"{cleaned}_audit.md"


def generate_markdown_report(
    meta: dict[str, Any],
    findings: list,
    score: int,
    files_scanned: int,
    ai_analysis: str | None = None,
    output_path: str | None = None,
) -> str:
    if not output_path or output_path == "auto":
        os.makedirs("reports", exist_ok=True)
        output_path = os.path.join("reports", _safe_filename(meta.get("package", "apk")))
    else:
        parent = os.path.dirname(output_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sorted_findings = sorted(findings, key=lambda item: SEVERITY_ORDER.get(item.severity, 9))

    lines = [
        "# DroidAudit Security Assessment Report",
        "",
        f"**Generated:** {timestamp}  ",
        "**Tool:** DroidAudit v0.3",
        "",
        "## Target Application Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| App Name | {_clean_cell(meta['app_name'])} |",
        f"| Package Name | `{_clean_cell(meta['package'])}` |",
        f"| Version | {_clean_cell(meta['version_name'])} (Code {meta['version_code']}) |",
        f"| Android SDK | Min {meta['min_sdk']} / Target {meta['target_sdk']} |",
        f"| Permissions Requested | {meta['permissions_count']} |",
        f"| Internal Files Inspected | {files_scanned} |",
        f"| Security Score | **{score}/100** |",
        "",
        f"## Static Security Findings ({len(sorted_findings)})",
        "",
    ]

    if not sorted_findings:
        lines.append("No static vulnerabilities or hardcoded secrets were detected.")
    else:
        lines.extend(
            [
                "| Severity | Issue | OWASP Category | Details | Recommendation |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in sorted_findings:
            lines.append(
                f"| **{f.severity}** | {_clean_cell(f.title)} | {_clean_cell(f.owasp)} | "
                f"{_clean_cell(f.description)} | {_clean_cell(f.recommendation)} |"
            )

    if ai_analysis:
        lines.extend(
            [
                "",
                "## AI Security Audit (Gemini)",
                "",
                ai_analysis.strip(),
            ]
        )

    lines.append("")

    with open(output_path, "w", encoding="utf-8") as report_file:
        report_file.write("\n".join(lines))

    return output_path
