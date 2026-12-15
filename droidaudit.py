import argparse
import os
import sys
import urllib.request
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from scanner.auditor.ai_auditor import run_ai_audit
from scanner.detectors.manifest_analyzer import SEVERITY_PENALTY, analyze_manifest
from scanner.detectors.secret_scanner import scan_secrets
from scanner.detectors.hardening_scanner import scan_hardening
from scanner.reports.report_generator import generate_markdown_report

console = Console()

DEMO_APK_URL = "https://f-droid.org/F-Droid.apk"
DEMO_APK_PATH = "samples/F-Droid.apk"

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def download_demo_apk() -> str:
    os.makedirs("samples", exist_ok=True)
    if not os.path.exists(DEMO_APK_PATH):
        console.print(f"[cyan]Downloading sample APK ({DEMO_APK_URL})...[/cyan]")
        req = urllib.request.Request(DEMO_APK_URL, headers={"User-Agent": "DroidAudit/0.3"})
        with urllib.request.urlopen(req, timeout=30) as response, open(DEMO_APK_PATH, "wb") as out_file:
            out_file.write(response.read())
        console.print(f"[green]Saved sample APK to {DEMO_APK_PATH}[/green]\n")
    return DEMO_APK_PATH


def print_report(meta: dict, findings: list, score: int, files_scanned: int) -> None:
    banner = (
        "[bold green]DroidAudit v0.4[/bold green] | "
        "Android APK Static Vulnerability & AI Security Auditor\n"
        f"[white]App:[/white] [bold]{meta['app_name']}[/bold] ({meta['package']})\n"
        f"[white]Version:[/white] {meta['version_name']} (Code {meta['version_code']}) | "
        f"[white]SDK:[/white] Min {meta['min_sdk']} / Target {meta['target_sdk']} | "
        f"[white]Permissions:[/white] {meta['permissions_count']} | "
        f"[white]Files Inspected:[/white] {files_scanned}"
    )
    console.print(Panel(banner, border_style="bright_blue", title="Target Overview"))

    if not findings:
        console.print("[bold green]No vulnerabilities or exposed secrets detected![/bold green]")
    else:
        sorted_findings = sorted(findings, key=lambda item: SEVERITY_ORDER.get(item.severity, 9))
        table = Table(title="Security Audit Findings", show_lines=True)
        table.add_column("Severity", justify="center", width=10)
        table.add_column("Issue & OWASP Category", style="bold white", width=28)
        table.add_column("Details & Recommendation", width=48)

        for f in sorted_findings:
            sev_style = SEVERITY_COLORS.get(f.severity, "white")
            table.add_row(
                f"[{sev_style}]{f.severity}[/{sev_style}]",
                f"{f.title}\n[dim]{f.owasp}[/dim]",
                f"{f.description}\n[green]Fix:[/green] {f.recommendation}",
            )

        console.print(table)

    score_color = "green" if score >= 80 else ("yellow" if score >= 50 else "red")
    console.print(
        Panel(
            f"[bold {score_color}]Security Score: {score}/100[/bold {score_color}] "
            f"| Total Findings: [bold]{len(findings)}[/bold]",
            border_style=score_color,
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="DroidAudit - Android APK Security Scanner & AI Auditor")
    parser.add_argument("apk", nargs="?", help="Path to the .apk file to scan")
    parser.add_argument("--demo", action="store_true", help="Download and scan a real open-source sample APK")
    parser.add_argument("--ai", action="store_true", help="Run Gemini AI security analysis (requires GEMINI_API_KEY)")
    parser.add_argument(
        "--report",
        nargs="?",
        const="auto",
        default=None,
        help="Export results to a Markdown report (optional custom file path)",
    )
    args = parser.parse_args()

    if args.demo:
        apk_path = download_demo_apk()
    elif args.apk:
        apk_path = args.apk
    else:
        console.print(
            "[yellow]Usage:[/yellow] python droidaudit.py <path_to_apk> [--ai] [--report]\n"
            "       python droidaudit.py --demo [--ai] [--report]"
        )
        sys.exit(1)

    if not os.path.exists(apk_path):
        console.print(f"[bold red]Error:[/bold red] File not found: {apk_path}")
        sys.exit(1)

    console.print(f"[cyan][1/3] Analyzing AndroidManifest.xml in {apk_path}...[/cyan]")
    manifest_res = analyze_manifest(apk_path)

    console.print("[cyan][2/3] Hunting for hardcoded secrets & endpoints in DEX/assets/binaries...[/cyan]\n")
    secret_res = scan_secrets(apk_path)

    console.print("[cyan][3/3] Checking Network Security Config & Flutter obfuscation...[/cyan]\n")
    hardening_res = scan_hardening(apk_path)

    all_findings = manifest_res["findings"] + secret_res["findings"] + hardening_res["findings"]
    score = 100
    for item in all_findings:
        score -= SEVERITY_PENALTY.get(item.severity, 0)
    score = max(0, score)

    print_report(manifest_res["metadata"], all_findings, score, secret_res["files_scanned"])

    ai_text = None
    if args.ai:
        console.print("\n[cyan]Running Gemini AI Security Auditor...[/cyan]")
        ok, response = run_ai_audit(manifest_res["metadata"], all_findings, score)
        if ok:
            ai_text = response
            console.print(Panel(Markdown(ai_text), title="Gemini AI Security Audit", border_style="magenta"))
        else:
            console.print(f"[bold yellow]AI Audit skipped:[/bold yellow] {response}")

    if args.report:
        saved_path = generate_markdown_report(
            manifest_res["metadata"],
            all_findings,
            score,
            secret_res["files_scanned"],
            ai_analysis=ai_text,
            output_path=args.report,
        )
        console.print(f"\n[bold green]Markdown report saved to:[/bold green] {saved_path}")


if __name__ == "__main__":
    main()
