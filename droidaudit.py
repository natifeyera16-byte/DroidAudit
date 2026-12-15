import argparse
import os
import sys
import urllib.request
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from scanner.detectors.manifest_analyzer import analyze_manifest

console = Console()

DEMO_APK_URL = "https://f-droid.org/F-Droid.apk"
DEMO_APK_PATH = "samples/F-Droid.apk"

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


def download_demo_apk() -> str:
    os.makedirs("samples", exist_ok=True)
    if not os.path.exists(DEMO_APK_PATH):
        console.print(f"[cyan]Downloading sample APK ({DEMO_APK_URL})...[/cyan]")
        req = urllib.request.Request(DEMO_APK_URL, headers={"User-Agent": "DroidAudit/0.1"})
        with urllib.request.urlopen(req, timeout=30) as response, open(DEMO_APK_PATH, "wb") as out_file:
            out_file.write(response.read())
        console.print(f"[green]Saved sample APK to {DEMO_APK_PATH}[/green]\n")
    return DEMO_APK_PATH


def print_report(result: dict) -> None:
    meta = result["metadata"]
    findings = result["findings"]
    score = result["score"]

    banner = (
        "[bold green]DroidAudit v0.1[/bold green] | "
        "Android APK Static Vulnerability Scanner\n"
        f"[white]App:[/white] [bold]{meta['app_name']}[/bold] ({meta['package']})\n"
        f"[white]Version:[/white] {meta['version_name']} (Code {meta['version_code']}) | "
        f"[white]SDK:[/white] Min {meta['min_sdk']} / Target {meta['target_sdk']} | "
        f"[white]Permissions:[/white] {meta['permissions_count']}"
    )
    console.print(Panel(banner, border_style="bright_blue", title="Target Overview"))

    if not findings:
        console.print("[bold green]No manifest vulnerabilities detected![/bold green]")
    else:
        table = Table(title="Security Audit Findings", show_lines=True)
        table.add_column("Severity", justify="center", width=10)
        table.add_column("Issue & OWASP Category", style="bold white", width=28)
        table.add_column("Details & Recommendation", width=48)

        for f in findings:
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
    parser = argparse.ArgumentParser(description="DroidAudit - Android APK Security Scanner")
    parser.add_argument("apk", nargs="?", help="Path to the .apk file to scan")
    parser.add_argument("--demo", action="store_true", help="Download and scan a real open-source sample APK")
    args = parser.parse_args()

    if args.demo:
        apk_path = download_demo_apk()
    elif args.apk:
        apk_path = args.apk
    else:
        console.print("[yellow]Usage:[/yellow] python droidaudit.py <path_to_apk>  OR  python droidaudit.py --demo")
        sys.exit(1)

    if not os.path.exists(apk_path):
        console.print(f"[bold red]Error:[/bold red] File not found: {apk_path}")
        sys.exit(1)

    console.print(f"[cyan]Scanning {apk_path}...[/cyan]\n")
    result = analyze_manifest(apk_path)
    print_report(result)


if __name__ == "__main__":
    main()
