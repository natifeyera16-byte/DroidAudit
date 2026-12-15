import json
import os
import urllib.error
import urllib.request
from typing import Any

DEFAULT_MODEL = "gemini-3.5-flash-lite"


def _build_prompt(meta: dict[str, Any], findings: list, score: int) -> str:
    if not findings:
        findings_text = "No static vulnerabilities were detected."
    else:
        lines = []
        for idx, f in enumerate(findings, 1):
            lines.append(
                f"{idx}. [{f.severity}] {f.title} ({f.owasp})\n"
                f"   Details: {f.description}\n"
                f"   Baseline Fix: {f.recommendation}"
            )
        findings_text = "\n".join(lines)

    return (
        "You are a senior Android application security auditor. "
        "Review the static APK scan results below and write a concise, practical security audit in Markdown.\n\n"
        f"Target App: {meta['app_name']} ({meta['package']})\n"
        f"Version: {meta['version_name']} (Min SDK: {meta['min_sdk']}, Target SDK: {meta['target_sdk']})\n"
        f"Security Score: {score}/100\n\n"
        f"Static Findings:\n{findings_text}\n\n"
        "Respond using these exact three sections:\n"
        "1. **Executive Risk Summary**: 2-3 sentences summarizing the app's security posture.\n"
        "2. **Realistic Attack Scenario**: Explain how an attacker could exploit or chain the top findings.\n"
        "3. **Priority Remediation & Code Fixes**: Provide concrete AndroidManifest.xml or code snippets to fix the highest-risk issues."
    )


def run_ai_audit(meta: dict[str, Any], findings: list, score: int) -> tuple[bool, str]:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return (
            False,
            "GEMINI_API_KEY is not set. Run: export GEMINI_API_KEY='your_key_here' and try again with --ai.",
        )

    model = os.environ.get("GEMINI_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    prompt = _build_prompt(meta, findings, score)
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.3},
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        candidates = data.get("candidates", [])
        if not candidates:
            return False, "AI Auditor returned an empty response."
        parts = candidates[0].get("content", {}).get("parts", [])
        text = "".join(p.get("text", "") for p in parts).strip()
        if not text:
            return False, "AI Auditor response contained no text."
        return True, text
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="ignore")
        return False, f"Gemini API HTTP {err.code}: {detail[:250]}"
    except Exception as err:
        return False, f"AI Auditor failed: {err}"
