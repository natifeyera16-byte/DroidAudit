import os
import tempfile
import unittest
import zipfile

from scanner.auditor.ai_auditor import run_ai_audit
from scanner.detectors.manifest_analyzer import Finding
from scanner.detectors.secret_scanner import _mask_secret, scan_secrets
from scanner.reports.report_generator import generate_markdown_report


class TestDroidAudit(unittest.TestCase):
    def test_secret_masking(self) -> None:
        fake_key = "AKIA" + "1234567890ABCDEF"
        self.assertEqual(_mask_secret(fake_key), "AKIA1234...CDEF")
        self.assertEqual(_mask_secret("shortkey"), "shor****")

    def test_secret_scanner_and_false_positive_filter(self) -> None:
        fake_aws = "AKIA" + "1234567890ABCDEF"
        fake_google = "AIza" + "SyTestKeyForDroidAuditUnitTest12345"
        sample_config = (
            f'aws="{fake_aws}"\n'
            f'google="{fake_google}"\n'
            'local="http://127.0.0.1:8080/debug"\n'
            'sample="http://example.net/docs"\n'
            'backend="http://api.insecure-demo.org/v1/login"\n'
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            apk_path = os.path.join(tmpdir, "sample.apk")
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("assets/config.json", sample_config)

            result = scan_secrets(apk_path)

        self.assertEqual(result["files_scanned"], 1)
        titles = [f.title for f in result["findings"]]
        self.assertTrue(any("AWS Access Key ID" in t for t in titles))
        self.assertTrue(any("Google / Firebase API Key" in t for t in titles))
        self.assertEqual(result["http_endpoints"], ["http://api.insecure-demo.org/v1/login"])

    def test_markdown_report_generation(self) -> None:
        meta = {
            "app_name": "TestApp",
            "package": "com.example.testapp",
            "version_name": "1.0",
            "version_code": "1",
            "min_sdk": "24",
            "target_sdk": "34",
            "permissions_count": 2,
        }
        findings = [
            Finding(
                title="Application is Debuggable",
                severity="CRITICAL",
                owasp="M8: Security Misconfiguration",
                description="android:debuggable is true.",
                recommendation="Set android:debuggable='false'.",
            )
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "audit.md")
            saved = generate_markdown_report(meta, findings, 75, 10, output_path=out_path)
            self.assertTrue(os.path.exists(saved))
            with open(saved, "r", encoding="utf-8") as f:
                content = f.read()

        self.assertIn("TestApp", content)
        self.assertIn("75/100", content)
        self.assertIn("Application is Debuggable", content)

    def test_ai_auditor_requires_api_key(self) -> None:
        old_key = os.environ.pop("GEMINI_API_KEY", None)
        try:
            ok, msg = run_ai_audit(
                {
                    "app_name": "TestApp",
                    "package": "com.example.testapp",
                    "version_name": "1.0",
                    "min_sdk": "24",
                    "target_sdk": "34",
                },
                [],
                100,
            )
            self.assertFalse(ok)
            self.assertIn("GEMINI_API_KEY", msg)
        finally:
            if old_key is not None:
                os.environ["GEMINI_API_KEY"] = old_key


if __name__ == "__main__":
    unittest.main()
