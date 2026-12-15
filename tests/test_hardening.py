import os
import tempfile
import unittest
import zipfile

from scanner.detectors.hardening_scanner import scan_hardening


class TestHardeningScanner(unittest.TestCase):
    def _build_temp_apk(self, files: dict[str, bytes]) -> str:
        fd, path = tempfile.mkstemp(suffix=".apk")
        os.close(fd)
        with zipfile.ZipFile(path, "w") as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return path

    def test_network_security_config_cleartext_domains(self) -> None:
        xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <domain-config cleartextTrafficPermitted="true">
                <domain includeSubdomains="true">10.0.2.2</domain>
                <domain includeSubdomains="false">dev.local.api</domain>
            </domain-config>
        </network-security-config>
        """
        apk = self._build_temp_apk({"res/xml/network_security_config.xml": xml})
        try:
            res = scan_hardening(apk)
            titles = [f.title for f in res["findings"]]
            self.assertTrue(any("Cleartext Domains Allowed" in t for t in titles))
            desc = res["findings"][0].description
            self.assertIn("10.0.2.2", desc)
            self.assertIn("dev.local.api", desc)
        finally:
            os.remove(apk)

    def test_network_security_config_secure_passes(self) -> None:
        xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config cleartextTrafficPermitted="false" />
            <domain-config cleartextTrafficPermitted="false">
                <domain>api.example.com</domain>
            </domain-config>
        </network-security-config>
        """
        apk = self._build_temp_apk({"res/xml/network_security_config.xml": xml})
        try:
            res = scan_hardening(apk)
            self.assertEqual(res["findings"], [])
        finally:
            os.remove(apk)

    def test_flutter_unobfuscated_libapp_detected(self) -> None:
        fake_so = (
            b"\x7fELF\x00\x00package:my_fintech_app/services/auth_service.dart\x00"
            b"package:my_fintech_app/screens/pin_screen.dart\x00"
        )
        apk = self._build_temp_apk({"lib/arm64-v8a/libapp.so": fake_so})
        try:
            res = scan_hardening(apk)
            self.assertTrue(res["is_flutter"])
            self.assertEqual(len(res["findings"]), 1)
            self.assertIn("Unobfuscated Flutter Binary", res["findings"][0].title)
            self.assertIn("auth_service.dart", res["findings"][0].description)
        finally:
            os.remove(apk)

    def test_flutter_obfuscated_libapp_passes(self) -> None:
        fake_so = b"\x7fELF\x00\x00\x01\x02obfuscated_symbol_a1\x00b2\x00"
        apk = self._build_temp_apk({"lib/arm64-v8a/libapp.so": fake_so})
        try:
            res = scan_hardening(apk)
            self.assertTrue(res["is_flutter"])
            self.assertEqual(res["findings"], [])
        finally:
            os.remove(apk)
