import json
import subprocess
import unittest
from unittest.mock import patch

from shadow_core.tools.wifitool import get_wifi_capabilities, run_wifi_action
from shadow_core.tools.wifitool.scanner import diagnostics, parse

PKG = "shadow_core.tools.wifitool"


class WifiTests(unittest.TestCase):
    def test_security_and_channel_counts(self):
        records = parse("SSID 1 : Test\nAuthentication : Open\nEncryption : WEP\n"
                        "BSSID 1 : aa:bb:cc:dd:ee:ff\nChannel : 6", "windows")
        records += parse(r"Lab:AA\:BB\:CC\:DD\:EE\:FF:6::90", "linux")
        self.assertEqual(diagnostics(records)["channel_counts"], {6: 1})
        self.assertEqual([n["security"] for n in records], ["legacy", "open"])

    def test_signal_and_legacy_variants(self):
        records = parse(r"Lab:AA\:BB\:CC\:DD\:EE\:01:1:WPA1 WPA2:45", "linux")
        records += parse(json.dumps([dict(bssid="AA:BB:CC:DD:EE:02", frequency=5955,
                                          level=-58, capabilities="[RSN-PSK-CCMP][ESS]")]), "termux")
        records += parse("SSID 1 : Test\nAuthentication : WPA2-Personal\n"
                         "BSSID 1 : aa:bb:cc:dd:ee:03\nSignal : 101%", "windows")
        diagnostics(records)
        self.assertEqual([n["signal_quality"] for n in records], ["fair", "strong", "unknown"])
        self.assertEqual(records[0]["security"], "legacy")
        self.assertEqual(records[1]["channel"], 1)

    def test_capabilities(self):
        for system, env, expected in [("linux", {}, "linux"), ("linux", {"TERMUX_VERSION": "1"}, "termux"),
                                      ("win32", {}, "windows"), ("darwin", {}, "darwin")]:
            with self.subTest(system=expected), patch.dict("os.environ", env, clear=True), \
                    patch(PKG + ".platform_guard.sys.platform", system), \
                    patch(PKG + ".platform_guard.shutil.which", return_value="/fixture/bin"):
                report = get_wifi_capabilities()
                self.assertEqual(report["platform"], expected)
                self.assertFalse(report["capabilities"]["monitor_mode"])

    def test_parse_nmcli_and_termux(self):
        a = parse(r"Lab\:West:AA\:BB\:CC\:DD\:EE\:FF:36:WPA2:74", "linux")[0]
        self.assertEqual((a["ssid"], a["channel"], a["signal_unit"]), ("Lab:West", 36, "percent"))
        b = parse(json.dumps([dict(bssid="AA:BB:CC:DD:EE:FF", ssid="Lab", frequency_mhz=2412,
                                   rssi=-55, capabilities="[WPA2-PSK-CCMP][ESS]")]), "termux")[0]
        self.assertEqual((b["channel"], b["signal"], b["signal_unit"]), (1, -55, "dBm"))

    @patch(PKG + ".platform_guard.sys.platform", "win32")
    @patch(PKG + ".platform_guard.shutil.which", return_value="netsh.exe")
    @patch(PKG + ".scanner.subprocess.run")
    def test_inventory_and_failures(self, run, _which):
        run.return_value = subprocess.CompletedProcess([], 0, """SSID 1 : Lab
    Authentication : Open
    BSSID 1 : aa:bb:cc:dd:ee:ff
         Signal : 68%
         Channel : 6
    BSSID 2 : aa:bb:cc:dd:ee:11
         Signal : 31%
         Channel : 6
""", "")
        report = run_wifi_action("scan")
        self.assertEqual(report["count"], 2)
        self.assertEqual(report["networks"][0]["security"], "open")
        self.assertEqual(report["diagnostics"]["duplicate_ssids"], ["Lab"])
        self.assertEqual(report["diagnostics"]["channel_counts"], {6: 2})
        self.assertEqual(run.call_args.args[0], ["netsh.exe", "wlan", "show", "networks", "mode=bssid"])
        json.dumps(report)
        run.return_value = subprocess.CompletedProcess([], 1, "", "private machine diagnostics")
        self.assertNotIn("private machine", run_wifi_action("scan")["error"])
        run.side_effect = subprocess.TimeoutExpired([], 30)
        self.assertIn("timed out", run_wifi_action("scan")["error"])

    @patch(PKG + ".platform_guard.shutil.which", return_value=None)
    def test_missing_utility(self, _which):
        self.assertFalse(run_wifi_action("scan")["capabilities"]["scan_available"])
        self.assertIsNotNone(run_wifi_action("unknown")["error"])


if __name__ == "__main__":
    unittest.main()
