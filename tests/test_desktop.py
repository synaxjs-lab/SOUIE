"""Test backend bridge without a native webview or file picker."""
import unittest
from time import monotonic,sleep
from souie.desktop import DesktopAPI

class BridgeTests(unittest.TestCase):
    def test_demo_backend(self):
        api=DesktopAPI()
        self.assertFalse(api.start_scan("quick")["ok"])
        self.assertFalse(api.start_scan("bad",True)["ok"])
        self.assertTrue(api.start_scan("quick",True)["ok"])
        deadline=monotonic()+5
        while api.scan_status()["status"]=="running" and monotonic()<deadline:
            sleep(.02)
        self.assertEqual(api.scan_status()["status"],"complete")
        self.assertTrue(api.get_report()["synthetic_demo"])
        self.assertEqual(len(api.get_report()["findings"]),3)
