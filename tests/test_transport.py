"""Exercise the real private loopback bridge and selections end to end."""
import json
import re
import tempfile
import zipfile
import time
import unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch
import types
from souie.desktop import DesktopAPI
from souie.transport import DesktopServer

class TransportTests(unittest.TestCase):
    def setUp(self):
        self.api=DesktopAPI()
        self.server=DesktopServer(self.api).start()
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        (self.root/"app.py").write_text("app.run(debug=True)",encoding="utf-8")
    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()
    def call(self,method,args=None,headers=None):
        req=Request(self.server.origin+"/api/"+method,
            data=json.dumps({"args":args or []}).encode(),
            headers=headers if headers is not None else {
                "Content-Type":"application/json", "X-Souie-Session":self.server.token,
                "Origin":self.server.origin,
            },method="POST")
        with urlopen(req,timeout=10) as r:
            return json.loads(r.read())
    def wait_for_scan(self):
        for _ in range(100):
            state=self.call("scan_status")
            if state["status"]!="running":
                return state
            time.sleep(.02)
        self.fail("scan timed out")
    def test_page_session_and_real_folder_scan_export(self):
        with urlopen(self.server.origin) as r:
            html=r.read().decode()
            self.assertIn(self.server.token,html)
            self.assertNotIn("__SOUIE_SESSION_TOKEN__",html)
            self.assertIn("frame-ancestors 'none'",r.headers["Content-Security-Policy"])
            self.assertEqual(r.headers["Cache-Control"],"no-store")
        self.assertTrue(self.call("info")["ok"])
        self.assertTrue(self.call("select_path",[str(self.root)])["ok"])
        self.assertTrue(self.call("start_scan",["quick",False])["ok"])
        self.assertEqual(self.wait_for_scan()["status"],"complete")
        result=self.call("get_report")
        self.assertTrue(any(f["rule_id"]=="PY-001" for f in result["findings"]))
        out=self.root/"new-report.json"
        self.assertTrue(self.call("export_path",["json",str(out)])["ok"])
        self.assertEqual(json.loads(out.read_text())["score"],result["score"])
        self.assertFalse(self.call("export_path",["json",str(out)])["ok"])
    def test_requires_token_origin_and_host(self):
        good={"Content-Type":"application/json","Origin":self.server.origin,"X-Souie-Session":self.server.token}
        for patch_ in ({"X-Souie-Session":"wrong"},{"Origin":"https://example.invalid"},{"Host":"other.invalid"}):
            with self.assertRaises(HTTPError) as e:self.call("info",headers={**good,**patch_})
            self.assertEqual(e.exception.code,403)
    def test_only_bundled_assets_and_methods(self):
        with self.assertRaises(HTTPError) as e:urlopen(self.server.origin+"/souie/desktop.py")
        self.assertEqual(e.exception.code,404)
        with self.assertRaises(HTTPError) as e:self.call("_run")
        self.assertEqual(e.exception.code,404)
        with self.assertRaises(HTTPError) as e:self.call("start_scan",["standard","true"])
        self.assertEqual(e.exception.code,400)
    def test_native_picker_legacy_enum_and_failure(self):
        class Window:
            def create_file_dialog(self,kind,**kwargs):
                return (str(root),)
        root=self.root
        self.api.window=Window()
        with patch.dict("sys.modules",{"webview":types.SimpleNamespace(FOLDER_DIALOG=20)}):
            self.assertTrue(self.call("choose_folder")["ok"])
        with patch.dict("sys.modules",{"webview":types.SimpleNamespace(FileDialog=types.SimpleNamespace(FOLDER=20))}):
            self.assertTrue(self.call("choose_folder")["ok"])
        class BadWindow:
            def create_file_dialog(self,*args,**kwargs):raise RuntimeError("synthetic error")
        self.api.window=BadWindow()
        with patch.dict("sys.modules",{"webview":types.SimpleNamespace(FOLDER_DIALOG=20)}):
            self.assertFalse(self.call("choose_folder")["ok"])
        self.assertTrue(self.call("select_path",[str(self.root)])["ok"])
    def test_browser_no_native_invalid_path(self):
        self.assertFalse(self.call("info")["native_dialogs"])
        self.assertFalse(self.call("choose_folder")["ok"])
        self.assertFalse(self.call("select_path",["."])["ok"])
        self.assertFalse(self.call("select_path",[str(self.root/"missing")])["ok"])
    def test_real_zip_selection_and_scan(self):
        z=self.root/"project.zip"
        with zipfile.ZipFile(z,"w") as archive:
            archive.writestr("app.py","app.run(debug=True)")
        self.assertTrue(self.call("select_path",[str(z)])["ok"])
        self.assertTrue(self.call("start_scan",["standard",False])["ok"])
        self.assertEqual(self.wait_for_scan()["status"],"complete")
        self.assertEqual(self.call("get_report")["input_type"],"zip")
    def test_synthetic_demo(self):
        self.assertTrue(self.call("start_scan",["quick",True])["ok"])
        self.assertEqual(self.wait_for_scan()["status"],"complete")
        self.assertTrue(self.call("get_report")["synthetic_demo"])

if __name__=="__main__":unittest.main()
