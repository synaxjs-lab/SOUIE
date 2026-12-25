"""Release-specific tests for explicit reset, share-safe exports and cancellation."""
import json
import tempfile
import unittest
from pathlib import Path
from threading import Event,Thread
from unittest.mock import patch
from souie.desktop import DesktopAPI,self_test
from souie.demo import demo_scan
from souie.engine import scan,ScanError
from souie.reports import summary_report,export_report
from souie.cli import main

class PublicReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/"SYNTHETIC-PRIVATE-PROJECT"
        self.root.mkdir()
        (self.root/"private-name.py").write_text("app.run(debug=True)\n")
        self.api=DesktopAPI(backups=self.root.parent/"backups",history_dir=self.root.parent/"history")
    def test_summary_ignores_private_fields(self):
        r=scan(self.root)
        r.update(scan_id="private-id",created_at="private-time")
        r["findings"][0]["review"]={"status":"needs_fix","note":"private-note"}
        r["dependencies"]["packages"].append({"name":"private-package"})
        s=summary_report(r);serialized=json.dumps(s)
        for marker in ("SYNTHETIC-PRIVATE-PROJECT","private-name.py","private-id","private-time","private-note","private-package"):
            self.assertNotIn(marker,serialized)
        self.assertEqual(s["severity"],r["severity"])
        self.assertEqual(s["coverage"],r["coverage"])
        self.assertEqual(s["score"],r["score"])
        self.assertEqual(s["schema_version"],"souie-summary-1")
        self.assertNotIn("project",s)
        self.assertNotIn("findings",s)
        path=export_report(r,self.root.parent/"share","summary",replace=False)
        self.assertEqual(path.suffix,".json")
        self.assertEqual(json.loads(path.read_text()),s)
    def test_aggregate_preserves_unknown_score(self):
        r=scan(self.root);r["score"]=None;r["score_scope"]="withheld"
        s=summary_report(r)
        self.assertIsNone(s["score"]);self.assertEqual(s["score_scope"],"withheld")
    def test_no_clobber_export(self):
        r=scan(self.root)
        path=self.root.parent/"existing.json";path.write_text("original")
        with self.assertRaises(FileExistsError):export_report(r,path,"summary",replace=False)
        self.assertEqual(path.read_text(),"original")
        self.assertEqual(list(path.parent.glob(".souie-*.json")),[])
    def test_workspace_reset_drops_backend_report_and_mappings(self):
        self.assertTrue(self.api.select_path(str(self.root))["ok"])
        self.api._last=scan(self.root);self.api._repair_sources={0:("source","digest")}
        self.api._state={"status":"complete"};self.api._advisories=object()
        self.api._cache.put(b"x",{"sample":123})
        self.assertTrue(self.api.workspace_reset(False)["ok"])
        self.assertIsNone(self.api.get_report());self.assertIsNone(self.api._selected)
        self.assertFalse(self.api._repair_sources);self.assertIsNone(self.api._repair.edit)
        self.assertEqual(self.api._cache.info()["entries"],1)
        self.assertIsNotNone(self.api._advisories)
        self.assertFalse(self.api.start_scan("quick")["ok"])
    def test_private_reset_preserves_disk_data(self):
        backup=self.root.parent/"backups";backup.mkdir();sentinel=backup/"keep";sentinel.write_text("preserved")
        self.api._cache.put(b"x",{"sample":123});self.api._advisories=object()
        self.api._keep_history=True;self.api._repair.records=[{"private":"test"}]
        self.assertTrue(self.api.workspace_reset(True)["ok"])
        self.assertEqual(self.api._cache.info()["entries"],0);self.assertIsNone(self.api._advisories)
        self.assertFalse(self.api._keep_history);self.assertEqual(self.api._repair.records,[])
        self.assertEqual(sentinel.read_text(),"preserved")
    def test_no_reset_during_scan(self):
        self.api._state={"status":"running"}
        self.assertFalse(self.api.workspace_reset(True)["ok"])
        self.assertTrue(self.api.cancel_scan()["ok"])
    def test_cancel_before_commit_withholds_result(self):
        started=Event();finish=Event();done=Event()
        def delayed(*args,**kwargs):
            started.set()
            self.assertTrue(finish.wait(3))
            return demo_scan()
        self.api._state={"status":"running"}
        def run():
            try:self.api._run(None,"quick",True,None)
            finally:done.set()
        with patch("souie.desktop.demo_scan",side_effect=delayed):
            # Capture a real result before patching recursion: delayed uses this module's import.
            t=Thread(target=run);t.start()
            self.assertTrue(started.wait(3))
            self.assertTrue(self.api.cancel_scan()["ok"])
            finish.set();self.assertTrue(done.wait(5));t.join()
        self.assertEqual(self.api.scan_status()["status"],"cancelled")
        self.assertIsNone(self.api.get_report())
    def test_filesystem_root_refused(self):
        root=Path(self.root.anchor)
        self.assertFalse(self.api.select_path(str(root))["ok"])
        with self.assertRaises(ScanError):scan(root)
    def test_require_complete_cli(self):
        (self.root/"broken.py").write_text("def incomplete(\n")
        out=self.root.parent/"report.json"
        self.assertEqual(main(["verify",str(self.root),"--require-complete","-o",str(out)]),3)
        self.assertTrue(out.is_file())
    def test_packaged_self_test(self):
        self.assertEqual(self_test(),0)
if __name__=="__main__":unittest.main()
