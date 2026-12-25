"""Local, opt-in summary and review functionality using inert fixtures."""
import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from time import monotonic, sleep, time_ns
from souie.analytics import HistoryStore, HistoryError, summarize, compare, MAX_HISTORY
from souie.desktop import DesktopAPI
from souie.reports import export_report, html_report
from souie.engine import scan
from souie.demo import demo_scan

class AnalyticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/"project"
        self.root.mkdir()
        self.file=self.root/"private_filename.py"
        self.file.write_text("app.run(debug=True)\n",encoding="utf-8")
        self.history=self.base/"history"
        self.api=DesktopAPI(backups=self.base/"backups",history_dir=self.history)
        self.api.select_path(str(self.root))

    def run_scan(self,demo=False,mode="standard"):
        self.assertTrue(self.api.start_scan(mode,demo)["ok"])
        end=monotonic()+8
        while self.api.scan_status()["status"]=="running" and monotonic()<end:
            sleep(.01)
        self.assertEqual(self.api.scan_status()["status"],"complete")
        return self.api.get_report()

    def test_opt_in_and_persistent_summary(self):
        r=self.run_scan()
        self.assertFalse(self.history.exists())
        self.assertEqual(self.api.analytics_get()["history"],[])
        self.assertFalse(self.history.exists())
        mark=self.api.review_mark(r["scan_id"],0,"needs_fix","private annotation")
        self.assertTrue(mark["ok"])
        self.assertTrue(self.api.history_save(r["scan_id"])["ok"])
        self.assertTrue(self.api.history_save(r["scan_id"])["ok"])
        restored=DesktopAPI(backups=self.base/"backups",history_dir=self.history).analytics_get()
        self.assertEqual(len(restored["history"]),1)
        self.assertEqual(restored["history"][0]["reviews"]["needs_fix"],1)
        self.assertNotIn("locations",restored["history"][0])
        with sqlite3.connect(self.history/"scan-history.sqlite3") as c:
            payload=c.execute("SELECT payload FROM scans").fetchone()[0]
        for value in (str(self.root),"private_filename.py","private annotation","debug=True"):
            self.assertNotIn(value,payload)
        self.assertFalse(self.api.history_clear(False)["ok"])
        self.assertTrue(self.api.history_clear(True)["ok"])
        self.assertEqual(self.api.analytics_get()["history"],[])

    def test_baseline_and_stale_annotation(self):
        self.api.history_setting(True)
        prior=self.run_scan()
        self.file.write_text("app.run(debug=False)\n",encoding="utf-8")
        current=self.run_scan()
        result=self.api.analytics_get()
        self.assertEqual(len(result["history"]),2)
        delta=result["comparisons"][prior["scan_id"]]
        self.assertTrue(delta["comparable"])
        self.assertEqual(delta["not_seen"],1)
        self.assertEqual(delta["new"],0)
        self.assertFalse(self.api.review_mark(prior["scan_id"],0,"reviewed","stale")["ok"])
        self.assertTrue(self.api.history_delete(current["scan_id"])["ok"])
        self.assertEqual(len(self.api.analytics_get()["history"]),1)

    def test_scope_mismatch_and_demo(self):
        self.api.history_setting(True)
        old=self.run_scan()
        now=self.run_scan(mode="quick")
        cmp=self.api.analytics_get()["comparisons"][old["scan_id"]]
        self.assertFalse(cmp["comparable"])
        demo=self.run_scan(demo=True)
        self.assertFalse(self.api.history_save(demo["scan_id"])["ok"])
        self.assertEqual(len(self.api.analytics_get()["history"]),2)
        a=summarize(old,self.root);b=copy.deepcopy(a)
        b["complete"]=False
        self.assertFalse(compare(a,b)["comparable"])
        b["complete"]=True;b["scope_key"]="different"
        self.assertIsNone(compare(a,b)["score_delta"])

    def test_annotations_and_exports(self):
        r=self.run_scan(); score=r["score"]; severity=copy.deepcopy(r["severity"])
        self.assertFalse(self.api.review_mark(r["scan_id"],0,"reviewed","  ")["ok"])
        self.assertFalse(self.api.review_mark(r["scan_id"],0,"reviewed","x"*241)["ok"])
        self.assertTrue(self.api.review_mark(r["scan_id"],0,"likely_false_positive","<b>review</b>")["ok"])
        self.assertEqual(r["score"],score)
        self.assertEqual(r["severity"],severity)
        self.assertIn("&lt;b&gt;review&lt;/b&gt;",html_report(r))
        self.assertNotIn("<b>review</b>",html_report(r))
        result=export_report(r,self.base/"summary.pdf","pdf")
        self.assertTrue(result.read_bytes().startswith(b"%PDF"))
        self.assertTrue(self.api.review_mark(r["scan_id"],0,"unreviewed","")["ok"])
        self.assertNotIn("review",r["findings"][0])

    def test_bounded_store_and_project_conflict(self):
        r=self.run_scan()
        s=summarize(r,self.root)
        with self.assertRaises(HistoryError):
            HistoryStore(self.root/"history").save(s,self.root)
        self.assertFalse((self.root/"history").exists())
        store=HistoryStore(self.history)
        for i in range(MAX_HISTORY+3):
            record=dict(s,id=str(i),order=time_ns()+i)
            store.save(record,self.root)
        self.assertEqual(len(store.list()),MAX_HISTORY)
        self.assertNotIn("0",[v["id"] for v in store.list()])

if __name__=="__main__":unittest.main()
