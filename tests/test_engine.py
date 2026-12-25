import json
import os
import tempfile
import unittest
from pathlib import Path
import zipfile
from souie.engine import scan, ScanError, ScanCancelled, Limits
from souie.demo import demo_scan
from souie.reports import export_report, html_report

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)/"project"
        self.root.mkdir()
    def tearDown(self):self.tmp.cleanup()
    def file(self,name,content):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(content,encoding="utf-8");return p
    def test_demo_actual(self):
        r=demo_scan()
        self.assertEqual({f["rule_id"] for f in r["findings"]},{"PY-002","JS-001","DEP-001"})
        self.assertEqual(r["severity"]["high"],1)
        self.assertEqual(r["score"],88)
        self.assertEqual(r["coverage"],63)
    def test_credentials_redacted_in_all_text_exports(self):
        # Artificial string, not a real credential.
        value="synthetic-random-marker-7248"
        self.file("config.py", f'password = "{value}"\n')
        r=scan(self.root)
        self.assertTrue(any(f["rule_id"]=="SEC-001" for f in r["findings"]))
        self.assertNotIn(value,json.dumps(r))
        self.assertNotIn(value,html_report(r))
    def test_placeholder_not_flagged(self):
        self.file("config.py",'api_key = "your_api_key_here"\n')
        self.assertFalse(any(f["rule_id"]=="SEC-001" for f in scan(self.root)["findings"]))
    def test_python_bound_parameter_example(self):
        self.file("app.py",'def save(db, value):\n    db.execute("INSERT INTO notes VALUES (?)", (value,))\n')
        self.assertFalse(any(f["rule_id"]=="PY-003" for f in scan(self.root)["findings"]))
    def test_python_constructed_query_marked_review(self):
        self.file("app.py",'def read(db, table):\n    db.execute("SELECT * FROM " + table)\n')
        f=next(f for f in scan(self.root)["findings"] if f["rule_id"]=="PY-003")
        self.assertEqual(f["confidence"],"review")
    def test_python_parse_error_not_pass(self):
        self.file("bad.py",'def broken(\n')
        r=scan(self.root)
        self.assertIsNone(r["score"])
        self.assertEqual(next(c["status"] for c in r["controls"] if c["id"]=="PY-003"),"unverified")
        self.assertEqual(r["stats"]["skipped"]["incomplete_parses"],1)
    def test_js_comments_ignored(self):
        self.file("ui.js","// element.innerHTML = a;\nconst safe = 1;")
        self.assertFalse(any(f["rule_id"]=="JS-001" for f in scan(self.root)["findings"]))
    def test_lockfile_ancestor(self):
        self.file("apps/web/package.json",'{"dependencies":{"example":"1.0.0"}}')
        self.file("package-lock.json","{}")
        r=scan(self.root)
        self.assertFalse(any(f["rule_id"]=="DEP-001" for f in r["findings"]))
        self.assertEqual(next(c["status"] for c in r["controls"] if c["id"]=="DEP-001"),"no_match")
    def test_missing_lockfile(self):
        self.file("package.json",'{"dependencies":{"example":"1.0.0"}}')
        self.assertTrue(any(f["rule_id"]=="DEP-001" for f in scan(self.root)["findings"]))
    def test_source_never_executed(self):
        marker=self.root/"marker"
        self.file("app.py",f'from pathlib import Path\nPath({str(marker)!r}).write_text("should never appear")\n')
        scan(self.root)
        self.assertFalse(marker.exists())
    def test_skip_generated_and_symbolic_links(self):
        self.file("node_modules/a.js","a.innerHTML = q;")
        self.file("main.py","x = 1")
        try:
            (self.root/"link.js").symlink_to(self.root/"node_modules/a.js")
        except (OSError,NotImplementedError):pass
        r=scan(self.root)
        self.assertEqual(r["stats"]["files_analyzed"],1)
        self.assertFalse(r["findings"])
    def test_zip_without_extraction(self):
        z=self.root/"input.zip"
        with zipfile.ZipFile(z,"w") as f:f.writestr("app.py","app.run(debug=True)")
        r=scan(z)
        self.assertEqual(r["findings"][0]["rule_id"],"PY-001")
        self.assertFalse((self.root/"app.py").exists())
    def test_zip_rejects_unsafe_paths(self):
        z=self.root/"bad.zip"
        with zipfile.ZipFile(z,"w") as f:f.writestr("../harmless.txt","synthetic example")
        with self.assertRaises(ScanError):scan(z)
    def test_zip_rejects_duplicate(self):
        import warnings
        z=self.root/"dup.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(z,"w") as f:
                f.writestr("a.py","x=1");f.writestr("a.py","x=2")
        with self.assertRaises(ScanError):scan(z)
    def test_zip_rejects_symlink(self):
        z=self.root/"link.zip"
        info=zipfile.ZipInfo("link.py");info.create_system=3;info.external_attr=0o120777<<16
        with zipfile.ZipFile(z,"w") as f:f.writestr(info,"a.py")
        with self.assertRaises(ScanError):scan(z)
    def test_scan_limit_incomplete(self):
        self.file("a.py","x = 1")
        self.file("b.py","x = 1\n"*100)
        r=scan(self.root,limits=Limits(100,100,100,500,10))
        self.assertEqual(r["stats"]["skipped"]["large_file"],1)
        self.assertGreater(r["coverage"],0)
        self.assertEqual(r["score_scope"],"partial_evidence")
        self.assertEqual(r["diagnostics"]["entries"][0]["reason"],"large_file")
    def test_file_limit_incomplete(self):
        self.file("a.py","x=1");self.file("b.py","y=2")
        r=scan(self.root,limits=Limits(100,1,100,500,10))
        self.assertEqual(r["score_scope"],"partial_evidence")
        self.assertTrue(r["stats"]["inventory_complete"])
    def test_cancel(self):
        with self.assertRaises(ScanCancelled):scan(self.root,cancelled=lambda:True)
    def test_report_html_escape(self):
        r=demo_scan();r["project"]="<script>unsafe</script>"
        self.assertNotIn("<script>unsafe</script>",html_report(r))
        self.assertIn("&lt;script&gt;",html_report(r))
    def test_exports(self):
        r=demo_scan()
        for fmt in ("json","html","png"):
            p=export_report(r,self.root/f"report.{fmt}",fmt)
            self.assertTrue(p.stat().st_size>100)
        from PIL import Image
        with Image.open(self.root/"report.png") as im:self.assertEqual(im.size,(1200,1600));im.verify()
        self.assertEqual(json.loads((self.root/"report.json").read_text())["score"],r["score"])
    def test_empty_project_no_score(self):
        r=scan(self.root)
        self.assertIsNone(r["score"]);self.assertEqual(r["coverage"],0)
    def test_env_unquoted_redacted(self):
        self.file(".env","API_KEY=synthetic-marker-5220\n")
        r=scan(self.root)
        self.assertTrue(any(f["rule_id"]=="SEC-001" for f in r["findings"]))
        self.assertNotIn("synthetic-marker-5220",json.dumps(r))
    def test_discovery_gap_stays_unverified(self):
        self.file("a.py","x=1")
        r=scan(self.root)
        self.assertTrue(all(c["status"]=="unverified" for c in r["controls"] if c["id"].startswith("GAP-")))

if __name__=="__main__":unittest.main()
