"""Transactional local repair fixtures; never execute project code."""
import codecs
import json
import os
import tempfile
import unittest
from pathlib import Path
from souie.engine import scan
from souie.repair import RepairStudio, RepairError

class RepairTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.home=Path(self.temp.name)
        self.root=self.home/"project";self.root.mkdir()
        self.backups=self.home/"backups"
        self.studio=RepairStudio(self.backups)
    def tearDown(self):self.temp.cleanup()
    def source(self,text,name="app.py"):
        p=self.root/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(text if isinstance(text,bytes) else text.encode())
        return p
    def open(self,rule):
        sources={}
        r=scan(self.root,repair_sources=sources)
        i=next(i for i,f in enumerate(r["findings"]) if f["rule_id"]==rule)
        return self.studio.open(self.root,sources,r,i)
    def prepare(self,rule="PY-001",draft=None):
        info=self.open(rule)
        return info,self.studio.preview(self.root,info["edit_id"],draft if draft is not None else info["suggestion"]["text"])
    def test_exact_preview_save_reverify_restore_preserve_encoding(self):
        original=codecs.BOM_UTF8+"# Unicode: 😀\r\nmsg='café'; app.run(debug=True)\r\n".encode()
        p=self.source(original)
        info,preview=self.prepare()
        self.assertIn("app.run(debug=False)",info["suggestion"]["text"])
        self.assertEqual(p.read_bytes(),original)
        self.assertEqual(preview["additions"],1)
        with self.assertRaises(RepairError):self.studio.apply(self.root,info["edit_id"],preview["preview_id"],False)
        saved=self.studio.apply(self.root,info["edit_id"],preview["preview_id"],True)
        self.assertEqual(Path(saved["backup"]).read_bytes(),original)
        self.assertEqual(p.read_bytes(),original.replace(b"debug=True",b"debug=False"))
        self.assertFalse(any(f["rule_id"]=="PY-001" for f in scan(self.root)["findings"]))
        self.assertEqual(len(self.studio.history(self.root)),1)
        with self.assertRaises(RepairError):self.studio.restore(self.root,saved["id"],False)
        self.studio.restore(self.root,saved["id"],True)
        self.assertEqual(p.read_bytes(),original)
        self.assertTrue(self.studio.history(self.root)[0]["restored"])
        self.assertTrue(any(f["rule_id"]=="PY-001" for f in scan(self.root)["findings"]))
    def test_tls_literal_suggestion_only(self):
        p=self.source('import requests\nrequests.get("https://example.invalid", verify=False)\n')
        info,preview=self.prepare("PY-002")
        self.assertIn("verify=True",info["suggestion"]["text"])
        self.assertIn("trusted CA",info["suggestion"]["description"])
        self.studio.apply(self.root,info["edit_id"],preview["preview_id"],True)
        self.assertIn("verify=True",p.read_text())
        self.assertFalse(any(f["rule_id"]=="PY-002" for f in scan(self.root)["findings"]))
    def test_manual_js_edit(self):
        p=self.source("function show(e, t) { e.innerHTML = t; }\n","ui.js")
        info=self.open("JS-001")
        self.assertEqual(info["suggestion"]["kind"],"behavior_change")
        pr=self.studio.preview(self.root,info["edit_id"],info["source"].replace("innerHTML","textContent"))
        self.assertIn("not implemented",pr["validation"])
        self.assertEqual(pr["review"]["status"],"reduced")
        self.assertEqual(pr["review"]["after"],0)
        self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        self.assertIn("textContent",p.read_text())
    def test_ambiguous_same_line_no_suggestion(self):
        self.source("app.run(debug=True); app.run(debug=True)\n")
        self.assertIsNone(self.open("PY-001")["suggestion"])
    def test_stale_scan_digest_rejected(self):
        p=self.source("app.run(debug=True)\n")
        sources={};r=scan(self.root,repair_sources=sources)
        p.write_text("# externally edited\napp.run(debug=True)\n")
        with self.assertRaises(RepairError):self.studio.open(self.root,sources,r,0)
    def test_stale_after_preview_rejected(self):
        p=self.source("app.run(debug=True)\n")
        info,pr=self.prepare()
        p.write_text("# previous editor saved\napp.run(debug=True)\n")
        with self.assertRaises(RepairError):self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        self.assertIn("previous editor",p.read_text())
        self.assertFalse(self.backups.exists())
    def test_old_preview_rejected(self):
        self.source("app.run(debug=True)\n")
        info,pr=self.prepare()
        second=self.studio.preview(self.root,info["edit_id"],"# manual note\n"+info["suggestion"]["text"])
        with self.assertRaises(RepairError):self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        self.studio.apply(self.root,info["edit_id"],second["preview_id"],True)
    def test_invalid_syntax_blocks_preview_and_invalidates_old(self):
        self.source("app.run(debug=True)\n")
        info,pr=self.prepare()
        with self.assertRaises(RepairError):self.studio.preview(self.root,info["edit_id"],"def broken(")
        with self.assertRaises(RepairError):self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
    def test_restore_conflict_preserves_newer_work(self):
        p=self.source("app.run(debug=True)\n")
        info,pr=self.prepare();saved=self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        p.write_text("# newer work\napp.run(debug=False)\n")
        with self.assertRaises(RepairError):self.studio.restore(self.root,saved["id"],True)
        self.assertIn("newer work",p.read_text())
    def test_nested_backup_rejected(self):
        p=self.source("app.run(debug=True)\n")
        self.studio=RepairStudio(self.root/"backups")
        info,pr=self.prepare()
        with self.assertRaises(RepairError):self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        self.assertIn("debug=True",p.read_text())
        self.assertFalse((self.root/"backups").exists())
    def test_symlink_replaced_after_scan(self):
        p=self.source("app.run(debug=True)\n");outside=self.home/"outside.py";outside.write_bytes(p.read_bytes())
        sources={};r=scan(self.root,repair_sources=sources);p.unlink()
        try:p.symlink_to(outside)
        except OSError:self.skipTest("no symlink privilege")
        with self.assertRaises(RepairError):self.studio.open(self.root,sources,r,0)
    def test_nonmapped_and_zip_or_demo_rejected(self):
        self.source("app.run(debug=True)\n");r=scan(self.root)
        with self.assertRaises(RepairError):self.studio.open(self.root,{},r,0)
        r["synthetic_demo"]=True
        with self.assertRaises(RepairError):self.studio.open(self.root,{0:("app.py","")},r,0)
        r["synthetic_demo"]=False;r["input_type"]="zip"
        with self.assertRaises(RepairError):self.studio.open(self.root,{0:("app.py","")},r,0)
    def test_report_has_no_source_or_digest(self):
        raw='password = "synthetic-secret-value-7886"\n'
        self.source(raw)
        sources={};r=scan(self.root,repair_sources=sources)
        self.assertTrue(sources)
        self.assertNotIn("synthetic-secret-value-7886",json.dumps(r))
        for name,hash_ in sources.values():self.assertNotIn(hash_,json.dumps(r))
    def test_damaged_backup_refused(self):
        self.source("app.run(debug=True)\n")
        info,pr=self.prepare();saved=self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        Path(saved["backup"]).write_bytes(b"not original")
        with self.assertRaises(RepairError):self.studio.restore(self.root,saved["id"],True)
    def test_mixed_line_endings_rejected(self):
        self.source(b"# hi\r\napp.run(debug=True)\n")
        with self.assertRaises(RepairError):self.open("PY-001")
    def test_outside_path_rejected_even_if_mapped(self):
        self.source("app.run(debug=True)\n")
        sources={};r=scan(self.root,repair_sources=sources)
        other=self.home/"outside.py";other.write_text("app.run(debug=True)\n")
        with self.assertRaises(RepairError):self.studio.open(self.root,{0:("../outside.py",sources[0][1])},r,0)

    def test_backup_storage_failure_preserves_original(self):
        p=self.source("app.run(debug=True)\n")
        self.backups.write_text("not a directory")
        info,pr=self.prepare()
        with self.assertRaises(RepairError):self.studio.apply(self.root,info["edit_id"],pr["preview_id"],True)
        self.assertEqual(p.read_text(),"app.run(debug=True)\n")
    def test_editor_draft_size_limit(self):
        self.source("app.run(debug=True)\n")
        info=self.open("PY-001")
        with self.assertRaises(RepairError):self.studio.preview(self.root,info["edit_id"],"#"+("x"*263000))
