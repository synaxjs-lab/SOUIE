"""v0.9 verification: content cache, restorative drafts, installer isolation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import json
import unittest
from souie.engine import scan, Limits
from souie.scan_cache import ScanCache
from souie.repair import RepairStudio, RepairError
from souie.install_local import install, uninstall
from souie import __version__

class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.root=self.base/"project";self.root.mkdir()
        self.cache=ScanCache()
        self.backups=self.base/"backups"
    def put(self,path,text):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding="utf8");return p
    def test_cache_matches_fresh_and_revalidates_bytes(self):
        p=self.put("app.py","from flask import Flask\napp.run(debug=True )\n")
        self.put("app.js","const text = 'fixture';\n")
        first=scan(self.root,cache=self.cache)
        second=scan(self.root,cache=self.cache)
        perf=second["stats"]["performance"]
        self.assertEqual(perf["cache_hits"],2)
        for key in ("findings","controls","frameworks","score","coverage","severity"):
            self.assertEqual(first[key],second[key],key)
        old=p.stat()
        p.write_text("from flask import Flask\napp.run(debug=False)\n")
        self.assertEqual(p.stat().st_size,old.st_size)
        os.utime(p,ns=(old.st_atime_ns,old.st_mtime_ns))
        third=scan(self.root,cache=self.cache)
        self.assertEqual(third["stats"]["performance"]["cache_hits"],1)
        self.assertEqual(third["stats"]["performance"]["cache_misses"],1)
        self.assertNotIn("PY-001",{f["rule_id"] for f in third["findings"]})

    def test_cache_data_only_and_limited(self):
        marker="synthetic-marker-only-8129"
        self.put("config.py",f'password="{marker}"\n')
        r=scan(self.root,cache=self.cache)
        self.assertEqual(self.cache.info()["entries"],1)
        self.assertNotIn(marker.encode(),b"".join(self.cache._data.values()))
        # Mutating public returned finding cannot change the internal record.
        r["findings"][0]["review"]={"status":"reviewed","note":marker}
        again=scan(self.root,cache=self.cache)
        self.assertNotIn("review",again["findings"][0])
        small=ScanCache(max_entries=2,max_bytes=2000)
        for i in range(12):small.put(bytes([i]),{"v":"a"*100})
        self.assertLessEqual(small.info()["entries"],2)
        self.assertLessEqual(small.info()["bytes"],2000)

    def test_fresh_manifest_and_editor_mapping_on_hit(self):
        self.put("app.py","app.run(debug=True)\n")
        self.put("package.json",'{"dependencies":{"react":"0.0.0"}}')
        a=scan(self.root,cache=self.cache)
        self.assertIn("DEP-001",{x["rule_id"] for x in a["findings"]})
        self.put("package-lock.json",'{"lockfileVersion":3,"packages":{}}')
        sources={}
        b=scan(self.root,cache=self.cache,repair_sources=sources)
        self.assertEqual(b["stats"]["performance"]["cache_hits"],1)
        self.assertNotIn("DEP-001",{x["rule_id"] for x in b["findings"]})
        i=next(i for i,x in enumerate(b["findings"]) if x["rule_id"]=="PY-001")
        self.assertIn(i,sources)
        self.assertTrue(RepairStudio(self.backups).open(self.root,sources,b,i)["ok"])

    def test_partial_not_cached_and_deep_mode(self):
        self.put("broken.py","def broken(\n")
        a=scan(self.root,cache=self.cache,mode="deep")
        self.assertFalse(a["stats"]["scan_complete_within_scope"])
        self.assertEqual(self.cache.info()["entries"],0)
        self.assertEqual(a["mode"],"deep")
        self.assertEqual(scan(self.root,cache=self.cache,mode="deep")["stats"]["performance"]["cache_hits"],0)

    def test_priority_manifest_under_file_limit(self):
        self.put("aaa.py","app.run(debug=True)\n")
        self.put("zzz/package.json",'{"dependencies":{"react":"0.0.0"}}')
        r=scan(self.root,limits=Limits(30,1,10000,10000,10))
        self.assertTrue(r["frameworks"]["profiles"])
        self.assertEqual(r["stats"]["files_analyzed"],1)
        self.assertFalse(r["stats"]["scan_complete_within_scope"])

    def test_pack_and_persistent_restore(self):
        p=self.put("app.py","import requests\napp.run(debug=True)\nrequests.get('https://example.invalid',verify=False)\n")
        original=p.read_bytes();sources={}
        r=scan(self.root,repair_sources=sources)
        studio=RepairStudio(self.backups)
        info=studio.open(self.root,sources,r,0)
        group=studio.suggestion_pack(self.root,info["edit_id"])
        self.assertEqual(group["count"],2)
        self.assertIn("debug=False",group["text"])
        self.assertIn("verify=True",group["text"])
        self.assertEqual(p.read_bytes(),original)
        preview=studio.preview(self.root,info["edit_id"],group["text"])
        self.assertEqual(len(preview["review"]["changes"]),2)
        saved=studio.apply(self.root,info["edit_id"],preview["preview_id"],True)
        self.assertNotEqual(p.read_bytes(),original)
        again=RepairStudio(self.backups)
        self.assertEqual(len(again.history(self.root)),1)
        self.assertTrue(again.restore_preview(self.root,saved["id"])["diff"])
        with self.assertRaises(RepairError):again.restore(self.root,saved["id"],False)
        again.restore(self.root,saved["id"],True)
        self.assertEqual(p.read_bytes(),original)
        self.assertTrue(RepairStudio(self.backups).history(self.root)[0]["restored"])

    def test_persistent_restore_conflict_and_commit_marker(self):
        p=self.put("app.py","app.run(debug=True)\n");sources={}
        r=scan(self.root,repair_sources=sources);studio=RepairStudio(self.backups)
        i=studio.open(self.root,sources,r,0);pr=studio.preview(self.root,i["edit_id"],i["suggestion"]["text"])
        data=studio.apply(self.root,i["edit_id"],pr["preview_id"],True)
        p.write_text("# newer source\napp.run(debug=False)\n")
        again=RepairStudio(self.backups)
        with self.assertRaises(RepairError):again.restore_preview(self.root,data["id"])
        with self.assertRaises(RepairError):again.restore(self.root,data["id"],True)
        self.assertTrue(p.read_text().startswith("# newer"))
        (self.backups/data["id"]/"applied").unlink()
        self.assertEqual(RepairStudio(self.backups).history(self.root),[])

    def test_persistent_backup_project_boundary(self):
        self.put("app.py","app.run(debug=True)\n");sources={}
        r=scan(self.root,repair_sources=sources);studio=RepairStudio(self.backups)
        i=studio.open(self.root,sources,r,0);pr=studio.preview(self.root,i["edit_id"],i["suggestion"]["text"])
        saved=studio.apply(self.root,i["edit_id"],pr["preview_id"],True)
        other=self.base/"other";other.mkdir()
        (other/"app.py").write_text("app.run(debug=False)\n")
        again=RepairStudio(self.backups)
        self.assertEqual(again.history(other),[])
        with self.assertRaises(RepairError):again.restore(other,saved["id"],True)

    def test_desktop_restore_requires_real_folder_result(self):
        from souie.desktop import DesktopAPI
        api=DesktopAPI(backups=self.backups,history_dir=self.base/"history")
        api._selected=self.root
        for report in (None,{"synthetic_demo":True,"input_type":"folder"},{"input_type":"zip"}):
            api._last=report
            self.assertFalse(api.repair_restore_preview("not-a-record")["ok"])
            self.assertFalse(api.repair_restore("not-a-record",True)["ok"])
            self.assertEqual(api.repair_catalogue()["history"],[])

    def test_install_uninstall_preserves_user_data(self):
        package=Path(__file__).resolve().parents[1]
        base=self.base/"installed"
        base.mkdir();(base/"history").mkdir();(base/"history"/"keep").write_text("local metadata")
        dest=install(package,base)
        self.assertEqual(dest.name,__version__)
        self.assertTrue((dest/"souie"/"engine.py").is_file())
        with self.assertRaises(ValueError):install(package,base)
        with self.assertRaises(ValueError):uninstall(base,approved=False)
        uninstall(base,approved=True)
        self.assertFalse(dest.exists())
        self.assertEqual((base/"history"/"keep").read_text(),"local metadata")

if __name__=="__main__":unittest.main()
