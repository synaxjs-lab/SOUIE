import json
from pathlib import Path
import tempfile
import time
import unittest
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from souie.desktop import DesktopAPI
from souie.transport import DesktopServer

class RepairTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();base=Path(self.tmp.name)
        self.root=base/"project";self.root.mkdir()
        self.file=self.root/"app.py";self.file.write_text("app.run(debug=True)\n",encoding="utf-8")
        self.api=DesktopAPI(backups=base/"backups")
        self.server=DesktopServer(self.api).start()
        self.headers={"Content-Type":"application/json","X-Souie-Session":self.server.token,"Origin":self.server.origin}
    def tearDown(self):
        self.server.close();self.tmp.cleanup()
    def call(self,method,*args):
        req=Request(self.server.origin+"/api/"+method,data=json.dumps({"args":list(args)}).encode(),headers=self.headers,method="POST")
        with urlopen(req,timeout=10) as r:return json.loads(r.read())
    def scan(self,demo=False):
        self.assertTrue(self.call("start_scan","quick",demo)["ok"])
        for _ in range(150):
            st=self.call("scan_status")
            if st["status"]!="running":break
            time.sleep(.02)
        self.assertEqual(st["status"],"complete")
        return self.call("get_report")
    def test_complete_loopback_repair_backup_reverify_restore(self):
        self.assertTrue(self.call("select_path",str(self.root))["ok"])
        r=self.scan()
        self.assertTrue(r["findings"])
        cat=self.call("repair_catalogue");self.assertEqual(cat["indices"],[0])
        edit=self.call("repair_open",0)
        self.assertTrue(edit["ok"])
        pr=self.call("repair_preview",edit["edit_id"],edit["suggestion"]["text"])
        self.assertTrue(pr["ok"])
        self.assertFalse(self.call("repair_apply",edit["edit_id"],pr["preview_id"],False)["ok"])
        done=self.call("repair_apply",edit["edit_id"],pr["preview_id"],True)
        self.assertTrue(done["ok"])
        self.assertIsNone(self.call("get_report"))
        self.assertFalse(self.scan()["findings"])
        history=self.call("repair_catalogue")["history"]
        self.assertEqual(len(history),1)
        self.assertTrue(self.call("repair_restore",history[0]["id"],True)["ok"])
        self.assertTrue(self.scan()["findings"])
    def test_large_valid_draft_transport(self):
        self.call("select_path",str(self.root));self.scan()
        edit=self.call("repair_open",0)
        draft=edit["suggestion"]["text"]+"# "+"a"*18000+"\n"
        self.assertTrue(self.call("repair_preview",edit["edit_id"],draft)["ok"])
    def test_demo_editor_blocked(self):
        self.call("select_path",str(self.root));self.scan(True)
        self.assertFalse(self.call("repair_open",0)["ok"])
    def test_selection_invalidates_editor(self):
        self.call("select_path",str(self.root));self.scan();edit=self.call("repair_open",0)
        self.call("select_path",str(self.root))
        self.assertFalse(self.call("repair_preview",edit["edit_id"],edit["suggestion"]["text"])["ok"])
