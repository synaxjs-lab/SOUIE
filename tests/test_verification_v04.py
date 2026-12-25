"""Regression tests for real-world-shaped, inert TSX and controlled repairs."""
import json
import tempfile
import unittest
from pathlib import Path
from souie.engine import Limits,scan
from souie.repair import RepairStudio,RepairError,suggested_text
from souie.rules import analyze_text
from souie.scriptlex import lex_script
from souie.reports import html_report

TSX = """import React from 'react';
type Item = { id: number, name: string };
export const identity = <T,>(value: T): T => value;
export function PasswordPanel({items}: {items: Item[]}) {
  const messages = {password: "Password is required"};
  const title = `Title ${`nested ${items.length}`}`;
  const r = /[{}'"]/g;
  return (
    <><section title="It's a label">
      Don't share a password. "Quoted UI text". document.write(input).
      {items.map(item => <span key={item.id}>{`${title}: ${item.name}`}</span>)}
      <button onClick={() => localStorage.setItem("session_token", value)}>Continue</button>
      <div ref={el => { if (el) el.innerHTML = messages.password; }} />
    </section></>
  );
}
"""
class V04Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
        self.root=self.base/"project";self.root.mkdir()
        self.studio=RepairStudio(self.base/"backups")
    def tearDown(self):self.tmp.cleanup()
    def put(self,name,text):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding="utf-8");return p
    def get_edit(self,rule):
        sources={};r=scan(self.root,repair_sources=sources)
        index=next(i for i,x in enumerate(r["findings"]) if x["rule_id"]==rule)
        return self.studio.open(self.root,sources,r,index)
    def test_react_jsx_text_multiline_attributes_templates(self):
        self.put("src/PasswordPanel.tsx",TSX)
        r=scan(self.root)
        self.assertEqual({f["rule_id"] for f in r["findings"]},{"JS-001","JS-002"})
        self.assertTrue(r["stats"]["scan_complete_within_scope"])
        self.assertIsNotNone(r["score"])
        self.assertEqual(r["diagnostics"]["total"],0)
    def test_jsx_quoted_attributes_and_raw_html(self):
        text='const element = <div title="localStorage.setItem(\'token\', value)" dangerouslySetInnerHTML={{__html: value}} />;'
        fs,_,partial=analyze_text("App.tsx",text)
        self.assertFalse(partial);self.assertEqual({f["rule_id"] for f in fs},{"JS-001"})
    def test_template_interpolation_scanned_but_raw_text_ignored(self):
        text='const v = `document.write(value) ${localStorage.setItem("token", value)} ${`nested ${1}`}`;'
        fs,_,partial=analyze_text("app.ts",text)
        self.assertFalse(partial)
        self.assertEqual({f["rule_id"] for f in fs},{"JS-002"})
    def test_credential_like_phrase_still_flagged(self):
        text='const config = {password: "unusual synthetic passphrase marker"};'
        self.put("src/Panel.tsx",text)
        r=scan(self.root)
        self.assertEqual(r["findings"][0]["rule_id"],"SEC-001")
        self.assertNotIn("synthetic passphrase marker",json.dumps(r))
    def test_cloudflare_query_review_not_bound_query(self):
        self.put("worker.ts",'const one = env.DB.prepare(`SELECT name FROM notes WHERE id = ${value}`);\nconst two = env.DB.prepare("SELECT name FROM notes WHERE id = ?").bind(value);')
        r=scan(self.root)
        self.assertEqual([(x["rule_id"],x["line"]) for x in r["findings"]],[("JS-007",1)])
    def test_known_partial_scope_retains_score_and_flag_penalty(self):
        self.put("good.tsx",TSX)
        self.put("unfinished.ts","node.innerHTML = content;\n/* missing end")
        r=scan(self.root)
        self.assertEqual(r["score_scope"],"partial_evidence")
        self.assertLess(r["score"],100)
        self.assertLess(r["coverage"],100)
        control=next(c for c in r["controls"] if c["id"]=="JS-001")
        self.assertEqual(control["status"],"flagged")
        self.assertEqual((control["files_checked"],control["files_unchecked"]),(1,1))
        self.assertEqual(r["diagnostics"]["entries"][0]["reason"],"unterminated_comment")
        self.assertIn("unfinished.ts",html_report(r))
    def test_unknown_inventory_score_withheld(self):
        self.put("a.js","const a=1;");self.put("b.js","const b=2;")
        r=scan(self.root,limits=Limits(1,100,1000,5000,100))
        self.assertFalse(r["stats"]["inventory_complete"])
        self.assertIsNone(r["score"])
    def test_truncated_finding_score_withheld(self):
        self.put("a.js","a.innerHTML=x;\nb.innerHTML=y;")
        r=scan(self.root,limits=Limits(100,100,1000,5000,1))
        self.assertTrue(r["stats"]["findings_truncated"])
        self.assertIsNone(r["score"])
    def test_long_line_minified_lockfile_inventory(self):
        pkgs={"node_modules/pkg"+str(i):{"version":"1.0.0"} for i in range(400)}
        text=json.dumps({"lockfileVersion":3,"packages":pkgs})
        self.assertGreater(len(text),12000)
        self.put("package-lock.json",text)
        r=scan(self.root)
        self.assertEqual(r["dependencies"]["exact_packages"],400)
    def test_large_source_not_mapped_for_editor(self):
        self.put("app.ts","node.innerHTML=value;\n"+"//"+"x"*270000)
        sources={};r=scan(self.root,repair_sources=sources)
        self.assertEqual(r["findings"][0]["rule_id"],"JS-001")
        self.assertFalse(r["findings"][0]["editable_source"])
        self.assertFalse(sources)
    def test_eight_suggestion_families(self):
        fixtures=[
            ("app.py","app.run(debug=True)","PY-001"),
            ("app.py","import requests\nrequests.get(url, verify=False)","PY-002"),
            ("settings.py","SESSION_COOKIE_SECURE=False","PY-008"),
            ("settings.py","DEBUG=True","PY-009"),
            ("app.py","import yaml\nyaml.load(content, Loader=yaml.UnsafeLoader)","PY-011"),
            ("app.tsx",TSX,"JS-001"),
            ("app.ts","const a = new https.Agent({rejectUnauthorized:false});","JS-003"),
            (".env","NODE_TLS_REJECT_UNAUTHORIZED='0' # sample","CFG-002")
        ]
        for name,text,rid in fixtures:
            with self.subTest(rid=rid):
                f=next(f for f in analyze_text(name,text)[0] if f["rule_id"]==rid)
                patch=suggested_text(text,f)
                self.assertIsNotNone(patch)
                self.assertNotIn(rid,{f["rule_id"] for f in analyze_text(name,patch["text"])[0]})
    def test_nonmatching_or_ambiguous_suggestions_refused(self):
        for path,text,rid in [
            ("a.js","a.innerHTML=x; b.innerHTML=y;","JS-001"),
            ("a.js","const config={rejectUnauthorized:false};","JS-003"),
            ("a.js","node.innerHTML += more;","JS-001"),
            ("a.tsx","const v=<div dangerouslySetInnerHTML={{__html: data}} />;","JS-001"),
            ("a.ts","localStorage.setItem('token', value);","JS-002")
        ]:
            f=next(f for f in analyze_text(path,text)[0] if f["rule_id"]==rid)
            self.assertIsNone(suggested_text(text,f))
    def test_patch_preview_and_restore_tsx(self):
        p=self.put("App.tsx",TSX)
        edit=self.get_edit("JS-001")
        draft=edit["suggestion"]["text"]
        self.assertEqual(edit["suggestion"]["kind"],"behavior_change")
        preview=self.studio.preview(self.root,edit["edit_id"],draft)
        self.assertEqual(preview["review"]["status"],"reduced");self.assertEqual(preview["review"]["after"],0)
        self.assertEqual(p.read_text(),TSX)
        saved=self.studio.apply(self.root,edit["edit_id"],preview["preview_id"],True)
        self.assertIn("textContent",p.read_text())
        self.studio.restore(self.root,saved["id"],True)
        self.assertEqual(p.read_text(),TSX)
    def test_new_lexical_issue_blocks_save(self):
        self.put("App.tsx","export const App=()=> <div>{node.innerHTML=content}</div>;")
        edit=self.get_edit("JS-001")
        with self.assertRaises(RepairError):self.studio.preview(self.root,edit["edit_id"],"export const App=()=> <div>{node.textContent=content}</span>;")
    def test_new_flags_shown_before_save(self):
        self.put("a.js","node.innerHTML=value;")
        edit=self.get_edit("JS-001")
        pre=self.studio.preview(self.root,edit["edit_id"],"node.textContent=value; localStorage.setItem('token',value);")
        self.assertEqual(pre["review"]["status"],"reduced")
        self.assertEqual(pre["review"]["introduced"][0]["rule_id"],"JS-002")
    def test_literal_cookie_settings_and_unicode_offsets(self):
        self.put("settings.py","SESSION_COOKIE_SECURE = False # label é\n")
        edit=self.get_edit("PY-008")
        self.assertIn("True # label é",edit["suggestion"]["text"])
    def test_unbalanced_jsx_diagnostic_line(self):
        self.put("App.tsx","export const App=()=> <div>\ntext\n</span>;")
        r=scan(self.root)
        self.assertEqual(r["diagnostics"]["entries"][0]["reason"],"mismatched_jsx_tag")
        self.assertEqual(r["diagnostics"]["entries"][0]["line"],3)
