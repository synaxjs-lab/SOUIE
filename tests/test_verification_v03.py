"""Inert fixtures only. No imported source execution or live targets."""
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from souie.engine import scan, Limits
from souie.dependencies import load_advisories, AdvisoryError, inventory_file
from souie.reports import html_report
from souie.desktop import DesktopAPI
from souie.rules import analyze_text

class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.base=Path(self.tmp.name)
        self.root=self.base/"project"
        self.root.mkdir()
    def tearDown(self):self.tmp.cleanup()
    def put(self,path,text):
        p=self.root/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(text,encoding="utf-8")
        return p
    def fixture(self,records):
        p=self.base/"snapshot.json"
        p.write_text(json.dumps(records),encoding="utf-8")
        return p
    def test_python_explicit_security_configuration(self):
        self.put("settings.py","DEBUG = True\nALLOWED_HOSTS = ['*']\nSESSION_COOKIE_SECURE = False\nCSRF_COOKIE_SECURE = False\n")
        self.put("review.py", "import jwt as tokens\nfrom django.views.decorators.csrf import csrf_exempt as exempt\n@exempt\ndef page():\n    return None\ntokens.decode(token, options={'verify_signature': False})\n")
        r=scan(self.root)
        self.assertEqual({f["rule_id"] for f in r["findings"]},{"PY-005","PY-006","PY-008","PY-009","PY-010"})
    def test_open_permission_policy_contextual_review(self):
        self.put("views.py","from rest_framework.permissions import AllowAny as OpenAccess\nclass PublicView:\n    permission_classes=[OpenAccess]\n")
        f=scan(self.root)["findings"][0]
        self.assertEqual(f["rule_id"],"PY-013")
        self.assertEqual(f["confidence"],"review")
    def test_python_safe_config_no_match(self):
        self.put("settings.py","DEBUG=False\nALLOWED_HOSTS=['example.invalid']\nSESSION_COOKIE_SECURE=True\nCSRF_COOKIE_SECURE=True\n")
        self.put("auth.py","import jwt\njwt.decode(token, key, options={'verify_signature': True})\n")
        self.assertFalse(scan(self.root)["findings"])
    def test_library_calls_review_not_exploitability(self):
        self.put("a.py","import pickle as p\nimport yaml\nfrom hashlib import sha1 as digest\np.loads(data)\nyaml.load(data,Loader=yaml.UnsafeLoader)\ndigest(data)\n")
        r=scan(self.root);self.assertEqual({f["rule_id"] for f in r["findings"]},{"PY-007","PY-011","PY-012"})
        self.assertTrue(all(f["confidence"]=="review" for f in r["findings"]))
    def test_script_comments_strings_and_multiline(self):
        content='/*\nnode.innerHTML = test;\nlocalStorage.setItem("token", data);\n*/\nconst example="node.innerHTML = test";\nnode\n .innerHTML\n = value;\nlocalStorage\n .setItem(\n"token", data);\n'
        findings,_,incomplete=analyze_text("ui.ts",content)
        self.assertFalse(incomplete)
        self.assertEqual([(f["rule_id"],f["line"]) for f in findings],[("JS-001",7),("JS-002",9)])
    def test_script_regex_not_match(self):
        self.put("ui.js","const r=/node.innerHTML = value/;\n// jwt.decode(token)\n")
        self.assertFalse(scan(self.root)["findings"])
    def test_new_js_review_rules(self):
        self.put("ui.js","const options={rejectUnauthorized:false};\ndocument.write(content);\nnew Function(source);\njwt.decode(token);\n")
        r=scan(self.root)
        self.assertEqual({f["rule_id"] for f in r["findings"]},{"JS-003","JS-004","JS-005","JS-006"})
    def test_literal_redaction(self):
        self.put(".env","NODE_TLS_REJECT_UNAUTHORIZED=0\nAPI_KEY=synthetic-marker-8989\n")
        self.put("secret.py","key='-----BEGIN PRIVATE KEY----- synthetic-only'\n")
        self.put("ui.js",'const apiKey = "synthetic-marker-1777";')
        r=scan(self.root)
        self.assertEqual({f["rule_id"] for f in r["findings"]},{"SEC-001","SEC-002","CFG-002"})
        self.assertNotIn("synthetic-marker",json.dumps(r))
        self.assertNotIn("synthetic-only",html_report(r))
    def test_partial_score_preserves_other_language_evidence(self):
        self.put("a.py","broken(")
        self.put("b.js","const x=1;")
        r=scan(self.root)
        self.assertGreater(r["coverage"],0)
        self.assertEqual(r["score_scope"],"partial_evidence")
        self.assertLess(r["coverage"],100)
        self.assertTrue(any(c["score"] is not None for c in r["categories"]))
    def test_incomplete_js_keeps_prior_findings(self):
        self.put("ui.js","node.innerHTML=content;\n/* unterminated")
        r=scan(self.root)
        self.assertEqual(r["findings"][0]["rule_id"],"JS-001")
        self.assertIsNone(r["score"])
    def test_dependency_inventory_and_matches(self):
        self.put("requirements.txt","demo-package==1.2.3\nunpinned>=2\n-r extra.txt\n")
        self.put("package-lock.json",json.dumps({"lockfileVersion":3,"packages":{"":{},"node_modules/demo-npm":{"version":"2.0.0"},"node_modules/alias":{"name":"other","version":"1.0.0"}}}))
        records=[{"id":"TEST-1","affected":[{"package":{"ecosystem":"PyPI","name":"demo_package"},"versions":["1.2.3"]}]},{"id":"TEST-2","affected":[{"package":{"ecosystem":"npm","name":"demo-npm"},"versions":["2.0.0"]}]}]
        r=scan(self.root,advisories=load_advisories(self.fixture(records)))
        d=r["dependencies"]
        self.assertEqual(d["exact_packages"],2)
        self.assertEqual(d["unresolved_entries"],3)
        self.assertTrue(d["inventory_partial"])
        self.assertEqual({m["advisory_id"] for m in d["matches"]},{"TEST-1","TEST-2"})
        self.assertEqual(r["decision"],"review_needed")
        self.assertIn("TEST-1",html_report(r))
        self.assertIsNone(r["score"])
    def test_range_only_and_withdrawn_not_reported_as_clear(self):
        self.put("requirements.txt","demo-package==1.2.3\n")
        records=[{"id":"TEST-RANGE","affected":[{"package":{"ecosystem":"PyPI","name":"demo-package"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]},{"id":"TEST-WITHDRAWN","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"demo-package"},"versions":["1.2.3"]}]}]
        d=scan(self.root,advisories=load_advisories(self.fixture(records)))["dependencies"]
        self.assertFalse(d["matches"])
        self.assertEqual(d["assessment"],"partial_exact_matches_only")
        self.assertEqual(d["advisory_snapshot"]["range_entries_not_evaluated"],1)
    def test_no_snapshot_means_not_checked(self):
        self.put("requirements.txt","some-package==1.0\n")
        d=scan(self.root)["dependencies"]
        self.assertEqual(d["exact_packages"],1)
        self.assertEqual(d["assessment"],"not_checked")
    def test_node_lock_versions_and_urls(self):
        obj={"lockfileVersion":2,"packages":{"":{},"node_modules/@scope/name":{"version":"1.2.3","resolved":"https://registry.npmjs.org/@scope/name/-/name.tgz"},"node_modules/private":{"version":"1.2.3","resolved":"file:../../local"}}}
        rows,u,complete=inventory_file("package-lock.json",json.dumps(obj))
        self.assertEqual(rows,[("npm","@scope/name","1.2.3",1)])
        self.assertEqual(u,1);self.assertTrue(complete)
        self.assertFalse(inventory_file("package-lock.json",'{"lockfileVersion":1}')[2])
    def test_large_dependency_file_marked_partial(self):
        self.put("requirements.txt","foo==1.0\n"*100)
        d=scan(self.root,limits=Limits(100,100,100,500,10))["dependencies"]
        self.assertTrue(d["inventory_partial"])
    def test_advisory_reject_invalid_snapshot(self):
        with self.assertRaises(AdvisoryError):load_advisories(self.fixture({"bad":True}))
    def test_zip_dependency_inventory_no_extraction(self):
        p=self.base/"source.zip"
        with zipfile.ZipFile(p,"w") as z:z.writestr("requirements.txt","fake-pkg==1.0")
        r=scan(p)
        self.assertEqual(r["dependencies"]["exact_packages"],1)
        self.assertFalse((self.base/"requirements.txt").exists())
    def test_desktop_snapshot_load_clear(self):
        api=DesktopAPI(backups=self.base/"backups")
        p=self.fixture([{"id":"TEST-1","affected":[]}])
        self.assertTrue(api.advisory_path(str(p))["snapshot"]["loaded"])
        self.assertFalse(api.advisory_path("")["snapshot"]["loaded"])
