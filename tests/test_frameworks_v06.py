"""Framework profile, bounded reader and accuracy regression cases."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
import zipfile
from souie.engine import scan, Limits
from souie.frameworks import clean_jsonc, FrameworkReview
from souie.reports import html_report, export_report
from souie.rules import analyze_text

class FrameworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"project";self.root.mkdir()
    def put(self,path,text):
        file=self.root/path;file.parent.mkdir(parents=True,exist_ok=True)
        file.write_text(text,encoding="utf-8");return file
    def report(self):
        return scan(self.root)
    def profiles(self):
        return {p["id"]:p for p in self.report()["frameworks"]["profiles"]}

    def test_all_five_profiles_and_report_redaction(self):
        fixture=Path(__file__).resolve().parents[1]/"examples"/"framework-review-lab"
        r=scan(fixture)
        self.assertSetEqual({p["id"] for p in r["frameworks"]["profiles"]},{"react","next","django","flask","workers"})
        self.assertEqual(r["frameworks"]["review_count"],4)
        self.assertEqual(r["frameworks"]["observed_count"],4)
        self.assertEqual(r["frameworks"]["manual_count"],10)
        self.assertEqual(r["schema_version"],"1.5-alpha")
        for secret in ("synthetic-fixture-marker-only-701","synthetic-fixture-marker-only-702"):
            self.assertNotIn(secret,json.dumps(r));self.assertNotIn(secret,html_report(r))
        self.assertIn("Manual verification needed",html_report(r))
        self.assertIn("data:image/png;base64,",html_report(r))

    def test_scoped_next_env_and_no_unrelated_sibling_claim(self):
        self.put("frontend/package.json",'{"dependencies":{"next":"0.0.0"}}')
        self.put("frontend/.env.local","NEXT_PUBLIC_CLIENT_SECRET=synthetic-value-only-624\n")
        self.put("other/.env.local","NEXT_PUBLIC_CLIENT_SECRET=synthetic-value-only-625\n")
        result=self.profiles()["next"]
        self.assertEqual(len(result["observations"]),1)
        self.assertEqual(result["observations"][0]["path"],"frontend/.env.local")
        self.assertEqual(result["observations"][0]["line"],1)
        self.assertEqual(result["observations"][0]["status"],"review")

    def test_react_prefix_requires_matching_tooling(self):
        manifest=self.put("web/package.json",'{"dependencies":{"react":"0.0.0"}}')
        self.put("web/.env","VITE_API_KEY=synthetic-fixture-marker-only-669\n")
        self.assertEqual(self.profiles()["react"]["observations"],[])
        manifest.write_text('{"dependencies":{"react":"0.0.0","vite":"0.0.0"}}')
        self.assertEqual(self.profiles()["react"]["observations"][0]["status"],"review")

    def test_ordinary_settings_not_labeled_as_framework(self):
        self.put("settings.py","DEBUG=False\nSESSION_COOKIE_SECURE=False\n")
        self.assertEqual(self.profiles(),{})

    def test_dynamic_and_nested_assignments_not_claimed(self):
        self.put("requirements.txt","Django>=5\n")
        self.put("settings.py","import django\nSESSION_COOKIE_SECURE = config_value\nif testing:\n    DEBUG = True\n")
        self.assertEqual(self.profiles()["django"]["observations"],[])

    def test_flask_updates_and_literal_status(self):
        self.put("app.py","from flask import Flask\nservice.config.update(SESSION_COOKIE_SECURE=True, DEBUG=True)\n")
        obs={x["check"]:x["status"] for x in self.profiles()["flask"]["observations"]}
        self.assertEqual(obs,{"Production debugging":"review","Secure session cookie":"observed"})

    def test_wranger_jsonc_comments_and_url_string(self):
        self.put("wrangler.jsonc",'{\n// "API_TOKEN":"comment-only-value-506"\n"name":"fixture", "vars":{"PUBLIC_URL":"https://example.invalid/x//y",},\n}')
        r=self.report()
        self.assertEqual(r["frameworks"]["profiles"][0]["id"],"workers")
        self.assertEqual(r["frameworks"]["review_count"],0)
        self.assertNotIn("SEC-001",{f["rule_id"] for f in r["findings"]})
        self.assertEqual(json.loads(clean_jsonc('{"url":"https://example.invalid/x//y", /* ok */}'))["url"],"https://example.invalid/x//y")

    def test_malformed_jsonc_is_incomplete(self):
        self.put("wrangler.jsonc",'{"vars": /* unclosed')
        r=self.report()
        self.assertTrue(r["frameworks"]["limited"])
        self.assertFalse(r["stats"]["scan_complete_within_scope"])
        self.assertTrue(any(d["reason"]=="jsonc_parse_error" for d in r["diagnostics"]["entries"]))

    def test_precise_dotenv_once(self):
        self.put(".env",'API_TOKEN="synthetic-fixture-value-009" # comment\n# PASSWORD="not-an-active-value"\n')
        f=[x for x in self.report()["findings"] if x["rule_id"]=="SEC-001"]
        self.assertEqual(len(f),1)
        self.assertEqual(f[0]["line"],1)

    def test_non_sql_execute_not_mislabeled(self):
        text='handler.execute("Render a preview: " + display_name)\n'
        fs,_,_=analyze_text("app.py",text)
        self.assertNotIn("PY-003",{x["rule_id"] for x in fs})
        # Query strings with an SQL-shaped literal prefix still merit review.
        fs,_,_=analyze_text("app.py",'db.execute("SELECT " + projection)\n')
        self.assertIn("PY-003",{x["rule_id"] for x in fs})

    def test_toml_and_zip(self):
        z=self.root.parent/"fixture.zip"
        with zipfile.ZipFile(z,"w") as f:
            f.writestr("app/wrangler.toml",'name="fixture"\n[vars]\nAPI_TOKEN="synthetic-marker-for-documentation"\n')
            f.writestr("app/package.json",'{"dependencies":{"react":"0.0.0"}}')
        r=scan(z)
        self.assertEqual({p["id"] for p in r["frameworks"]["profiles"]},{"react","workers"})
        self.assertEqual(r["frameworks"]["review_count"],1)
        self.assertFalse((self.root/"app").exists())

    def test_skipped_framework_file_does_not_imply_absence(self):
        self.put("package.json",'{"dependencies":{"next":"0.0.0"}}')
        r=scan(self.root,limits=Limits(10,10,10,100,20))
        self.assertTrue(r["frameworks"]["limited"])
        self.assertFalse(r["frameworks"]["profiles"])

    def test_observations_do_not_change_score(self):
        self.put("app.py","from flask import Flask\nservice.config.update(SESSION_COOKIE_SECURE=True)\n")
        a=self.report()
        self.put("app.py","from flask import Flask\nservice.config.update(SESSION_COOKIE_SECURE=False)\n")
        b=self.report()
        self.assertEqual(a["score"],b["score"])
        self.assertEqual(a["coverage"],b["coverage"])
        self.assertEqual(b["frameworks"]["review_count"],1)
        self.assertEqual(b["decision"],"review_needed")

if __name__=="__main__":unittest.main()
