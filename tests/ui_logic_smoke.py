"""Run the deterministic Node frontend smoke test against the actual engine."""
from pathlib import Path
import subprocess,sys,tempfile,json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from souie.desktop import DesktopAPI
from souie.transport import DesktopServer
with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp)
    root=base/"project";root.mkdir()
    (root/"app.py").write_text("app.run(debug=True)",encoding="utf-8")
    (root/"framework_info.py").write_text("from flask import Flask\nfixture.config.update(SESSION_COOKIE_SECURE=False, SESSION_COOKIE_HTTPONLY=True)\n",encoding="utf-8")
    (root/"requirements.txt").write_text("fixture-pkg==1.2.3",encoding="utf-8")
    snapshot=base/"advisories.json"
    snapshot.write_text(json.dumps([{"id":"TEST-SOUIE-1","affected":[{"package":{"ecosystem":"PyPI","name":"fixture-pkg"},"versions":["1.2.3"]}]}]),encoding="utf-8")
    (root/"component.tsx").write_text("export default () => <div>Don't panic.</div>;",encoding="utf-8")
    (root/"unfinished.ts").write_text("/* deliberately incomplete fixture",encoding="utf-8")
    server=DesktopServer(DesktopAPI(backups=base/"backups")).start()
    try:
        subprocess.run(["node",str(Path(__file__).with_suffix(".cjs")),server.origin,str(root),str(base/"report.json"),str(snapshot)],check=True,timeout=30)
        assert (base/"report.json").is_file()
        assert (root/"app.py").read_text()=="app.run(debug=True)"
    finally:
        server.close()
