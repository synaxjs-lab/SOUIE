"""Private loopback transport for the bundled desktop UI.

The desktop no longer depends on webviewready or injected JavaScript.
Only an explicit method allowlist is served. The random token is supplied
to the bundled page and required on each POST. No CORS, no file server.
"""
from __future__ import annotations
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import secrets
from threading import Thread

ASSETS = {"/":"index.html", "/index.html":"index.html", "/app.js":"app.js", "/style.css":"style.css", "/souie-brand.png":"souie-brand.png"}
MIME = {".html":"text/html; charset=utf-8", ".js":"application/javascript; charset=utf-8", ".css":"text/css; charset=utf-8", ".png":"image/png"}
CSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

class DesktopServer:
    def __init__(self, api, ui_dir: Path | None = None):
        self.api = api
        self.ui_dir = ui_dir or Path(__file__).resolve().parent / "ui"
        self.token = secrets.token_urlsafe(32)
        owner = self
        # Resolve these once. Never dispatch arbitrary attributes or paths.
        methods = {
            "info": (api.info, ()),
            "choose_folder": (api.choose_folder, ()),
            "choose_zip": (api.choose_zip, ()),
            "select_path": (api.select_path, (str,)),
            "start_scan": (api.start_scan, (str, bool)),
            "history_setting": (api.history_setting, (bool,)),
            "cache_setting": (api.cache_setting, (bool,)),
            "cache_clear": (api.cache_clear, ()),
            "workspace_reset": (api.workspace_reset, (bool,)),
            "analytics_get": (api.analytics_get, ()),
            "history_save": (api.history_save, (str,)),
            "history_delete": (api.history_delete, (str,)),
            "history_clear": (api.history_clear, (bool,)),
            "review_mark": (api.review_mark, (str,int,str,str)),
            "advisory_path": (api.advisory_path, (str,)),
            "scan_status": (api.scan_status, ()),
            "cancel_scan": (api.cancel_scan, ()),
            "get_report": (api.get_report, ()),
            "export": (api.export, (str,)),
            "export_path": (api.export_path, (str, str)),
            "repair_catalogue": (api.repair_catalogue, ()),
            "repair_open": (api.repair_open, (int,)),
            "repair_preview": (api.repair_preview, (str,str)),
            "repair_pack": (api.repair_pack, (str,)),
            "repair_apply": (api.repair_apply, (str,str,bool)),
            "repair_restore": (api.repair_restore, (str,bool)),
            "repair_restore_preview": (api.repair_restore_preview, (str,)),
        }
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def setup(self):
                super().setup()
                self.connection.settimeout(15)
            def reply(self, status, data, mime="application/json; charset=utf-8"):
                self.send_response(status)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            def j(self, status, data):
                self.reply(status,json.dumps(data,ensure_ascii=True).encode())
            def valid_host(self):
                return self.headers.get("Host") == owner.authority
            def do_GET(self):
                if not self.valid_host():
                    return self.j(403,{"ok":False,"message":"Invalid local host."})
                if self.headers.get("Sec-Fetch-Site") == "cross-site":
                    return self.j(403,{"ok":False,"message":"Cross-site access denied."})
                name = ASSETS.get(self.path)
                if name is None:
                    return self.j(404,{"ok":False,"message":"Not found."})
                try:
                    asset = owner.ui_dir / name
                    data = asset.read_bytes()
                    if name == "index.html":
                        data = data.replace(b"__SOUIE_SESSION_TOKEN__",owner.token.encode("ascii"))
                    self.reply(200,data,MIME[asset.suffix])
                except OSError:
                    self.j(500,{"ok":False,"message":"Bundled interface missing."})
            def do_POST(self):
                supplied=self.headers.get("X-Souie-Session","")
                if (not self.valid_host() or self.headers.get("Origin") != owner.origin
                    or not supplied.isascii() or not hmac.compare_digest(supplied,owner.token)):
                    return self.j(403,{"ok":False,"message":"Local session authorization failed."})
                name = self.path.removeprefix("/api/") if self.path.startswith("/api/") else ""
                entry = methods.get(name)
                if entry is None:
                    return self.j(404,{"ok":False,"message":"Unknown operation."})
                try:
                    if self.headers.get("Transfer-Encoding") is not None or len(self.headers.get_all("Content-Length",[]))!=1:
                        return self.j(400,{"ok":False,"message":"Invalid request framing."})
                    length=int(self.headers.get("Content-Length","0"))
                    request_limit = 2 * 1024**2 if name=="repair_preview" else 16384
                    if not 0 < length <= request_limit or self.headers.get("Content-Type","").split(";")[0].strip() != "application/json":
                        return self.j(400,{"ok":False,"message":"Invalid request."})
                    body=json.loads(self.rfile.read(length))
                    args=body.get("args") if isinstance(body,dict) else None
                    func,types=entry
                    if not isinstance(args,list) or len(args)!=len(types) or any(type(a) is not t for a,t in zip(args,types)):
                        return self.j(400,{"ok":False,"message":"Invalid arguments."})
                    result=func(*args)
                    self.j(200,result)
                except (ValueError, TypeError, TimeoutError):
                    self.j(400,{"ok":False,"message":"Invalid local request."})
                except Exception:
                    self.j(500,{"ok":False,"message":"Local operation failed. Try the manual path option."})
        self.http = ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.http.daemon_threads = True
        self.authority=f"127.0.0.1:{self.http.server_port}"
        self.origin=f"http://{self.authority}"
        self.thread = Thread(target=self.http.serve_forever,daemon=True,name="souie-local-ui")
    def start(self):
        self.thread.start()
        return self
    def close(self):
        if self.thread.is_alive():
            self.http.shutdown()
            self.thread.join(timeout=2)
        self.http.server_close()
