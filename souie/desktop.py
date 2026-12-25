"""System-WebView desktop bridge. No remote scanning or imported source execution."""
from pathlib import Path
from threading import Event, Lock, Thread
import sys
import secrets
import time
from .analytics import HistoryStore, HistoryError, summarize, public_summary, compare, REVIEW_STATES, review_counts
from .engine import scan, ScanError, ScanCancelled, safe_label, MODES
from .scan_cache import ScanCache
from .rules import RULES, GAPS
from . import __version__
from .transport import DesktopServer
from .demo import demo_scan
from .reports import export_report, report_extension
from .repair import RepairStudio, RepairError
from .dependencies import load_advisories, AdvisoryError

class DesktopAPI:
    def __init__(self, backups=None, history_dir=None):
        self.window = None
        self._selected = None
        self._last = None
        self._lock = Lock()
        self._cancel = Event()
        self._state = {"status":"idle"}
        self._repair = RepairStudio(backups)
        self._repair_sources = {}
        self._advisories = None
        self._history=HistoryStore(history_dir if history_dir is not None else self._repair.backups.parent/"history")
        self._keep_history=False
        self._history_warning=""
        self._cache=ScanCache()
        self._cache_enabled=True

    def info(self):
        return {"ok":True,"version":__version__,"rule_count":len(RULES),"gap_count":len(GAPS),
                "native_dialogs":self.window is not None,"transport":"Private loopback"}

    @staticmethod
    def _dialog_type(name):
        import webview
        # pywebview 5 and 6 expose different dialog constants.
        enum=getattr(webview,"FileDialog",None)
        return getattr(enum,name) if enum is not None and hasattr(enum,name) else getattr(webview,name+"_DIALOG")

    def choose_folder(self):
        return self._choose("FOLDER")

    def choose_zip(self):
        return self._choose("OPEN")

    def _choose(self, kind):
        if self.window is None:
            return {"ok":False,"message":"Native picker unavailable. Paste a local project path."}
        try:
            kwargs={} if kind=="FOLDER" else {"allow_multiple":False,"file_types":("ZIP archives (*.zip)",)}
            chosen=self.window.create_file_dialog(self._dialog_type(kind),**kwargs)
            if not chosen:
                return None
            return self.select_path(chosen[0] if isinstance(chosen,(tuple,list)) else chosen)
        except Exception:
            return {"ok":False,"message":"Native picker failed. Paste the full folder or ZIP path below."}

    def select_path(self, raw):
        if not isinstance(raw,str) or len(raw)>4096:
            return {"ok":False,"message":"Enter a valid local folder or ZIP path."}
        raw=raw.strip().strip('"')
        if not raw or raw.startswith(("\\","//")):
            return {"ok":False,"message":"Choose a local folder or ZIP, not a network share."}
        try:
            path=Path(raw).expanduser()
            if not path.is_absolute() or path.is_symlink() or bool(getattr(path.lstat(),"st_file_attributes",0)&0x400):
                return {"ok":False,"message":"Use a full local path. Symbolic links are not supported."}
            path=path.resolve(strict=True)
            is_dir=path.is_dir()
            if is_dir and path.parent==path:
                return {"ok":False,"message":"Choose a project folder, not an entire drive or filesystem."}
            if not is_dir and not (path.is_file() and path.suffix.lower()==".zip"):
                return {"ok":False,"message":"Select an existing folder or ZIP archive."}
        except (OSError,ValueError,RuntimeError):
            return {"ok":False,"message":"Folder or ZIP could not be found or opened."}
        with self._lock:
            if self._state.get("status") == "running":
                return {"ok":False,"message":"Wait for the running scan to finish."}
            self._selected=path
            self._repair.discard()
            self._repair_sources={}
            self._last=None
            self._state={"status":"idle"}
        return {"ok":True,"label":safe_label(path.name),"type":"folder" if is_dir else "zip"}

    def advisory_path(self, raw):
        if not isinstance(raw,str) or len(raw)>4096:
            return {"ok":False,"message":"Enter a full local advisory JSON path."}
        raw=raw.strip().strip('"')
        with self._lock:
            if self._state.get("status")=="running":
                return {"ok":False,"message":"Wait for the current scan to finish."}
            if raw:
                try:
                    if not Path(raw).is_absolute():
                        raise AdvisoryError("Enter a full local advisory JSON path.")
                    index=load_advisories(raw)
                except (AdvisoryError,OSError,ValueError,RecursionError) as e:
                    return {"ok":False,"message":str(e) if isinstance(e,AdvisoryError) else "Unable to load advisory snapshot."}
            else:
                index=None
            self._advisories=index
            return {"ok":True,"snapshot":index.metadata() if index else {"loaded":False}}

    def start_scan(self, mode, demo=False):
        with self._lock:
            if self._state.get("status") == "running":
                return {"ok":False,"message":"An analysis is already running."}
            if not demo and self._selected is None:
                return {"ok":False,"message":"Select a folder or ZIP first."}
            if mode not in MODES:
                return {"ok":False,"message":"Unknown analysis mode."}
            path = self._selected
            advisory_index=self._advisories
            self._repair.discard()
            self._repair_sources={}
            self._last = None
            self._cancel.clear()
            self._history_warning=""
            self._state = {"status":"running","phase":"inventory","current":0,"total":0,"analyzed":0}
        Thread(target=self._run,args=(path,mode,demo,advisory_index),daemon=True).start()
        return {"ok":True}

    def _run(self, path, mode, demo, advisory_index):
        def progress(v):
            with self._lock:
                self._state.update(v)
        try:
            sources={}
            result = demo_scan(progress,self._cancel.is_set) if demo else scan(path,mode,progress,self._cancel.is_set,repair_sources=sources,advisories=advisory_index,cache=self._cache if self._cache_enabled else None)
            result["scan_id"]=secrets.token_hex(16)
            result["scan_order"]=time.time_ns()
            result["review_counts"]=review_counts(result)
            with self._lock:
                if self._cancel.is_set():
                    self._state={"status":"cancelled","message":"Analysis cancelled. No report was saved."}
                    return
                if self._keep_history and not demo:
                    try:self._history.save(summarize(result,path),path)
                    except (HistoryError,ValueError,OSError):self._history_warning="Scan completed, but its local history summary could not be saved."
                self._last = result
                self._repair_sources = sources
                self._state = {"status":"complete"}
        except ScanCancelled:
            with self._lock:
                self._state = {"status":"cancelled","message":"Analysis cancelled. No partial report was saved."}
        except ScanError as err:
            with self._lock:
                self._state = {"status":"error","message":str(err)}
        except Exception:
            with self._lock:
                self._state = {"status":"error","message":"Analysis could not finish. Check the project or try Quick mode."}

    def cache_setting(self,enabled):
        with self._lock:
            if self._state.get("status")=="running":return {"ok":False,"message":"Wait until the scan finishes."}
            self._cache_enabled=enabled
            if not enabled:self._cache.clear()
            return {"ok":True,"enabled":enabled,**self._cache.info()}

    def cache_clear(self):
        with self._lock:
            if self._state.get("status")=="running":return {"ok":False,"message":"Wait until the scan finishes."}
            self._cache.clear()
            return {"ok":True,**self._cache.info()}

    def history_setting(self,enabled):
        with self._lock:
            if self._state.get("status")=="running":return {"ok":False,"message":"Wait until the scan finishes."}
            self._keep_history=enabled
            return {"ok":True,"enabled":enabled}

    def analytics_get(self):
        with self._lock:
            current=summarize(self._last,None if self._last.get("synthetic_demo") else self._selected) if self._last else None
            try:
                rows=self._history.list()
                comparisons={r["id"]:compare(current,r) for r in rows if current and r["project_key"]==current["project_key"] and r["id"]!=current["id"]}
                return {"ok":True,"current":public_summary(current) if current else None,
                        "history":[public_summary(r) for r in rows],"comparisons":comparisons,"warning":self._history_warning,
                        "enabled":self._keep_history}
            except (HistoryError,KeyError,TypeError,ValueError):
                return {"ok":True,"current":public_summary(current) if current else None,"history":[],"comparisons":{},
                        "warning":"Local history is unavailable. Current scan evidence remains available.","enabled":self._keep_history}

    def history_save(self,scan_id):
        with self._lock:
            if not self._last or self._last["scan_id"]!=scan_id or self._last.get("synthetic_demo") or self._selected is None:
                return {"ok":False,"message":"Complete a real project scan before saving history."}
            try:
                self._history.save(summarize(self._last,self._selected),self._selected)
                self._history_warning=""
                return {"ok":True}
            except (HistoryError,OSError,ValueError) as e:return {"ok":False,"message":str(e) if isinstance(e,HistoryError) else "Unable to save local history."}

    def history_delete(self,scan_id):
        with self._lock:
            try:return {"ok":self._history.delete(scan_id)}
            except HistoryError as e:return {"ok":False,"message":str(e)}

    def history_clear(self,approved):
        if not approved:return {"ok":False,"message":"Explicit confirmation is required."}
        with self._lock:
            try:self._history.clear();return {"ok":True}
            except HistoryError as e:return {"ok":False,"message":str(e)}

    def review_mark(self,scan_id,index,status,note):
        with self._lock:
            if not self._last or self._last["scan_id"]!=scan_id or not 0<=index<len(self._last["findings"]):
                return {"ok":False,"message":"This finding belongs to an old scan. Open the current result."}
            if status not in REVIEW_STATES or len(note)>240 or (status!="unreviewed" and not note.strip()):
                return {"ok":False,"message":"Choose a review status and enter a reason up to 240 characters."}
            f=self._last["findings"][index]
            if status=="unreviewed":f.pop("review",None)
            else:f["review"]={"status":status,"note":" ".join(note.split())[:240]}
            self._last["review_counts"]=review_counts(self._last)
            return {"ok":True,"review":f.get("review",{"status":"unreviewed","note":""}),"counts":self._last["review_counts"]}

    def scan_status(self):
        with self._lock:
            return dict(self._state)

    def get_report(self):
        with self._lock:
            return self._last

    def cancel_scan(self):
        with self._lock:
            if self._state.get("status")!="running":
                return {"ok":False,"message":"No analysis is running."}
            self._cancel.set()
            return {"ok":True}

    def workspace_reset(self, private):
        """Drop the active report and draft; optionally drop all session-only analysis state."""
        with self._lock:
            if self._state.get("status")=="running":
                return {"ok":False,"message":"Wait for the analysis to finish or cancel it first."}
            self._selected=None
            self._last=None
            self._repair.discard()
            self._repair_sources={}
            self._state={"status":"idle"}
            self._history_warning=""
            if private:
                self._cache.clear()
                self._advisories=None
                self._repair.records.clear()
                self._repair.history_warning=""
                self._keep_history=False
            return {"ok":True,"cache_cleared":private}

    def repair_catalogue(self):
        with self._lock:
            real_folder = self._last and not self._last.get("synthetic_demo") and self._last.get("input_type")=="folder"
            history=self._repair.history(self._selected) if real_folder else []
            return {"ok":True,"indices":list(self._repair_sources),"history":history,"history_warning":self._repair.history_warning}

    def _repair_action(self, action, *args):
        with self._lock:
            if self._state.get("status")=="running":
                return {"ok":False,"message":"Wait for the current scan to finish."}
            if not self._last or self._last.get("synthetic_demo") or self._last.get("input_type")!="folder":
                return {"ok":False,"message":"Complete a real folder scan before opening or restoring repairs."}
            try:
                if action=="open":
                    return self._repair.open(self._selected,self._repair_sources,self._last,*args)
                if action=="pack":
                    return self._repair.suggestion_pack(self._selected,*args)
                if action=="preview":
                    return self._repair.preview(self._selected,*args)
                if action=="apply":
                    result=self._repair.apply(self._selected,*args)
                elif action=="restore_preview":
                    return self._repair.restore_preview(self._selected,*args)
                elif action=="restore":
                    result=self._repair.restore(self._selected,*args)
                else:
                    return {"ok":False,"message":"Unknown repair operation."}
                # Old results are no longer current. Require a fresh scan.
                self._last=None
                self._repair_sources={}
                self._state={"status":"idle"}
                return result
            except RepairError as err:
                return {"ok":False,"message":str(err)}
            except (OSError,ValueError,RecursionError):
                return {"ok":False,"message":"Repair operation could not be completed safely."}

    def repair_open(self,index):
        return self._repair_action("open",index)
    def repair_pack(self,edit_id):
        return self._repair_action("pack",edit_id)
    def repair_preview(self,edit_id,text):
        return self._repair_action("preview",edit_id,text)
    def repair_apply(self,edit_id,preview_id,approved):
        return self._repair_action("apply",edit_id,preview_id,approved)
    def repair_restore_preview(self,record_id):
        return self._repair_action("restore_preview",record_id)
    def repair_restore(self,record_id,approved):
        return self._repair_action("restore",record_id,approved)

    def export(self, fmt):
        with self._lock:
            report=self._last
        if report is None or fmt not in {"json","html","png","pdf","summary"}:
            return {"ok":False,"message":"No completed report or unsupported format."}
        if self.window is None:
            return {"ok":False,"manual":True,"message":"Use the manual save path."}
        try:
            ext=report_extension(fmt)
            filename="SOUIE-aggregate-summary.json" if fmt=="summary" else f"SOUIE-report.{ext}"
            selected=self.window.create_file_dialog(self._dialog_type("SAVE"),save_filename=filename,file_types=(f"{ext.upper()} (*.{ext})",))
            if not selected:
                return {"ok":False,"cancelled":True}
            result=export_report(report,selected[0] if isinstance(selected,(tuple,list)) else selected,fmt,replace=False)
            return {"ok":True,"name":result.name}
        except Exception:
            return {"ok":False,"manual":True,"message":"Unable to save using the native dialog. Enter a full save path."}

    def export_path(self, fmt, raw):
        with self._lock:
            report=self._last
        if report is None or fmt not in {"json","html","png","pdf","summary"}:
            return {"ok":False,"message":"No completed report or unsupported format."}
        try:
            clean=raw.strip().strip('"')
            target=Path(clean).expanduser()
            if not target.is_absolute() or clean.startswith(("\\","//")):
                return {"ok":False,"message":"Enter a full local file path."}
            ext=report_extension(fmt)
            if target.suffix.lower()!="."+ext:
                target=target.with_suffix("."+ext)
            if not target.parent.is_dir() or target.exists() or target.is_symlink():
                return {"ok":False,"message":"Choose a new filename inside an existing local folder."}
            result=export_report(report,target,fmt,replace=False)
            return {"ok":True,"name":result.name}
        except Exception:
            return {"ok":False,"message":"Unable to save at that path."}

def self_test():
    # Isolated, no GUI, project data or permanent history; also works in a packaged executable.
    from tempfile import TemporaryDirectory
    import urllib.request
    from .reports import summary_report
    with TemporaryDirectory(prefix="souie-self-test-") as tmp:
        api=DesktopAPI(backups=Path(tmp)/"backups")
        server=DesktopServer(api).start()
        try:
            with urllib.request.urlopen(server.origin,timeout=3) as response:
                if b"SOUIE Desktop" not in response.read():return 2
            with urllib.request.urlopen(server.origin+"/app.js",timeout=3) as response:
                if b"workspace_reset" not in response.read():return 2
            result=demo_scan()
            if not result.get("synthetic_demo") or len(result["findings"])!=3:return 2
            if summary_report(result)["schema_version"]!="souie-summary-1":return 2
            return 0
        finally:server.close()

def main():
    if "--self-test" in sys.argv:
        try:return self_test()
        except Exception:return 2
    if "--version" in sys.argv:
        print(__version__);return 0
    api=DesktopAPI()
    server=DesktopServer(api).start()
    def browser_fallback():
        import webbrowser
        api.window=None
        print("SOUIE local browser fallback:",server.origin,flush=True)
        print("Use the manual project path and export path. Press Ctrl+C here to stop.",flush=True)
        opened=webbrowser.open(server.origin)
        if not opened:return 2
        try:
            if getattr(sys,"frozen",False) and sys.platform=="win32":
                # Windowed native builds cannot use Ctrl+C. A local GUI
                # supplies an explicit stop control for the browser session.
                import tkinter as tk
                root=tk.Tk();root.title("SOUIE local session")
                tk.Label(root,text="SOUIE is running in your browser.\nClose this window to stop the local engine.",padx=20,pady=16).pack()
                tk.Button(root,text="Stop local session",command=root.destroy).pack(pady=(0,12))
                root.mainloop()
            else:Event().wait()
        except KeyboardInterrupt:pass
        return 0
    try:
        if "--browser" in sys.argv:return browser_fallback()
        auto="--native-only" not in sys.argv
        try:
            import webview
        except ImportError:
            if auto:return browser_fallback()
            print("Install desktop dependencies, or use: python desktop_launcher.py --browser",file=sys.stderr)
            return 2
        try:
            window=webview.create_window("SOUIE Desktop — "+__version__+"",server.origin,width=1260,height=800,min_size=(790,590),background_color="#0b1019")
            api.window=window
            webview.start(debug=False, **({"gui":"gtk"} if sys.platform.startswith("linux") else {}))
            return 0
        except Exception:
            if auto:return browser_fallback()
            print("Native WebView initialization failed. Use --browser for the local browser fallback.",file=sys.stderr)
            return 2
    finally:
        api._cancel.set()
        server.close()

if __name__ == "__main__":
    raise SystemExit(main())
