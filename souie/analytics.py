"""Private, bounded local scan summaries. No source or credentials are stored."""
from __future__ import annotations
from collections import Counter
from pathlib import Path
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import sys
import time

MAX_HISTORY=60
MAX_FINDINGS=1000
MAX_RECORD_BYTES=128_000
REVIEW_STATES=("unreviewed","needs_fix","reviewed","likely_false_positive")
SEVERITIES=("critical","high","medium","low","informational")

class HistoryError(Exception):
    pass

def peak_memory_mib():
    """Process lifetime peak RSS/working set, not a scan-exclusive RAM estimate."""
    try:
        if sys.platform=="win32":
            import ctypes
            from ctypes import wintypes
            class Counters(ctypes.Structure):
                _fields_=[("cb",wintypes.DWORD),("PageFaultCount",wintypes.DWORD)]+[(n,ctypes.c_size_t) for n in
                    ("PeakWorkingSetSize","WorkingSetSize","QuotaPeakPagedPoolUsage","QuotaPagedPoolUsage",
                     "QuotaPeakNonPagedPoolUsage","QuotaNonPagedPoolUsage","PagefileUsage","PeakPagefileUsage")]
            get_handle=ctypes.windll.kernel32.GetCurrentProcess
            get_handle.restype=wintypes.HANDLE
            get_info=ctypes.windll.psapi.GetProcessMemoryInfo
            get_info.argtypes=[wintypes.HANDLE,ctypes.POINTER(Counters),wintypes.DWORD]
            get_info.restype=wintypes.BOOL
            counters=Counters()
            counters.cb=ctypes.sizeof(counters)
            if not get_info(get_handle(),ctypes.byref(counters),counters.cb):return None
            return round(counters.PeakWorkingSetSize/1024**2,1)
        import resource
        peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(peak/(1024**2 if sys.platform=="darwin" else 1024),1)
    except (ImportError,OSError,AttributeError,ValueError):
        return None

def _hash(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(",",":")).encode()).hexdigest()

def project_key(path):
    return _hash(os.path.normcase(str(Path(path).absolute())))

def review_counts(report):
    counts={k:0 for k in REVIEW_STATES}
    for f in report["findings"]:
        state=f.get("review",{}).get("status","unreviewed")
        counts[state if state in counts else "unreviewed"]+=1
    return counts

def summarize(report,path):
    # Fingerprints are for SAME finding location comparisons only. A changed
    # line may appear as a new location; disappearance is not proof of a fix.
    stats=report["stats"]
    return {
        "id":report["scan_id"],"project_key":project_key(path) if path is not None else "demo",
        "project":report["project"],"created_at":report["created_at"],"order":report["scan_order"],
        "version":report["engine_version"],"schema":report["schema_version"],"mode":report["mode"],
        "input_type":report["input_type"],"score":report["score"],"coverage":report["coverage"],
        "score_scope":report.get("score_scope","withheld"),"complete":stats["scan_complete_within_scope"],
        "inventory_complete":stats.get("inventory_complete",True),
        "scope_key":_hash([(c["id"],c.get("files_checked",0),c.get("files_unchecked",0)) for c in report["controls"]]),
        "files":stats["files_analyzed"],"bytes":stats["bytes_read"],"duration_ms":stats["duration_ms"],
        "peak_process_mib":stats.get("peak_process_mib"),"findings":len(report["findings"]),
        "severity":{k:report["severity"].get(k,0) for k in SEVERITIES},
        "reviews":review_counts(report),"advisory_matches":len(report.get("dependencies",{}).get("matches",[])),
        "locations":sorted({_hash([f["rule_id"],f["path"],f["line"]]) for f in report["findings"][:MAX_FINDINGS]}),
        "demo":bool(report.get("synthetic_demo"))
    }

def public_summary(summary):
    return {k:v for k,v in summary.items() if k not in {"locations","scope_key"}}

def compare(current,previous):
    if current["project_key"]!=previous["project_key"] or current["demo"] or previous["demo"]:
        return {"comparable":False,"reason":"Choose a saved scan from the same real project."}
    if (current["version"],current["schema"],current["mode"],current["input_type"])!=(previous["version"],previous["schema"],previous["mode"],previous["input_type"]):
        return {"comparable":False,"reason":"Different engine versions, modes or input types are not directly comparable."}
    if not current["complete"] or not previous["complete"]:
        return {"comparable":False,"reason":"One scan has incomplete static evidence. Location and score deltas are withheld."}
    a=set(current["locations"]);b=set(previous["locations"])
    same_scope=current["scope_key"]==previous["scope_key"] and current["coverage"]==previous["coverage"]
    score_delta=current["score"]-previous["score"] if same_scope and current["score"] is not None and previous["score"] is not None else None
    return {"comparable":True,"reason":"Same rule version and complete supported scope. Locations may shift after edits; not seen does not mean repaired.",
            "new":len(a-b),"not_seen":len(b-a),"unchanged":len(a&b),
            "score_delta":score_delta,"coverage_delta":current["coverage"]-previous["coverage"],
            "score_comparable":bool(same_scope and score_delta is not None)}

class HistoryStore:
    def __init__(self,directory):
        self.directory=Path(directory)
        self.path=self.directory/"scan-history.sqlite3"

    def _connect(self,create=False):
        try:
            if self.directory.is_symlink() or self.path.is_symlink():
                raise HistoryError("History storage is a link. No change was made.")
            if not self.path.exists() and not create:return None
            if self.path.exists() and (not self.path.is_file() or self.path.stat().st_size>32*1024**2):
                raise HistoryError("Local history exceeds its supported storage limit.")
            self.directory.mkdir(parents=True,exist_ok=True,mode=0o700)
            conn=sqlite3.connect(self.path,timeout=3)
            try:
                if os.name!="nt":os.chmod(self.path,0o600)
                conn.execute("PRAGMA secure_delete=ON")
                conn.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, scan_order INTEGER NOT NULL, payload TEXT NOT NULL)")
                conn.commit()
            except Exception:
                conn.close();raise
            return conn
        except (sqlite3.Error,OSError) as e:
            raise HistoryError("Local scan history is unavailable. Scanning remains available.") from e

    def list(self):
        conn=self._connect()
        if conn is None:return []
        try:
            with closing(conn):
                rows=conn.execute("SELECT payload FROM scans ORDER BY scan_order DESC LIMIT ?",(MAX_HISTORY,)).fetchall()
                result=[]
                for (body,) in rows:
                    if len(body.encode("utf-8"))>MAX_RECORD_BYTES:raise HistoryError("A history record is too large.")
                    r=json.loads(body)
                    if not isinstance(r,dict) or not all(k in r for k in ("id","project_key","project","locations","scope_key","reviews","version","schema","mode","complete","order","score","coverage","findings","severity","input_type","demo","created_at","files","bytes","duration_ms","peak_process_mib","score_scope")):
                        raise HistoryError("A local history record is unreadable.")
                    if not isinstance(r["locations"],list) or len(r["locations"])>MAX_FINDINGS or not all(isinstance(x,str) and len(x)==64 for x in r["locations"]):
                        raise HistoryError("A history record contains invalid location metadata.")
                    result.append(r)
                return result
        except (sqlite3.Error,ValueError,TypeError,AttributeError,UnicodeError):
            raise HistoryError("Local history could not be read. No scan data was changed.") from None

    def save(self,summary,project_path):
        if summary["demo"]:raise HistoryError("Practice scans are not saved to real project history.")
        if Path(project_path).is_dir() and self.directory.resolve().is_relative_to(Path(project_path).resolve()):
            raise HistoryError("History storage lies inside this project. Select a narrower source folder.")
        body=json.dumps(summary,ensure_ascii=True,separators=(",",":"))
        if len(body.encode())>MAX_RECORD_BYTES:raise HistoryError("This scan summary exceeds the history limit.")
        conn=self._connect(True)
        try:
            with closing(conn),conn:
                conn.execute("INSERT INTO scans VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                             (summary["id"],summary["order"],body))
                conn.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY scan_order DESC LIMIT ?)",(MAX_HISTORY,))
        except sqlite3.Error:raise HistoryError("Could not save local scan summary.") from None

    def delete(self,scan_id):
        conn=self._connect()
        if conn is None:return False
        try:
            with closing(conn),conn:
                result=conn.execute("DELETE FROM scans WHERE id=?",(scan_id,))
                return result.rowcount>0
        except sqlite3.Error:raise HistoryError("Could not remove the saved scan.") from None

    def clear(self):
        conn=self._connect()
        if conn is None:return
        try:
            with closing(conn),conn:conn.execute("DELETE FROM scans")
        except sqlite3.Error:raise HistoryError("Could not clear saved scans.") from None
