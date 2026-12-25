"""User-approved, finding-linked local source editing.

No commands, imported code execution or automatic write on scan. Source and
diff text are confined to the local editor, never added to exported reports.
"""
from __future__ import annotations
import ast
import codecs
from dataclasses import dataclass
from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import tempfile

from .rules import _callee, JS_SUFFIX, RULE_MAP
from .patching import extended_suggestion, check_draft, SUGGESTION_IDS
from .frameworks import clean_jsonc
from .scriptlex import lex_script, for_path

MAX_EDIT_BYTES = 256 * 1024
MAX_LINES = 6000
MAX_DIFF_LINES = 2400
MAX_DIFF_BYTES = 512 * 1024
MAX_BACKUP_HISTORY=100
MAX_BACKUP_VISITS=600
MAX_PACK_FINDINGS=12

class RepairError(Exception):
    """User-safe error with no snippets or source literals."""

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _reparse(st):
    return bool(getattr(st,"st_file_attributes",0)&0x400)

def checked_path(root: Path, relative: str) -> Path:
    # relative comes from the private scan inventory, not from a request path.
    p=PurePosixPath(relative)
    if not relative or p.is_absolute() or "\\" in relative or ":" in relative or any(x in ("",".","..") for x in relative.split("/")):
        raise RepairError("Source path is not a normal project-relative file.")
    try:
        if root.is_symlink() or _reparse(root.lstat()) or not root.is_dir() or root.resolve(strict=True)!=root:
            raise RepairError("The selected project directory changed. Re-select and scan it.")
        current=root
        for component in p.parts:
            current=current/component
            st=current.lstat()
            if stat.S_ISLNK(st.st_mode) or _reparse(st):
                raise RepairError("Links and reparse points cannot be edited.")
        resolved=current.resolve(strict=True)
        st=current.lstat()
        if resolved!=current or not resolved.is_relative_to(root) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
            raise RepairError("Only regular, non-linked files inside the selected folder can be edited.")
        return current
    except (OSError,ValueError,RuntimeError):
        raise RepairError("Source file is missing or cannot be safely opened.") from None

def read_file(root, relative):
    p=checked_path(root,relative)
    try:
        before=p.lstat()
        if before.st_size>MAX_EDIT_BYTES:raise RepairError("Repair Studio supports files up to 256 KiB.")
        fd=os.open(p,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0))
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if (st.st_dev,st.st_ino)!=(before.st_dev,before.st_ino) or not stat.S_ISREG(st.st_mode):
                raise RepairError("Source file changed while opening. Re-scan it.")
            raw=f.read(MAX_EDIT_BYTES+1)
        if len(raw)>MAX_EDIT_BYTES:raise RepairError("Source file exceeds the editor limit.")
        if checked_path(root,relative).lstat().st_ino!=st.st_ino:
            raise RepairError("Source file changed while opening. Re-scan it.")
        return p,raw,st
    except OSError:
        raise RepairError("Unable to read the selected source file.") from None

def decode(raw):
    try:text=raw.decode("utf-8-sig")
    except UnicodeDecodeError:raise RepairError("Only UTF-8 text source files are editable.") from None
    if any(ord(c)<32 and c not in "\r\n\t" for c in text):
        raise RepairError("File contains unsupported control characters.")
    rest=text.replace("\r\n","")
    if "\r" in rest or ("\r\n" in text and "\n" in rest):
        raise RepairError("Mixed or unsupported line endings: edit externally to preserve the file.")
    text=text.replace("\r\n","\n")
    if len(text.split("\n"))>MAX_LINES:
        raise RepairError("File exceeds the 6,000-line editor limit.")
    return text,raw.startswith(codecs.BOM_UTF8),"\r\n" if b"\r\n" in raw else "\n"

def encode(text, bom, newline):
    if not isinstance(text,str) or "\r" in text or any(ord(c)<32 and c not in "\n\t" for c in text) or len(text.split("\n"))>MAX_LINES:
        raise RepairError("Draft contains unsupported characters or exceeds editor limits.")
    try:raw=(codecs.BOM_UTF8 if bom else b"")+text.replace("\n",newline).encode("utf-8")
    except UnicodeError:raise RepairError("Draft is not valid UTF-8.") from None
    if len(raw)>MAX_EDIT_BYTES:raise RepairError("Draft exceeds the 256 KiB editor limit.")
    return raw

def validate_draft(path,text,original=None):
    # Parse only; never import/execute the source.
    try:
        if path.suffix.lower()==".py":
            ast.parse(text,filename="<draft>")
            return "Python syntax parsed successfully; runtime not tested."
        if path.suffix.lower() in {".json",".jsonc"}:
            json.loads(clean_jsonc(text) if path.suffix.lower()==".jsonc" else text)
            return "JSON/JSONC syntax parsed successfully; semantics not tested."
        if path.suffix.lower() in JS_SUFFIX and path.suffix.lower() not in {".vue",".svelte"}:
            current=lex_script(text,jsx=for_path(str(path)))
            if current.issue:
                if original is not None and lex_script(original,jsx=for_path(str(path))).issue:
                    return "Lexical check remains incomplete; full language syntax validation is not implemented. Test externally."
                raise RepairError("Draft has a new lexical or delimiter issue near line "+str(current.line)+". Review the edit before saving.")
            return "JS/TS lexical and delimiter checks completed. Full compiler syntax validation is not implemented; test externally."
    except (SyntaxError,json.JSONDecodeError,ValueError,RecursionError):
        raise RepairError("Draft has a syntax or parser error. Fix it before previewing changes.") from None
    return "Syntax validation is not implemented for this language. Review and test the change separately."

def suggested_text(text,finding):
    """Exact-span candidate suggestions; edits remain explicitly user approved."""
    rid=finding["rule_id"]
    if rid not in {"PY-001","PY-002"}:
        return extended_suggestion(text,finding)
    try:tree=ast.parse(text,filename="<source>")
    except (SyntaxError,ValueError,RecursionError):return None
    matches=[]
    for n in ast.walk(tree):
        if not isinstance(n,ast.Call) or n.lineno!=finding["line"]:continue
        call=_callee(n.func)
        if rid=="PY-001":
            if call!="app.run":continue
            key,old,new="debug",True,"False"
            note="Disable the literal debug flag. Review development and production settings separately."
        else:
            if not re.fullmatch(r"(requests|httpx)\.(get|post|put|patch|delete|head|request|Client|AsyncClient)",call):continue
            key,old,new="verify",False,"True"
            note="Enable certificate verification. A deployment using private certificates may also need a trusted CA configuration."
        for kw in n.keywords:
            if kw.arg==key and isinstance(kw.value,ast.Constant) and kw.value.value is old:
                v=kw.value
                if v.lineno==v.end_lineno and ast.get_source_segment(text,v)==str(old):
                    matches.append((v,new,note))
    if len(matches)!=1:return None
    v,new,note=matches[0]
    lines=text.splitlines(keepends=True)
    line=lines[v.lineno-1].encode("utf-8")
    # AST column offsets count UTF-8 bytes, preserving non-ASCII text.
    lines[v.lineno-1]=(line[:v.col_offset]+new.encode()+line[v.end_col_offset:]).decode("utf-8")
    return {"text":"".join(lines),"description":note,"kind":"literal_change"}

def backup_root():
    if os.name=="nt":
        base=Path(os.environ.get("LOCALAPPDATA",str(Path.home()/"AppData"/"Local")))
        if not base.is_absolute():base=Path.home()/"AppData"/"Local"
        return base/"SOUIE"/"repair-backups"
    base=Path(os.environ.get("XDG_DATA_HOME",str(Path.home()/".local"/"share")))
    if not base.is_absolute():base=Path.home()/".local"/"share"
    return base/"souie"/"repair-backups"

def _write_new(path,data,mode=0o600):
    with path.open("xb") as f:
        try:os.chmod(path,mode)
        except OSError:pass
        f.write(data);f.flush();os.fsync(f.fileno())

def write_atomic(root,relative,expected,new_bytes,expected_inode=None):
    p,raw,st=read_file(root,relative)
    if digest(raw)!=expected or (expected_inode is not None and (st.st_dev,st.st_ino)!=expected_inode):
        raise RepairError("Source changed outside SOUIE. Re-scan before editing or restoring.")
    if not st.st_mode&stat.S_IWUSR:
        raise RepairError("Source file is read-only.")
    fd,tmp=tempfile.mkstemp(prefix=".souie-edit-",dir=p.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(new_bytes);f.flush();os.fsync(f.fileno())
        os.chmod(tmp,stat.S_IMODE(st.st_mode))
        _,latest,latest_st=read_file(root,relative)
        if digest(latest)!=expected or (latest_st.st_dev,latest_st.st_ino)!=(st.st_dev,st.st_ino):
            raise RepairError("Source changed during save. The requested change was not applied.")
        os.replace(tmp,p)
    except OSError:
        raise RepairError("Unable to replace source safely. Check permissions and open editors.") from None
    finally:
        Path(tmp).unlink(missing_ok=True)

def complete_diff(original,draft):
    lines=[];total=0;added=0;removed=0
    # Complete diff or no apply. Never approve unseen/truncated edits.
    for index,line in enumerate(difflib.unified_diff(original.splitlines(keepends=True),draft.splitlines(keepends=True),fromfile="original",tofile="draft",n=3)):
        total+=len(line.encode("utf-8"))
        if total>MAX_DIFF_BYTES or len(lines)>=MAX_DIFF_LINES:
            raise RepairError("Change is too large for a complete preview. Make smaller edits.")
        if index>1 and line.startswith("+"):added+=1
        if index>1 and line.startswith("-"):removed+=1
        lines.append(line.rstrip("\n"))
        if not line.endswith("\n"):lines.append("\\ No newline at end of file")
    return lines,added,removed

@dataclass
class Edit:
    id:str
    root:Path
    relative:str
    original:bytes
    text:str
    bom:bool
    newline:str
    identity:tuple
    finding:dict
    related:tuple=()
    preview_id:str|None=None
    draft:bytes|None=None

class RepairStudio:
    def __init__(self,backups=None):
        self.backups=Path(backups) if backups is not None else backup_root()
        self.edit=None
        self.records=[]
        self.history_warning=""
    def discard(self):
        self.edit=None
    def open(self,root,sources,report,index):
        self.edit=None
        if not report or report.get("synthetic_demo") or report.get("input_type")!="folder" or root is None:
            raise RepairError("Repair Studio requires a real local folder scan. ZIP files and the demo stay read-only.")
        if not 0<=index<len(report["findings"]) or index not in sources:
            raise RepairError("This finding has no safe editable source mapping. Re-scan the local folder.")
        relative,original_hash=sources[index]
        p,raw,st=read_file(root,relative)
        if digest(raw)!=original_hash:
            raise RepairError("The file has changed since verification. Scan again before opening it.")
        text,bom,newline=decode(raw)
        finding=report["findings"][index]
        related=tuple(f for j,f in enumerate(report["findings"]) if j in sources and sources[j]==(relative,original_hash))
        self.edit=Edit(secrets.token_urlsafe(18),root,relative,raw,text,bom,newline,(st.st_dev,st.st_ino),finding,related)

        return {"ok":True,"edit_id":self.edit.id,"source":text,"path":relative,"finding":finding,
                "line":finding["line"],"suggestion":suggested_text(text,finding),"related_count":len(related)}
    def _get(self,edit_id,root):
        e=self.edit
        if e is None or e.id!=edit_id or e.root!=root:
            raise RepairError("The editing session is no longer active. Reopen the finding.")
        return e
    def suggestion_pack(self,root,edit_id):
        """Compose narrow disjoint suggestions in memory; never writes source."""
        e=self._get(edit_id,root)
        _,raw,st=read_file(root,e.relative)
        if digest(raw)!=digest(e.original) or (st.st_dev,st.st_ino)!=e.identity:
            raise RepairError("Source changed outside SOUIE. Re-scan before building a draft.")
        proposed=[]
        seen=set()
        eligible=[f for f in e.related if f["rule_id"] in SUGGESTION_IDS]
        for f in eligible[:MAX_PACK_FINDINGS]:
            try:candidate=suggested_text(e.text,f)
            except (RecursionError,ValueError,MemoryError):candidate=None
            if not candidate or candidate["text"]==e.text:continue
            other=candidate["text"]
            a=0
            while a<min(len(e.text),len(other)) and e.text[a]==other[a]:a+=1
            tail=0
            while tail<min(len(e.text),len(other))-a and e.text[len(e.text)-1-tail]==other[len(other)-1-tail]:tail+=1
            b=len(e.text)-tail
            replacement=other[a:len(other)-tail if tail else len(other)]
            marker=(a,b,replacement)
            if marker in seen:continue
            seen.add(marker)
            proposed.append((a,b,replacement,{"rule_id":f["rule_id"],"line":f["line"],"description":candidate["description"]}))
        # Refuse every overlapping span rather than guessing order.
        accepted=[]
        for i,item in enumerate(proposed):
            a,b=item[:2]
            if any(j!=i and (a<other[1] and other[0]<b or a==other[0]) for j,other in enumerate(proposed)):continue
            accepted.append(item)
        if not accepted:raise RepairError("No unambiguous combined suggestions for this file. Review it manually.")
        draft=e.text
        for a,b,new,_ in sorted(accepted,key=lambda x:x[0],reverse=True):draft=draft[:a]+new+draft[b:]
        encode(draft,e.bom,e.newline)
        return {"ok":True,"text":draft,"count":len(accepted),"remaining":max(0,len(e.related)-len(accepted)),
                "candidates":[row[3] for row in accepted],
                "message":"Review every proposed change and the complete diff. Nothing has been saved."}

    def preview(self,root,edit_id,text):
        e=self._get(edit_id,root)
        e.preview_id=None;e.draft=None
        p,raw,st=read_file(root,e.relative)
        if digest(raw)!=digest(e.original) or (st.st_dev,st.st_ino)!=e.identity:
            raise RepairError("Source changed outside SOUIE. Re-scan before editing.")
        new=encode(text,e.bom,e.newline)
        if new==e.original:raise RepairError("No changes to preview.")
        validation=validate_draft(p,text,e.text)
        review=check_draft(e.relative,e.text,text,e.finding["rule_id"])
        lines,added,removed=complete_diff(e.text,text)
        e.preview_id=secrets.token_urlsafe(18);e.draft=new
        return {"ok":True,"preview_id":e.preview_id,"diff":lines,"additions":added,"deletions":removed,"validation":validation,"review":review}
    def apply(self,root,edit_id,preview_id,approved):
        e=self._get(edit_id,root)
        if not approved or not e.preview_id or e.preview_id!=preview_id or e.draft is None:
            raise RepairError("Preview the exact draft and explicitly approve the change first.")
        if len(self.records)>=100:
            raise RepairError("Session repair limit reached. Restart SOUIE; existing backups are preserved.")
        p,raw,st=read_file(root,e.relative)
        if digest(raw)!=digest(e.original) or (st.st_dev,st.st_ino)!=e.identity:
            raise RepairError("Source changed outside SOUIE. Re-scan before editing.")
        # Avoid leaving a backup of source inside the scanned tree, e.g. when scanning a home directory.
        if self.backups.resolve().is_relative_to(root):
            raise RepairError("Backup directory would be inside this project. Select a narrower project folder.")
        try:
            self.backups.mkdir(mode=0o700,parents=True,exist_ok=True)
            if self.backups.is_symlink() or _reparse(self.backups.lstat()):
                raise RepairError("Backup storage is linked; source was not changed.")
            directory=Path(tempfile.mkdtemp(prefix="repair-",dir=self.backups))
            before=digest(raw);after=digest(e.draft)
            record={"format":2,"id":directory.name,"root":str(root),"path":e.relative,"rule_id":e.finding["rule_id"],
                    "title":e.finding["title"],"created_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "before":before,"after":after,"restored":False,"backup":str(directory/"original.bin")}
            _write_new(directory/"original.bin",raw)
            _write_new(directory/"metadata.json",json.dumps({**record,"mode":stat.S_IMODE(st.st_mode)},indent=2).encode("utf-8"))
        except OSError:
            raise RepairError("Backup could not be created. No change was applied.") from None
        try:write_atomic(root,e.relative,before,e.draft,e.identity)
        except RepairError:
            raise RepairError("Save failed or the file changed. Original backup retained at "+str(directory/"original.bin")) from None
        # Only a successfully saved change gets an applied marker. A crash
        # between replacement and marking leaves the original backup intact
        # but requires manual recovery instead of automatic resume.
        warning=""
        try:_write_new(directory/"applied",after.encode("ascii"))
        except OSError:warning="Original backup retained, but the persistent history marker could not be saved. Keep this session open for restore."
        self.records.append(record)
        self.edit=None
        return {"ok":True,"path":e.relative,"rule_id":e.finding["rule_id"],"backup":record["backup"],"id":record["id"],"warning":warning}
    @staticmethod
    def _bounded_regular(path,limit):
        try:
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or _reparse(st) or st.st_nlink!=1 or st.st_size>limit:
                raise RepairError("Backup metadata or source is unavailable.")
            fd=os.open(path,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0))
            with os.fdopen(fd,"rb") as f:
                got=os.fstat(f.fileno())
                if (got.st_dev,got.st_ino)!=(st.st_dev,st.st_ino) or not stat.S_ISREG(got.st_mode):
                    raise RepairError("Backup metadata or source changed.")
                data=f.read(limit+1)
            if len(data)>limit:raise RepairError("Backup metadata or source exceeds the limit.")
            return data
        except OSError:raise RepairError("Backup metadata or source is unavailable.") from None

    def _directory(self,record_id):
        if not isinstance(record_id,str) or not re.fullmatch(r"repair-[a-zA-Z0-9_-]{6,64}",record_id):
            raise RepairError("Invalid backup identifier.")
        try:
            if self.backups.is_symlink() or _reparse(self.backups.lstat()) or not self.backups.is_dir():
                raise RepairError("Backup storage is unavailable or linked.")
            directory=self.backups/record_id
            if directory.is_symlink() or not directory.is_dir() or _reparse(directory.lstat()) or directory.resolve().parent!=self.backups.resolve():
                raise RepairError("Backup directory is unavailable or linked.")
            return directory
        except OSError:raise RepairError("Backup directory is unavailable.") from None

    def _persistent_record(self,root,record_id):
        if root is None:return None
        directory=self._directory(record_id)
        try:r=json.loads(self._bounded_regular(directory/"metadata.json",16*1024))
        except (ValueError,UnicodeError,RecursionError):raise RepairError("Backup metadata could not be read.") from None
        # Legacy backups are kept on disk but are not silently treated as
        # committed v0.9 records.
        if not isinstance(r,dict) or r.get("format")!=2 or r.get("root")!=str(root):return None
        if r.get("id")!=record_id or r.get("rule_id") not in RULE_MAP or not isinstance(r.get("path"),str) or len(r["path"])>4096 or not isinstance(r.get("created_at"),str) or len(r["created_at"])>64:
            raise RepairError("Backup metadata is invalid.")
        if any(not isinstance(r.get(k),str) or not re.fullmatch(r"[a-f0-9]{64}",r[k]) for k in ("before","after")):
            raise RepairError("Backup content identifiers are invalid.")
        if self._bounded_regular(directory/"applied",64)!=r["after"].encode("ascii"):raise RepairError("Backup has no matching committed marker.")
        restored=False
        if (directory/"restored").exists() or (directory/"restored").is_symlink():
            if self._bounded_regular(directory/"restored",64)!=r["before"].encode("ascii"):raise RepairError("Backup restore marker is invalid.")
            restored=True
        r["restored"]=restored
        r["backup"]=str(directory/"original.bin") # never trust a path from metadata
        r["title"]=RULE_MAP[r["rule_id"]].title
        return r

    def history(self,root):
        self.history_warning=""
        if root is None:return []
        records={r["id"]:r for r in self.records if r["root"]==str(root)}
        if self.backups.exists():
            try:
                if self.backups.is_symlink() or _reparse(self.backups.lstat()) or not self.backups.is_dir():
                    raise RepairError("Linked or unavailable backup store.")
                with os.scandir(self.backups) as entries:
                    for n,entry in enumerate(entries):
                        if n>=MAX_BACKUP_VISITS:
                            self.history_warning="Backup discovery limit reached; older backups are retained on disk."
                            break
                        if not entry.name.startswith("repair-") or entry.name in records:continue
                        try:r=self._persistent_record(root,entry.name)
                        except RepairError:continue
                        if r:records[r["id"]]=r
            except (OSError,RepairError):
                self.history_warning="Persistent backup history is unavailable. Existing backups have not been removed."
        rows=sorted(records.values(),key=lambda r:(r["created_at"],r["id"]),reverse=True)[:MAX_BACKUP_HISTORY]
        return [{k:r[k] for k in ("id","path","rule_id","title","created_at","backup","restored")} for r in rows]

    def _restore_data(self,root,record_id):
        if root is None or self.backups.resolve().is_relative_to(root):
            raise RepairError("Select the original local project and a backup outside it.")
        r=next((r for r in self.records if r["id"]==record_id and r["root"]==str(root)),None)
        if r is None:r=self._persistent_record(root,record_id)
        if not r or r["restored"]:raise RepairError("No active committed backup for this project.")
        directory=self._directory(record_id)
        data=self._bounded_regular(directory/"original.bin",MAX_EDIT_BYTES)
        if digest(data)!=r["before"]:raise RepairError("Backup contents changed. Restore refused.")
        return r,data,directory

    def restore_preview(self,root,record_id):
        r,data,_=self._restore_data(root,record_id)
        _,current,_=read_file(root,r["path"])
        if digest(current)!=r["after"]:raise RepairError("The saved file has changed since this repair. Restore refused.")
        before,_,_=decode(current);after,_,_=decode(data)
        lines,added,removed=complete_diff(before,after)
        return {"ok":True,"diff":lines,"additions":added,"deletions":removed}

    def restore(self,root,record_id,approved):
        if not approved:raise RepairError("Explicit approval is required to restore a backup.")
        r,data,directory=self._restore_data(root,record_id)
        write_atomic(root,r["path"],r["after"],data)
        r["restored"]=True
        warning=""
        try:_write_new(directory/"restored",r["before"].encode("ascii"))
        except OSError:warning="File restored; the history marker could not be saved. Older backup is retained."
        if not any(x["id"]==record_id for x in self.records):self.records.append(r)
        self.edit=None
        return {"ok":True,"path":r["path"],"rule_id":r["rule_id"],"warning":warning}
