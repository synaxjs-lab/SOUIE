"""Bounded, read-only folder/ZIP scanner. No network and never executes input."""
from __future__ import annotations
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import os
import hashlib
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import time
import zipfile
from typing import Callable

from . import __version__
from .dependencies import DependencyInventory, dependency_file
from .analytics import peak_memory_mib
from .frameworks import FrameworkReview
from .scan_cache import ScanCache
from .repair import MAX_EDIT_BYTES, MAX_LINES
from .rules import RULES, GAPS, analyze_text, analyze_manifest, supported, kind, applicable_rule_ids, LOCK_NAMES

class ScanError(Exception):
    """A safe, source-content-free error."""
class ScanCancelled(ScanError):
    pass

@dataclass(frozen=True)
class Limits:
    entries: int
    files: int
    file_bytes: int
    total_bytes: int
    findings: int

MODES = {
    "quick": Limits(4000, 350, 256 * 1024, 12 * 1024**2, 300),
    "standard": Limits(12000, 1500, 1024**2, 48 * 1024**2, 1000),
    "deep": Limits(24000, 3500, 1024**2, 96 * 1024**2, 1000),
}
IGNORED = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".cache", "coverage", ".idea", "target", ".gradle"}
ZIP_MAX = 80 * 1024**2
ZIP_CD_MAX = 4 * 1024**2
ZIP_ENTRIES_MAX = 12000
LANG = {".py":"Python", ".js":"JavaScript", ".jsx":"JavaScript", ".mjs":"JavaScript", ".cjs":"JavaScript", ".ts":"TypeScript", ".tsx":"TypeScript", ".html":"HTML", ".htm":"HTML", ".css":"CSS", ".json":"JSON", ".jsonc":"JSONC", ".sql":"SQL", ".yml":"YAML", ".yaml":"YAML", ".md":"Markdown", ".toml":"TOML", ".vue":"Vue", ".svelte":"Svelte"}

def safe_label(name: str) -> str:
    return "".join(c if c.isprintable() and c not in "\u202e\u202d\u2066\u2067\u2068\u2069" else "?" for c in name)[:200] or "Project"

def _safe_zip_name(name: str) -> bool:
    if "\\" in name or name.startswith("/") or ":" in name or "\x00" in name or len(name) > 512:
        return False
    return all(p not in ("", ".", "..") for p in name.rstrip("/").split("/"))

def _ignored(path: str) -> bool:
    return any(p.lower() in IGNORED for p in PurePosixPath(path).parts)

def _zip_preflight(p: Path) -> None:
    """Bound central directory parsing and reject ZIP64/multi-disk archives."""
    size = p.stat().st_size
    if size > ZIP_MAX or size < 22:
        raise ScanError("ZIP archive is empty, invalid, or exceeds the 80 MiB input limit.")
    with p.open("rb") as f:
        f.seek(max(0, size - 65557))
        tail = f.read(65557)
    # Find an EOCD record with a matching comment length, not a signature embedded in a comment.
    offset = len(tail)
    while True:
        offset = tail.rfind(b"PK\x05\x06", 0, offset)
        if offset < 0:
            raise ScanError("ZIP directory record not found.")
        if len(tail)-offset >= 22:
            vals = struct.unpack("<4s4H2LH", tail[offset:offset+22])
            if offset + 22 + vals[-1] == len(tail):
                break
    _, disk, cd_disk, disk_count, count, cd_bytes, cd_start, _ = vals
    absolute_eocd = size - len(tail) + offset
    if (disk or cd_disk or disk_count != count or count > ZIP_ENTRIES_MAX or
            cd_bytes > ZIP_CD_MAX or cd_start + cd_bytes > absolute_eocd):
        raise ScanError("ZIP directory exceeds supported limits or uses an unsupported format.")

def scan(source: str | Path, mode: str = "standard", progress: Callable[[dict], None] | None = None,
         cancelled: Callable[[], bool] | None = None, limits: Limits | None = None,
         repair_sources: dict | None = None, advisories=None, cache: ScanCache | None = None) -> dict:
    if mode not in MODES:
        raise ScanError("Unknown scan mode.")
    limit = limits or MODES[mode]
    started = time.monotonic()
    progress = progress or (lambda _: None)
    cancelled = cancelled or (lambda: False)
    path = Path(source).expanduser()
    try:
        root_stat=path.lstat()
    except OSError:
        raise ScanError("Select an existing local folder or ZIP archive.")
    if path.is_symlink() or bool(getattr(root_stat,"st_file_attributes",0)&0x400):
        raise ScanError("Select a regular folder or ZIP, not a symbolic link or reparse point.")
    if path.is_dir() and path.resolve().parent==path.resolve():
        raise ScanError("Select a project folder rather than the root of a drive or filesystem.")
    is_zip = path.is_file() and path.suffix.lower() == ".zip"
    if not is_zip and not path.is_dir():
        raise ScanError("Select a project folder or a ZIP archive.")
    dependencies = DependencyInventory()
    frameworks = FrameworkReview()
    counts: Counter = Counter()
    langs: Counter = Counter()
    found: list[dict] = []
    private_sources = {}
    if repair_sources is not None:
        repair_sources.clear()
    reviewed: Counter = Counter()
    missed: Counter = Counter()
    diagnostics: list[dict] = []
    diagnostic_total=0
    findings_truncated=False
    all_paths: set[str] = set()
    items: list[tuple[str, object, int]] = []
    inventory_complete = True
    scan_complete = True
    bytes_read = 0
    cache_hits=0
    cache_misses=0
    analysis_time=0.0
    inventory_time=0.0

    def check_cancel():
        if cancelled():
            raise ScanCancelled("Analysis cancelled.")

    def diagnostic(name,reason,rule_ids=(),line=None):
        nonlocal diagnostic_total
        diagnostic_total+=1
        if len(diagnostics)<200:
            diagnostics.append({"path":safe_label(name),"reason":reason,"line":line,"affected_controls":len(rule_ids)})

    def mark_skip(name: str, reason: str, uncertain: bool = True):
        nonlocal scan_complete
        counts[reason] += 1
        if uncertain and (dependency_file(name) or supported(name)):
            frameworks.limited = True
        if uncertain and dependency_file(name):
            dependencies.partial = True
        if uncertain and supported(name):
            scan_complete = False
            # Be conservative about all controls when a supported file cannot be read.
            ids=applicable_rule_ids(name)
            missed.update(ids)
            diagnostic(name,reason,ids)
        elif uncertain and dependency_file(name):
            diagnostic(name,reason)

    def add_item(name: str, locator: object, size: int):
        nonlocal inventory_complete
        if _ignored(name):
            counts["excluded"] += 1
            return
        if name in all_paths:
            raise ScanError("Archive contains duplicate file paths.")
        all_paths.add(name)
        if PurePosixPath(name).name in LOCK_NAMES and not dependency_file(name):
            counts["inventory_only"] += 1
            dependencies.unsupported_locks += 1
            return
        if not supported(name) and not dependency_file(name):
            counts["unsupported"] += 1
            return
        # Candidate descriptors are bounded by the inventory entry limit. Rank
        # deterministically before selecting the bounded analysis set.
        items.append((name, locator, size))

    def folder_inventory(root: Path):
        nonlocal inventory_complete
        # Stream entries and cap total visits. No follow-links. Do not read outside the selected tree.
        stack = [root]
        entries = 0
        while stack:
            check_cancel()
            folder = stack.pop()
            try:
                with os.scandir(folder) as ds:
                    for ent in ds:
                        entries += 1
                        if entries > limit.entries:
                            inventory_complete = False
                            counts["entry_limit"] += 1
                            diagnostic(folder.relative_to(root).as_posix(),"entry_limit")
                            return
                        check_cancel()
                        p = Path(ent.path)
                        name = p.relative_to(root).as_posix()
                        if _ignored(name):
                            counts["excluded"] += 1
                            continue
                        try:
                            # Windows junction/reparse points are skipped too.
                            st = ent.stat(follow_symlinks=False)
                            reparse = bool(getattr(st, "st_file_attributes", 0) & 0x400)
                            if ent.is_symlink() or reparse:
                                mark_skip(name,"links")
                                if not supported(name) and not dependency_file(name):
                                    inventory_complete = False
                                    diagnostic(name,"uninspected_link_or_junction")
                                continue
                            if stat.S_ISDIR(st.st_mode):
                                if _ignored(name):
                                    counts["excluded"] += 1
                                else:
                                    stack.append(p)
                            elif stat.S_ISREG(st.st_mode):
                                add_item(name, p, st.st_size)
                            else:
                                counts["special"] += 1
                        except OSError:
                            inventory_complete = False
                            counts["unreadable"] += 1
                            diagnostic(name,"inventory_unreadable")
            except OSError:
                inventory_complete = False
                counts["unreadable"] += 1
                diagnostic(folder.relative_to(root).as_posix(),"inventory_unreadable")

    def zip_inventory(z: zipfile.ZipFile):
        nonlocal inventory_complete
        infos = z.infolist()
        if len(infos) > ZIP_ENTRIES_MAX:
            raise ScanError("ZIP contains too many entries.")
        seen_names: set[str] = set()
        for i, member in enumerate(infos):
            check_cancel()
            name = member.filename
            if not _safe_zip_name(name) or getattr(member, "orig_filename", name) != name:
                raise ScanError("ZIP contains an unsafe path; no files were extracted.")
            normalized = name.rstrip("/")
            if normalized in seen_names:
                raise ScanError("ZIP contains duplicate paths.")
            seen_names.add(normalized)
            if (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ScanError("ZIP contains a symbolic-link entry.")
            if i >= limit.entries:
                inventory_complete = False
                counts["entry_limit"] += 1
                diagnostic(name,"entry_limit")
                break
            if member.is_dir():
                continue
            if _ignored(name):
                counts["excluded"]+=1
                continue
            if member.flag_bits & 1:
                mark_skip(name, "encrypted")
                continue
            if member.file_size > 1024**2 and member.file_size / max(1, member.compress_size) > 200:
                mark_skip(name, "compression_limit")
                continue
            add_item(name, member, member.file_size)

    def analyze_all(z: zipfile.ZipFile | None = None):
        nonlocal bytes_read, scan_complete, findings_truncated,cache_hits,cache_misses
        def priority(row):
            name=PurePosixPath(row[0]).name.lower()
            important=(name in {"package.json","pyproject.toml","wrangler.json","wrangler.jsonc","wrangler.toml","settings.py","settings_prod.py","production.py","dockerfile"} or name.startswith(".env") or dependency_file(row[0]))
            return (not important,row[0])
        items.sort(key=priority)
        for name,_,_size in items[limit.files:]:
            check_cancel()
            mark_skip(name,"file_limit")
        del items[limit.files:]
        # Resolve the folder root once, not once per file.
        root=path.resolve() if not z else None
        for index, (name, locator, size) in enumerate(items):
            check_cancel()
            progress({"phase": "analyzing", "current": index + 1, "total": len(items), "analyzed": counts["analyzed"]})
            if size > limit.file_bytes:
                mark_skip(name, "large_file")
                continue
            if bytes_read + size > limit.total_bytes:
                mark_skip(name, "byte_limit")
                continue
            try:
                if z:
                    with z.open(locator) as f:
                        blob = f.read(min(limit.file_bytes, limit.total_bytes - bytes_read) + 1)
                else:
                    p = Path(locator)
                    # Repeat link/type checks immediately before opening; no external paths or devices.
                    resolved = p.resolve(strict=True)
                    st = p.lstat()
                    if not resolved.is_relative_to(root) or p.is_symlink() or not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                        mark_skip(name, "links")
                        continue
                    with p.open("rb") as f:
                        blob = f.read(min(limit.file_bytes, limit.total_bytes - bytes_read) + 1)
            except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError):
                mark_skip(name, "unreadable")
                continue
            bytes_read += len(blob)
            if len(blob) > limit.file_bytes or bytes_read > limit.total_bytes:
                mark_skip(name, "byte_limit")
                continue
            if b"\x00" in blob:
                mark_skip(name, "non_text")
                continue
            try:
                text = blob.decode("utf-8-sig")
            except UnicodeDecodeError:
                mark_skip(name, "encoding")
                continue
            # Long lines are intentionally skipped to bound parser / regex resource use.
            if kind(name) not in {".js",".mjs",".cjs",".jsx",".ts",".tsx",".json",".py"} and not dependency_file(name) and any(len(line) > 12000 for line in text.splitlines()):
                mark_skip(name, "long_line")
                continue
            file_diagnostics=[]
            content_hash=None
            try:
                if kind(name)!=".py":frameworks.observe(name,text)
                if dependency_file(name):
                    dependencies.add(name,text,safe_label(name))
                    fr,cr,ir,fm,cm,im = [],set(),set(),[],set(),set()
                else:
                    # Scripts and Python are the expensive syntax paths. We
                    # always read/hash current bytes before reusing rule output.
                    use_cache=cache is not None and kind(name) in {".py",".js",".jsx",".ts",".tsx",".mjs",".cjs"}
                    stored=None
                    if use_cache:
                        content_hash=hashlib.sha256(blob).hexdigest()
                        key=cache.key(path,name,mode,__version__,content_hash)
                        stored=cache.get(key)
                    if stored is not None:
                        cache_hits+=1
                        fr,cr,ir=stored["findings"],set(stored["checked"]),set()
                        frameworks.merge(stored["framework"])
                    else:
                        if use_cache:cache_misses+=1
                        local_profile=FrameworkReview()
                        fr,cr,ir=analyze_text(name,text,file_diagnostics,local_profile)
                        fragment=local_profile.snapshot()
                        frameworks.merge(fragment)
                        if use_cache and not ir and not file_diagnostics:
                            cache.put(key,{"findings":fr,"checked":sorted(cr),"framework":fragment})
                    # Manifests/dependencies always use fresh inventory evidence.
                    fm, cm, im = analyze_manifest(name, text, all_paths, inventory_complete)
                    if fm or im: dependencies.partial=True
            except (RecursionError, MemoryError, ValueError):
                mark_skip(name, "parser_limit")
                continue
            counts["analyzed"] += 1
            langs[LANG.get(kind(name), "Other")] += 1
            checked_ids=(cr|cm)-(ir|im)
            missing_ids=ir|im
            reviewed.update(checked_ids)
            missed.update(missing_ids)
            if missing_ids:
                counts["incomplete_parses"] += 1
                scan_complete = False
                for d in file_diagnostics or [{"reason":"rule_or_manifest_limit","line":None}]:
                    diagnostic(name,d["reason"],missing_ids,d.get("line"))
            editable=False
            if repair_sources is not None and not is_zip and (fr or fm) and name==safe_label(name):
                rest=text.replace("\r\n","")
                editable=(len(blob)<=MAX_EDIT_BYTES and len(text.split("\n"))<=MAX_LINES
                          and "\r" not in rest and not ("\r\n" in text and "\n" in rest)
                          and not any(ord(c)<32 and c not in "\r\n\t" for c in text)
                          and st.st_nlink==1)
            source_hash=(content_hash or hashlib.sha256(blob).hexdigest()) if editable else None
            for item in fr + fm:
                item["path"] = safe_label(item["path"])
                item["editable_source"]=bool(source_hash)
                if len(found) >= limit.findings:
                    counts["finding_limit"] += 1
                    findings_truncated=True
                    scan_complete = False
                    diagnostic(name,"finding_limit")
                    break
                # Dedup rule-file-line so dotenv or multiple matches don't inflate counts.
                if not found or item not in found[-8:]:
                    found.append(item)
                    # Keep source coordinates and digest out of the exported report.
                    if source_hash is not None and item["path"] == name:
                        private_sources[id(item)] = (name, source_hash)

    progress({"phase": "inventory", "current": 0, "total": 0, "analyzed": 0})
    try:
        if is_zip:
            _zip_preflight(path)
            with zipfile.ZipFile(path) as z:
                zip_inventory(z)
                inventory_time=time.monotonic()-started
                t=time.monotonic();analyze_all(z);analysis_time=time.monotonic()-t
        else:
            path = path.absolute()
            folder_inventory(path)
            inventory_time=time.monotonic()-started
            t=time.monotonic();analyze_all();analysis_time=time.monotonic()-t
    except (OSError, zipfile.BadZipFile, UnicodeError, struct.error) as e:
        raise ScanError("Unable to read the selected project. Check access and archive integrity.") from None
    check_cancel()
    if not inventory_complete:
        dependencies.partial = True

    scan_complete = scan_complete and inventory_complete
    found.sort(key=lambda f: ({"critical":0,"high":1,"medium":2,"low":3,"informational":4}.get(f["severity"], 9), f["path"], f["line"], f["rule_id"]))
    if repair_sources is not None:
        repair_sources.update({i:private_sources[id(f)] for i,f in enumerate(found) if id(f) in private_sources})
    by_rule = Counter(f["rule_id"] for f in found)
    controls = []
    for rule in RULES:
        done=reviewed[rule.id]; missing=missed[rule.id]
        ratio=done/(done+missing) if done+missing else 0
        # Unknown inventory or truncated findings never establishes completeness.
        full=bool(done and not missing and inventory_complete and not findings_truncated)
        if by_rule[rule.id]:
            status="flagged"
        elif full:
            status="no_match"
        elif done:
            status="partial"
        else:
            status="unverified"
        controls.append({**asdict(rule),"status":status,"finding_count":by_rule[rule.id],
                         "files_checked":done,"files_unchecked":missing,"fully_assessed":full,
                         "assessed_fraction":round(ratio,4),"assessed_weight":rule.weight*ratio})
    for id_, title, category, weight in GAPS:
        controls.append({"id":id_, "title":title, "category":category, "weight":weight,
                         "status":"unverified","finding_count":0,"scope":"not implemented in this release",
                         "files_checked":0,"files_unchecked":0,"fully_assessed":False,
                         "assessed_fraction":0,"assessed_weight":0})
    assessed=[c for c in controls if c["files_checked"]]
    total_weight=sum(c["weight"] for c in controls)
    assessed_weight=sum(c["assessed_weight"] for c in assessed)
    clear_weight=sum(c["assessed_weight"] for c in assessed if not c["finding_count"])
    score_weight=sum(c["weight"] if c["finding_count"] else c["assessed_weight"] for c in controls)
    # A known partial scan can show its limited evidence score. Unknown inventory
    # or a truncated finding list must not turn missing work into positive credit.
    score_allowed=inventory_complete and not findings_truncated
    score=round(100*clear_weight/score_weight) if score_allowed and len(assessed)>=3 and score_weight else None
    coverage=round(100*assessed_weight/total_weight)
    categories=[]
    for cat in dict.fromkeys(c["category"] for c in controls):
        group=[c for c in controls if c["category"]==cat]
        weight=sum(c["assessed_weight"] for c in group)
        clear=sum(c["assessed_weight"] for c in group if not c["finding_count"])
        score_denom=sum(c["weight"] if c["finding_count"] else c["assessed_weight"] for c in group)
        categories.append({"name":cat,"score":round(100*clear/score_denom) if score_denom and score_allowed else None,
            "coverage":round(100*weight/sum(c["weight"] for c in group)),"findings":sum(c["finding_count"] for c in group)})
    severity = {s: sum(f["severity"] == s for f in found) for s in ("critical","high","medium","low","informational")}
    dep_report=dependencies.report(advisories)
    profile_report=frameworks.report(not scan_complete or not inventory_complete or findings_truncated)
    report = {
        "schema_version":"1.5-alpha", "engine_version":__version__,
        "project":safe_label(path.stem if is_zip else path.name),
        "created_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode":mode, "input_type":"zip" if is_zip else "folder",
        "score":score, "coverage":coverage, "assessed_controls":len(assessed), "total_controls":len(controls),
        "fully_assessed_controls":sum(c["fully_assessed"] for c in controls),
        "score_scope":"withheld" if score is None else "complete_supported_scope" if scan_complete else "partial_evidence",
        "diagnostics":{"entries":diagnostics,"total":diagnostic_total,"truncated":diagnostic_total>len(diagnostics)},
        "decision":"review_needed" if found or dep_report["matches"] or profile_report["review_count"] else "insufficient_evidence" if score is None else "limited_static_review",
        "findings":found, "severity":severity, "controls":controls, "categories":categories, "dependencies":dep_report, "frameworks":profile_report,
        "languages":dict(langs.most_common()), "stats":{"files_analyzed":counts["analyzed"], "inventory_files":len(all_paths),
          "bytes_read":bytes_read, "duration_ms":round((time.monotonic()-started)*1000), "peak_process_mib":peak_memory_mib(), "scan_complete_within_scope":scan_complete,
          "inventory_complete":inventory_complete,"findings_truncated":findings_truncated,
          "performance":{"inventory_ms":round(inventory_time*1000),"analysis_ms":round(analysis_time*1000),"cache_hits":cache_hits,"cache_misses":cache_misses,"cache_enabled":cache is not None},
          "skipped":{k:v for k,v in counts.items() if k != "analyzed"}},
        "limitations":[
            "Static pattern checks are not proof of exploitability or security. Potential severity is a review priority.",
            "No matching pattern only means this rule found none in the inspected scope; it is not a security pass.",
            "Authentication and authorization enforcement, live deployment, full dependency vulnerability coverage, functional behavior and other gaps are not verified.",
            "Partial score credits only completed no-match scope; every observed flagged rule retains its full penalty. Uncovered files reduce weighted coverage. Unknown inventory or truncated findings withhold scores. Coverage is based on discovered files, not the entire attack surface.",
            "Framework observations and manual review prompts are separate from the numeric static score. Recognition is not proof of deployed framework usage.",
            "Dependency matches are separate from the static score and use only an explicitly imported snapshot. No advisory is automatically downloaded or validated.",
            "No code was executed, no archive was extracted, and no network requests were made.",
            "Source contents and literal values are not included; relative filenames and dependency names/versions may still reveal project details.",
            "Files excluded, unsupported, unreadable, large or skipped are outside coverage. A scan is not a release approval."
        ],
    }
    progress({"phase":"complete", "current":len(items), "total":len(items), "analyzed":counts["analyzed"]})
    return report
