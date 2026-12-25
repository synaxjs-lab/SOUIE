"""Local, bounded dependency inventory and exact OSV affected-version matches.

No package installation, registry lookups or automatic network traffic.
Ranges and non-exact constraints are not evaluated by this alpha.
"""
from __future__ import annotations
from collections import defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat

NPM_LOCKS={"package-lock.json","npm-shrinkwrap.json"}
MAX_PACKAGES=3000
MAX_RECORDS=5000
MAX_VERSIONS=80000
MAX_SNAPSHOT_BYTES=8*1024**2
NAME=re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]{1,150}\Z")
VERSION=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.+!_-]{0,79}\Z")
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
PIN=re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]{0,149})(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]{0,79})")
NPM_VERSION=re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")

class AdvisoryError(ValueError): pass

def dependency_file(path):
    name=PurePosixPath(path).name.lower()
    return name in NPM_LOCKS or bool(re.fullmatch(r"requirements(?:[-_.][\w.-]+)?\.txt",name))

def normal_name(ecosystem,name):
    return re.sub(r"[-_.]+","-",name).lower() if ecosystem=="PyPI" else name

def exact_package(ecosystem,name,version):
    if not isinstance(name,str) or not isinstance(version,str) or not NAME.fullmatch(name) or len(name)>160 or not VERSION.fullmatch(version):
        return None
    if ecosystem=="npm" and not NPM_VERSION.fullmatch(version):return None
    if ecosystem=="PyPI" and ("/" in name or not re.fullmatch(r"[0-9][A-Za-z0-9.+!_-]*",version)):return None
    return ecosystem,normal_name(ecosystem,name),version

def inventory_file(path,text):
    """Returns (exact package+line tuples, unresolved count, complete).
    Complete is only about supported parsing, not installed dependency coverage.
    """
    name=PurePosixPath(path).name.lower()
    packages=[]
    unresolved=0
    if name in NPM_LOCKS:
        try: obj=json.loads(text)
        except (ValueError,RecursionError):return [],1,False
        if not isinstance(obj,dict) or obj.get("lockfileVersion") not in (2,3) or not isinstance(obj.get("packages"),dict):
            return [],1,False
        for loc,data in obj["packages"].items():
            if not loc:continue
            if not isinstance(data,dict):unresolved+=1;continue
            if data.get("link") or "node_modules/" not in loc:
                unresolved+=1;continue
            pkg=loc.rsplit("node_modules/",1)[1]
            # A differently named alias or custom source is not a registry identity.
            if data.get("name",pkg)!=pkg or (isinstance(data.get("resolved"),str) and not data["resolved"].startswith("https://registry.npmjs.org/")):
                unresolved+=1;continue
            key=exact_package("npm",pkg,data.get("version"))
            if key:packages.append((*key,1))
            else:unresolved+=1
            if len(packages)>=MAX_PACKAGES:return packages,unresolved,False
    else:
        for i,line in enumerate(text.splitlines(),1):
            line=line.strip()
            if not line or line.startswith("#"):continue
            line=re.split(r"\s+#",line,maxsplit=1)[0].strip()
            # Excludes URL/VCS, includes, environment markers, wildcard and hash continuation.
            m=PIN.fullmatch(line)
            key=exact_package("PyPI",*m.groups()) if m else None
            if key:packages.append((*key,i))
            else:unresolved+=1
            if len(packages)>=MAX_PACKAGES:return packages,unresolved,False
    return packages,unresolved,True

class AdvisoryIndex:
    def __init__(self,records,digest):
        self.digest=digest
        self.records=len(records)
        self.skipped=0
        self.range_entries=0
        self.exact=defaultdict(set)
        entries=0
        for record in records:
            if not isinstance(record,dict) or not isinstance(record.get("id"),str) or not ID.fullmatch(record["id"]):
                self.skipped+=1;continue
            if record.get("withdrawn"):
                self.skipped+=1;continue
            affected=record.get("affected")
            if not isinstance(affected,list):
                self.skipped+=1;continue
            used=False
            for item in affected:
                if not isinstance(item,dict) or not isinstance(item.get("package"),dict):
                    continue
                package=item["package"]
                ecosystem=package.get("ecosystem")
                if ecosystem not in ("npm","PyPI"):continue
                if item.get("ranges"):self.range_entries+=1
                versions=item.get("versions",[])
                if not isinstance(versions,list):continue
                for version in versions:
                    key=exact_package(ecosystem,package.get("name"),version)
                    if key:
                        entries+=1
                        if entries>MAX_VERSIONS:raise AdvisoryError("Advisory snapshot exceeds the exact-version entry limit.")
                        self.exact[key].add(record["id"])
                        used=True
            if not used:self.skipped+=1
    def metadata(self):
        return {"loaded":True,"sha256":self.digest,"records":self.records,"skipped_records":self.skipped,"range_entries_not_evaluated":self.range_entries,"exact_package_versions":len(self.exact)}

def load_advisories(raw):
    path=Path(raw).expanduser()
    if str(raw).startswith(("\\\\","//")) or path.suffix.lower()!=".json":
        raise AdvisoryError("Choose a local OSV JSON file.")
    try:
        st=path.lstat()
        if path.is_symlink() or not stat.S_ISREG(st.st_mode) or getattr(st,"st_file_attributes",0)&0x400 or st.st_size>MAX_SNAPSHOT_BYTES:
            raise AdvisoryError("Use a regular local JSON file up to 8 MiB.")
        with path.open("rb") as handle:blob=handle.read(MAX_SNAPSHOT_BYTES+1)
        if len(blob)>MAX_SNAPSHOT_BYTES:raise AdvisoryError("Advisory snapshot is too large.")
        obj=json.loads(blob.decode("utf-8-sig"))
    except AdvisoryError:raise
    except (OSError,ValueError,RecursionError):raise AdvisoryError("Unable to parse the local advisory JSON.") from None
    records=obj if isinstance(obj,list) else [obj] if isinstance(obj,dict) else None
    if not records or len(records)>MAX_RECORDS:raise AdvisoryError("Expected one OSV record or an array of up to 5,000 records.")
    if not all(isinstance(r,dict) and isinstance(r.get("id"),str) and ID.fullmatch(r["id"]) and isinstance(r.get("affected"),list) for r in records):
        raise AdvisoryError("Expected OSV records containing valid id and affected fields.")
    return AdvisoryIndex(records,hashlib.sha256(blob).hexdigest())

class DependencyInventory:
    def __init__(self):
        self.packages={}
        self.files=0
        self.unresolved=0
        self.partial=False
        self.unsupported_locks=0
    def add(self,path,text,display_path=None):
        rows,unresolved,complete=inventory_file(path,text)
        self.files+=1
        self.unresolved+=unresolved
        self.partial|=not complete
        for ecosystem,name,version,line in rows:
            key=(ecosystem,name,version)
            if key not in self.packages:
                if len(self.packages)>=MAX_PACKAGES:
                    self.partial=True
                    break
                self.packages[key]={"ecosystem":ecosystem,"name":name,"version":version,"path":display_path if display_path is not None else path,"line":line}
    def report(self,index):
        matches=[]
        truncated=False
        if index:
            for key,row in sorted(self.packages.items()):
                ids=sorted(index.exact.get(key,()))
                if len(matches)+len(ids)>300:
                    truncated=True
                    ids=ids[:max(0,300-len(matches))]
                matches.extend({**row,"advisory_id":id_} for id_ in ids)
                if truncated:break
        return {"inventory_files":self.files,"exact_packages":len(self.packages),"unresolved_entries":self.unresolved,
            "inventory_partial":bool(self.partial or self.unresolved or self.unsupported_locks),
            "unsupported_lockfiles":self.unsupported_locks,
            "packages":list(sorted(self.packages.values(),key=lambda p:(p["ecosystem"],p["name"],p["version"]))),
            "advisory_snapshot":index.metadata() if index else {"loaded":False},"matches":matches,"matches_truncated":truncated,
            "assessment":"partial_exact_matches_only" if index else "not_checked",
            "limitations":"Inventory describes declaration/lockfile evidence, not installed packages. Exact listed versions only; ranges, aliases, unpinned versions, unsupported lockfiles, transitive PyPI dependencies and snapshot freshness/completeness are not verified. No match is not evidence of safety."}
