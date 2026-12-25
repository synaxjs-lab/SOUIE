"""Framework recognition and bounded defensive configuration review.

No imports of project code, execution, network, source excerpts, credential values,
route enumeration, or runtime verification. Results are advisory and unscored.
"""
from __future__ import annotations

import ast
import json
import re
from collections import Counter
from pathlib import PurePosixPath
try:
    import tomllib
except ImportError:  # Python 3.10 may still scan the other supported formats.
    tomllib = None

PROFILES = {
    "react": ("React", (
        ("Rendering", "Review that data from users or external services is rendered as text, or sanitized when markup is required."),
        ("Browser sessions", "Review where session credentials are stored and how server-side access controls are enforced."),
    )),
    "next": ("Next.js", (
        ("Server authorization", "Review authentication and authorization at each server-side data-access boundary. Interface visibility alone is not authorization."),
        ("Environment variables", "Review what is exposed in the client bundle and keep sensitive values in server-only configuration."),
    )),
    "flask": ("Flask", (
        ("Production settings", "Confirm effective debugging, cookie settings and trusted deployment configuration in the production environment."),
        ("Authorization", "Review session lifecycle, CSRF protection for cookie-based state changes, and server-side ownership checks."),
    )),
    "django": ("Django", (
        ("Deployment", "Review the effective deployment settings, trusted hosts, HTTPS and session cookie protection."),
        ("Authorization", "Review framework authentication, object-level permissions and CSRF protection in the deployed application."),
    )),
    "workers": ("Cloudflare Workers", (
        ("Bindings and secrets", "Review deployment bindings and keep sensitive values in protected secrets rather than ordinary configuration variables."),
        ("Identity and data access", "Review server-side identity, permissions and storage access; a local Worker configuration cannot establish deployed enforcement."),
    )),
}
MAX_EVIDENCE = 8
MAX_OBSERVATIONS = 160
MAX_SCOPE_ROOTS = 400
WRANGLER_NAMES = {"wrangler.json", "wrangler.jsonc", "wrangler.toml"}
SENSITIVE = re.compile(r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|PRIVATE_KEY|API_KEY|API_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|SIGNING_KEY)(?:$|_)",re.I)
PLACEHOLDER = re.compile(r"^(?:\$\{|\$[A-Za-z_]|<|\{\{|your[_ -]|example|sample|dummy|placeholder|replace|changeme|change_me|insert|todo|test[_ -]|demo[_ -]|redacted|\*+|x{4,}|none$|null$)", re.I)
SETTINGS = {
    "DEBUG": (False, "Production debugging", "Confirm debugging is disabled in production; use separate development configuration."),
    "SESSION_COOKIE_SECURE": (True, "Secure session cookie", "Review HTTPS and the Secure session cookie setting before production use."),
    "SESSION_COOKIE_HTTPONLY": (True, "HttpOnly session cookie", "Review HttpOnly protection for session cookies and the intended session design."),
    "CSRF_COOKIE_SECURE": (True, "Secure CSRF cookie", "Review the CSRF cookie transport policy for HTTPS production deployment."),
    "SECURE_SSL_REDIRECT": (True, "HTTPS redirect", "Review the effective HTTPS redirect and reverse-proxy behavior to avoid incorrect redirects."),
}

def clean_jsonc(text: str) -> str:
    """Replace comments/terminal commas with spaces, retaining original line positions.
    Only JSON double quoted strings; no JS evaluation or permissive object syntax.
    """
    out = list(text)
    i = 0
    quoted = False
    while i < len(text):
        c = text[i]
        if quoted:
            if c == "\\": i += 2; continue
            if c == '"': quoted = False
            i += 1; continue
        if c == '"': quoted = True; i += 1; continue
        if text.startswith("//", i):
            end = text.find("\n",i)
            if end < 0: end = len(text)
            for j in range(i,end):
                if text[j] != "\r": out[j] = " "
            i = end; continue
        if text.startswith("/*", i):
            end = text.find("*/",i+2)
            if end < 0: raise ValueError("unterminated comment")
            end += 2
            for j in range(i,end):
                if text[j] not in "\r\n": out[j] = " "
            i = end; continue
        i += 1
    if quoted: raise ValueError("unterminated string")
    code = "".join(out)
    # Remove trailing commas only outside strings; retain exact line positions.
    quoted = False
    i = 0
    while i < len(code):
        c = code[i]
        if quoted:
            if c == "\\": i += 2; continue
            if c == '"': quoted = False
        elif c == '"': quoted = True
        elif c == ",":
            j = i + 1
            while j < len(code) and code[j].isspace(): j += 1
            k = i - 1
            while k >= 0 and code[k].isspace(): k -= 1
            if j < len(code) and code[j] in "}]" and k >= 0 and code[k] not in "{[,:" : out[i] = " "
        i += 1
    return "".join(out)

def dotenv_entry(raw):
    """Recognize a simple literal dotenv assignment; ignore comment-only values."""
    m=re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,159})\s*=\s*(.*?)\s*$",raw)
    if not m:return None
    key,value=m.groups()
    if value.startswith(('"',"'")):
        end=value.find(value[0],1)
        if end<1 or not re.fullmatch(r"\s*(?:#.*)?",value[end+1:]) or "\\" in value[1:end]:return None
        value=value[1:end]
    else:value=value.split("#",1)[0].strip()
    return key,value

def _safe_path(path):
    return "".join(c if c.isprintable() and c not in "\u202e\u202d\u2066\u2067\u2068\u2069" else "?" for c in path)[:200]

def _secret_like(key, value):
    return (isinstance(key,str) and len(key)<=160 and bool(SENSITIVE.search(key))
            and isinstance(value,str) and bool(value.strip()) and not PLACEHOLDER.search(value.strip()))

def _root(path):
    return PurePosixPath(path).parent

def _within(path,root):
    return root == PurePosixPath(".") or root in PurePosixPath(path).parents

class FrameworkReview:
    def __init__(self):
        self.roots={k:set() for k in PROFILES}
        self.evidence={k:[] for k in PROFILES}
        self.client_roots={"VITE_":set(),"REACT_APP_":set()}
        self.candidates=[]
        self.seen=set()
        self.limited=False
        self.failures=0

    def detect(self, key, path, reason):
        roots=self.roots[key]
        root=_root(path)
        if root not in roots:
            if len(roots)>=MAX_SCOPE_ROOTS:
                self.limited=True
                return
            roots.add(root)
        proof={"path":_safe_path(path),"reason":reason}
        if proof not in self.evidence[key]:
            if len(self.evidence[key])<MAX_EVIDENCE:self.evidence[key].append(proof)

    def record(self,key,path,line,check,status,message,action,prefix=None):
        # Only fixed check IDs, messages and redacted path/line are retained.
        marker=(key,path,line,check,status,prefix)
        if marker in self.seen:return
        if len(self.candidates)>=MAX_OBSERVATIONS:
            self.limited=True
            return
        self.seen.add(marker)
        self.candidates.append((key,path,prefix,{"check":check,"path":_safe_path(path),"line":line,
                               "status":status,"message":message,"action":action}))

    def observe(self,path,text,tree=None):
        name=PurePosixPath(path).name.lower()
        try:
            if name=="package.json":
                obj=json.loads(text)
                if not isinstance(obj,dict):raise ValueError("manifest")
                dep=set()
                for field in ("dependencies","devDependencies","peerDependencies","optionalDependencies"):
                    if isinstance(obj.get(field),dict):dep.update(obj[field])
                for package,key in (("react","react"),("react-dom","react"),("next","next"),
                                    ("wrangler","workers"),("@cloudflare/workers-types","workers")):
                    if package in dep:self.detect(key,path,"Declared package or tooling dependency")
                if "react" in dep or "react-dom" in dep:
                    for tool,prefix in (("vite","VITE_"),("react-scripts","REACT_APP_")):
                        if tool in dep:
                            if len(self.client_roots[prefix])<MAX_SCOPE_ROOTS:self.client_roots[prefix].add(_root(path))
                            else:self.limited=True
            elif re.fullmatch(r"requirements(?:[-_.][\w.-]+)?\.txt",name):
                for raw in text.splitlines():
                    match=re.match(r"^\s*(django|flask)(?=\s*$|\s*(?:[<>=!~;\[]))",raw,re.I)
                    if match:self.detect(match.group(1).lower(),path,"Python requirement declaration")
            elif name=="pyproject.toml":
                if tomllib is None:
                    self.limited=True
                    return
                obj=tomllib.loads(text)
                project=obj.get("project",{})
                if isinstance(project,dict) and isinstance(project.get("dependencies"),list):
                    for item in project["dependencies"]:
                        if isinstance(item,str):
                            match=re.match(r"^\s*(django|flask)(?=\s*$|\s*(?:[<>=!~;\[]))",item,re.I)
                            if match:self.detect(match.group(1).lower(),path,"Pyproject dependency declaration")
            elif name in WRANGLER_NAMES:
                # A filename is not confirmation of a valid configuration.
                if name.endswith(".toml"):
                    if tomllib is None:
                        self.limited=True
                        return
                    obj=tomllib.loads(text)
                else:obj=json.loads(clean_jsonc(text) if name.endswith(".jsonc") else text)
                if not isinstance(obj,dict):raise ValueError("configuration")
                self.detect("workers",path,"Parsed Wrangler configuration")
                layers=[obj]
                if isinstance(obj.get("env"),dict):
                    layers.extend(v for v in obj["env"].values() if isinstance(v,dict))
                for layer in layers:
                    vars_=layer.get("vars")
                    if isinstance(vars_,dict) and any(_secret_like(k,v) for k,v in vars_.items()):
                        self.record("workers",path,None,"Sensitive-looking plain variable","review",
                                    "An ordinary Wrangler vars table contains a credential-like literal. Value and environment are not reported.",
                                    "Use protected Worker secrets for real sensitive values; review and rotate any exposed credential.")
            elif name==".env" or name.startswith(".env."):
                for line,raw in enumerate(text.splitlines(),1):
                    entry=dotenv_entry(raw)
                    if not entry:continue
                    key,value=entry
                    for prefix,framework in (("NEXT_PUBLIC_","next"),("REACT_APP_","react"),("VITE_","react")):
                        if key.startswith(prefix) and _secret_like(key[len(prefix):],value):
                            self.record(framework,path,line,"Client-facing environment prefix","review",
                                "A conventionally client-facing environment prefix is attached to a sensitive-looking literal. Actual bundling is not verified.",
                                "Review whether this value is genuinely public. Move real secrets to server-only configuration.",prefix=prefix)
            elif tree is not None:
                self.observe_python(path,tree)
        except (ValueError,TypeError,RecursionError,OverflowError):
            self.failures+=1
            self.limited=True

    def observe_python(self,path,tree):
        # Top-level imports provide recognition, not proof of runtime use.
        for node in tree.body:
            names=[]
            if isinstance(node,ast.Import):names=[a.name.split(".")[0] for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:names=[node.module.split(".")[0]]
            for key in ("django","flask"):
                if key in names:self.detect(key,path,"Top-level framework import")
        pp=PurePosixPath(path)
        django_settings=pp.name in {"settings.py","settings_prod.py","production.py"} or "settings" in pp.parts[:-1]
        # Only module-level explicit literal assignments: not dynamically evaluated config.
        for node in tree.body:
            targets=node.targets if isinstance(node,ast.Assign) else [node.target] if isinstance(node,ast.AnnAssign) else []
            for target in targets:
                if django_settings and isinstance(target,ast.Name):
                    if target.id=="ALLOWED_HOSTS" and isinstance(node.value,(ast.List,ast.Tuple)):
                        literal=all(isinstance(v,ast.Constant) and isinstance(v.value,str) for v in node.value.elts)
                        if literal:
                            wildcard=any(v.value=="*" for v in node.value.elts)
                            self.record("django",path,node.lineno,"Allowed hosts","review" if wildcard or not node.value.elts else "observed",
                                        "Literal host list is unrestricted or empty; effective deployment needs review." if wildcard or not node.value.elts else "A non-empty literal host list is present; its correctness is not evaluated.",
                                        "Confirm the production host allowlist and any trusted proxy policy.")
                    if target.id in SETTINGS:self.setting("django",path,node.lineno,target.id,node.value)
                if isinstance(target,ast.Subscript) and isinstance(target.value,ast.Attribute) and target.value.attr=="config" and isinstance(target.value.value,ast.Name) and isinstance(target.slice,ast.Constant) and isinstance(target.slice.value,str):
                    if target.slice.value in {"DEBUG","SESSION_COOKIE_SECURE","SESSION_COOKIE_HTTPONLY"}:
                        self.setting("flask",path,node.lineno,target.slice.value,node.value)
            if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call):
                call=node.value; f=call.func
                if isinstance(f,ast.Attribute) and f.attr=="update" and isinstance(f.value,ast.Attribute) and f.value.attr=="config" and isinstance(f.value.value,ast.Name):
                    for kw in call.keywords:
                        if kw.arg in {"DEBUG","SESSION_COOKIE_SECURE","SESSION_COOKIE_HTTPONLY"}:self.setting("flask",path,node.lineno,kw.arg,kw.value)

    def setting(self,key,path,line,setting,value):
        if not isinstance(value,ast.Constant) or type(value.value) is not bool:return
        expected,label,action=SETTINGS[setting]
        status="observed" if value.value is expected else "review"
        self.record(key,path,line,label,status,
                    "Literal setting matches the reviewed production preference; the active configuration is unknown." if status=="observed" else "Explicit literal setting differs from the production preference; development settings may be intentional.",action)

    def snapshot(self):
        """Data-only evidence fragment. No config values or source text."""
        return {"roots":{k:[r.as_posix() for r in sorted(v)] for k,v in self.roots.items()},
                "client_roots":{k:[r.as_posix() for r in sorted(v)] for k,v in self.client_roots.items()},
                "evidence":self.evidence,"candidates":self.candidates,
                "limited":self.limited,"failures":self.failures}

    def merge(self,state):
        # Merge bounded per-file evidence computed by the same version.
        for k,values in state["roots"].items():
            for r in values:
                if len(self.roots[k])<MAX_SCOPE_ROOTS:self.roots[k].add(PurePosixPath(r))
                elif PurePosixPath(r) not in self.roots[k]:self.limited=True
        for k,values in state["client_roots"].items():
            for r in values:
                if len(self.client_roots[k])<MAX_SCOPE_ROOTS:self.client_roots[k].add(PurePosixPath(r))
                elif PurePosixPath(r) not in self.client_roots[k]:self.limited=True
        for k,values in state["evidence"].items():
            for item in values:
                if item not in self.evidence[k] and len(self.evidence[k])<MAX_EVIDENCE:self.evidence[k].append(item)
        for k,path,prefix,row in state["candidates"]:
            self.record(k,path,row["line"],row["check"],row["status"],row["message"],row["action"],prefix=prefix)
        self.limited=self.limited or state["limited"]
        self.failures+=state["failures"]

    def report(self,source_limited=False):
        result=[]
        for key,(name,manual) in PROFILES.items():
            if not self.evidence[key]:continue
            rows=[row for k,p,prefix,row in self.candidates if k==key and any(_within(p,r) for r in self.roots[key]) and (prefix not in self.client_roots or any(_within(p,r) for r in self.client_roots[prefix]))]
            rows.sort(key=lambda x:(x["status"]!="review",x["path"],x["line"] or 0,x["check"]))
            result.append({"id":key,"name":name,"evidence":self.evidence[key],"observations":rows,
                           "manual":[{"check":c,"action":a} for c,a in manual]})
        counts=Counter(x["status"] for p in result for x in p["observations"])
        return {"profiles":result,"review_count":counts["review"],"observed_count":counts["observed"],
                "manual_count":sum(len(p["manual"]) for p in result),"limited":self.limited or source_limited,
                "metadata_parse_issues":self.failures,
                "limitations":"Framework evidence is based on recognized declarations or configuration within scanned scope. It does not prove framework use, effective deployment, correct authentication, or security. Observations and manual checks are separate from the static score."}
