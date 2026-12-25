"""Bounded syntax-oriented review helpers. No execution or data-flow claims."""
from __future__ import annotations
import ast
import re

from .scriptlex import script_tokens, lex_script, for_path

def literal(tok):
    if tok[2]=="string" and "\\" not in tok[0]:
        return tok[0][1:-1]
    return ""

def script_checks(tokens, emit, credential, path=""):
    """Inspect static token sequences without matching comment/string contents."""
    values=[x[0] for x in tokens]
    n=len(tokens)
    for i,(val,line,typ) in enumerate(tokens):
        nxt=values[i+1:i+5]
        prev=values[i-1] if i else ""
        key=val if typ=="ident" else literal(tokens[i])
        if len(nxt)>=2 and nxt[0] in {":","="}:
            v=tokens[i+2]
            if key and v[2]=="string" and credential(key,literal(v)) and not (
                nxt[0]==":" and path.lower().endswith((".tsx",".jsx")) and
                re.fullmatch(r"(?i)(?:password (?:is required|does not match|must be at least \d+ characters)|(?:please )?(?:enter|confirm|change|reset) (?:your |the |current |new )?password|incorrect password|invalid password)[.!]?",literal(v).strip())
            ):
                emit("SEC-001",line)
            if key.lower()=="access-control-allow-origin" and literal(v)=="*":
                emit("CFG-001",line)
            if key=="rejectUnauthorized" and v[0]=="false":
                emit("JS-003",line,"review")
        if (val=="innerHTML" and prev in {".","?."} and nxt[:1] in (["="],["+="])) or (val=="dangerouslySetInnerHTML" and nxt[:1]==["="]):
            emit("JS-001",line)
        if val=="localStorage" and nxt[:3]==[".","setItem","("] and i+4<n:
            if re.search(r"token|session|credential|password",literal(tokens[i+4]),re.I):
                emit("JS-002",line)
        if val=="document" and nxt[:3] in ([".","write","("],[".","writeln","("]):
            emit("JS-004",line)
        if (val=="eval" and prev not in {".","?."} and nxt[:1]==["("]) or (val=="Function" and prev=="new" and nxt[:1]==["("]):
            emit("JS-005",line)
        if val=="jwt" and nxt[:3]==[".","decode","("]:
            emit("JS-006",line)
        if val in {"prepare","query","execute"} and prev=="." and nxt[:1]==["("] and i+2<n:
            first=tokens[i+2]
            if first[2]=="string" and re.match(r"(?i)^\s*(?:select|insert|update|delete|with|replace)\b",literal(first)) and values[i+3:i+4]==["+"]:
                emit("JS-007",line)
            elif first[0]=="`" and i+4<n and tokens[i+3][2]=="template" and re.match(r"(?i)^\s*(?:select|insert|update|delete|with|replace)\b",tokens[i+3][0]) and values[i+4:i+5]==["$"]:
                emit("JS-007",line)
        if val=="insertAdjacentHTML" and prev=="." and nxt[:1]==["("]:
            emit("JS-001",line)
        if key.lower()=="access-control-allow-origin" and len(nxt)>=2 and nxt[0]=="," and literal(tokens[i+2])=="*":
            emit("CFG-001",line)


def dotted(node):
    if isinstance(node,ast.Name):return node.id
    if isinstance(node,ast.Attribute):return dotted(node.value)+"."+node.attr
    return ""

def module_aliases(tree):
    """Resolve simple top-level imports only; ambiguous top-level rebinding is excluded."""
    result={}
    conflicts=set()
    for node in tree.body:
        entries=[]
        if isinstance(node,ast.Import):
            entries=[(a.asname or a.name.split(".")[0],a.name if a.asname else a.name.split(".")[0]) for a in node.names]
        elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:
            entries=[(a.asname or a.name,node.module+"."+a.name) for a in node.names if a.name!="*"]
        elif isinstance(node,(ast.Assign,ast.AnnAssign,ast.AugAssign)):
            ts=node.targets if isinstance(node,ast.Assign) else [node.target]
            conflicts.update(n.id for t in ts for n in ast.walk(t) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store))
        elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            conflicts.add(node.name)
        for name,qualified in entries:
            if name in result and result[name]!=qualified:conflicts.add(name)
            result[name]=qualified
    return {k:v for k,v in result.items() if k not in conflicts}

def qualify(name, aliases):
    base,sep,rest=name.partition(".")
    return aliases.get(base,base)+(sep+rest if sep else "")

def constant(node,value):
    return isinstance(node,ast.Constant) and type(node.value) is type(value) and node.value==value

def python_checks(path,tree,emit):
    aliases=module_aliases(tree)
    is_settings=path.rsplit("/",1)[-1] in {"settings.py","settings_prod.py","production.py"}
    for node in ast.walk(tree):
        if isinstance(node,(ast.Assign,ast.AnnAssign)):
            ts=node.targets if isinstance(node,ast.Assign) else [node.target]
            for t in ts:
                if isinstance(t,ast.Name) and t.id=="permission_classes" and isinstance(node.value,(ast.List,ast.Tuple)) and any(qualify(dotted(e),aliases)=="rest_framework.permissions.AllowAny" for e in node.value.elts):
                    emit("PY-013",node.lineno)
                setting=""
                if is_settings and isinstance(t,ast.Name):
                    setting=t.id
                elif isinstance(t,ast.Subscript) and dotted(t.value)=="app.config" and isinstance(t.slice,ast.Constant) and isinstance(t.slice.value,str):
                    setting=t.slice.value
                if setting in {"SESSION_COOKIE_SECURE","SESSION_COOKIE_HTTPONLY","CSRF_COOKIE_SECURE"} and constant(node.value,False):
                    emit("PY-008",node.lineno,"observed")
                if is_settings and setting=="DEBUG" and constant(node.value,True):
                    emit("PY-009",node.lineno,"observed")
                if is_settings and setting=="ALLOWED_HOSTS" and isinstance(node.value,(ast.Tuple,ast.List)) and any(constant(e,"*") for e in node.value.elts):
                    emit("PY-010",node.lineno,"observed")
                if isinstance(node.value,ast.Constant) and isinstance(node.value.value,str) and re.search(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",node.value.value):
                    emit("SEC-002",node.lineno)
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if isinstance(d,ast.Call) and qualify(dotted(d.func),aliases)=="rest_framework.decorators.permission_classes" and d.args and isinstance(d.args[0],(ast.List,ast.Tuple)) and any(qualify(dotted(e),aliases)=="rest_framework.permissions.AllowAny" for e in d.args[0].elts):
                    emit("PY-013",node.lineno)
            if any(qualify(dotted(d.func if isinstance(d,ast.Call) else d),aliases)=="django.views.decorators.csrf.csrf_exempt" for d in node.decorator_list):
                emit("PY-006",node.lineno,"review")
        if not isinstance(node,ast.Call):continue
        call=qualify(dotted(node.func),aliases)
        kws={k.arg:k.value for k in node.keywords if k.arg}
        # Explicit JWT decoding configuration; does not infer data flow.
        options=kws.get("options")
        if call=="jwt.decode" and isinstance(options,ast.Dict):
            if any((constant(k,"verify_signature") or constant(k,"verify_exp")) and constant(v,False) for k,v in zip(options.keys,options.values)):
                emit("PY-005",node.lineno,"observed")
        if call in {"pickle.load","pickle.loads","_pickle.load","_pickle.loads"}:
            emit("PY-007",node.lineno)
        if call=="yaml.load" and qualify(dotted(kws.get("Loader")),aliases) in {"yaml.Loader","yaml.UnsafeLoader"}:
            emit("PY-011",node.lineno)
        if call in {"hashlib.md5","hashlib.sha1"}:
            emit("PY-012",node.lineno)
