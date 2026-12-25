"""Conservative exact-span repair candidates and in-memory static diff checks."""
from __future__ import annotations
import ast
from collections import Counter
from pathlib import PurePosixPath
import re
from .extended import dotted
from .rules import analyze_text, RULE_MAP
from .scriptlex import lex_script, for_path

SUGGESTION_IDS={"PY-001","PY-002","PY-008","PY-009","PY-011","JS-001","JS-003","CFG-002"}

def _replace_ast(text,node,replacement,note):
    if node.lineno!=node.end_lineno:return None
    lines=text.splitlines(keepends=True)
    raw=lines[node.lineno-1].encode("utf-8")
    lines[node.lineno-1]=(raw[:node.col_offset]+replacement.encode()+raw[node.end_col_offset:]).decode("utf-8")
    return {"text":"".join(lines),"description":note,"kind":"literal_change"}

def extended_suggestion(text,finding):
    rid=finding["rule_id"];line=finding["line"];path=finding["path"]
    if rid in {"PY-008","PY-009","PY-011"}:
        try:tree=ast.parse(text,filename="<source>")
        except (SyntaxError,ValueError,RecursionError):return None
        matches=[]
        settings=PurePosixPath(path).name in {"settings.py","settings_prod.py","production.py"}
        for node in ast.walk(tree):
            if getattr(node,"lineno",None)!=line:continue
            if rid in {"PY-008","PY-009"} and isinstance(node,(ast.Assign,ast.AnnAssign)):
                ts=node.targets if isinstance(node,ast.Assign) else [node.target]
                if len(ts)!=1:continue
                t=ts[0];name=""
                if settings and isinstance(t,ast.Name):name=t.id
                elif isinstance(t,ast.Subscript) and dotted(t.value)=="app.config" and isinstance(t.slice,ast.Constant) and isinstance(t.slice.value,str):name=t.slice.value
                if not isinstance(node.value,ast.Constant):continue
                if rid=="PY-008" and name in {"SESSION_COOKIE_SECURE","SESSION_COOKIE_HTTPONLY","CSRF_COOKIE_SECURE"} and node.value.value is False:
                    matches.append((node.value,"True","Enable the explicit cookie protection flag. HTTPS and client/session compatibility still require testing."))
                if rid=="PY-009" and settings and name=="DEBUG" and node.value.value is True:
                    matches.append((node.value,"False","Disable the settings debug flag. Confirm production and development settings remain separate."))
            if rid=="PY-011" and isinstance(node,ast.Call) and dotted(node.func)=="yaml.load":
                for kw in node.keywords:
                    if kw.arg=="Loader" and dotted(kw.value) in {"yaml.Loader","yaml.UnsafeLoader"}:
                        if ast.get_source_segment(text,kw.value) in {"yaml.Loader","yaml.UnsafeLoader"}:
                            matches.append((kw.value,"yaml.SafeLoader","Use a data-only safe YAML loader. Test documents that previously relied on custom object types."))
        if len(matches)==1:return _replace_ast(text,*matches[0])
        return None
    if rid=="CFG-002":
        lines=text.splitlines(keepends=True)
        if not 0<line<=len(lines):return None
        m=re.fullmatch(r"""([ \t]*NODE_TLS_REJECT_UNAUTHORIZED[ \t]*=[ \t]*)(['"]?)0\2([ \t]*(?:#[^\n]*)?)(\n?)""",lines[line-1])
        if m:
            lines[line-1]=m[1]+m[2]+"1"+m[2]+m[3]+m[4]
            return {"text":"".join(lines),"description":"Enable Node TLS certificate verification in the explicit dotenv setting. Configure trusted certificates and test the deployed environment.","kind":"literal_change"}
        return None
    if rid not in {"JS-001","JS-003"}:return None
    result=lex_script(text,jsx=for_path(path))
    if result.issue:return None
    ts=result.tokens
    matches=[]
    for i,t in enumerate(ts):
        if t.line!=line or t.kind!="ident":continue
        prev=ts[i-1].value if i else ""
        nxt=[x.value for x in ts[i+1:i+4]]
        if rid=="JS-001" and t.value=="innerHTML" and prev=="." and nxt[:1]==["="]:
            # Only simple assignment, never +=, JSX raw HTML or computed properties.
            matches.append((t,"textContent","Render this assignment as plain text instead of HTML. Use only if markup is not an intended feature; test the UI after the change."))
        if rid=="JS-003" and t.value=="rejectUnauthorized" and nxt[:2]==[":","false"]:
            # Require an explicit recognizable HTTPS agent object, not arbitrary
            # properties in an application object with the same name.
            before=[x.value for x in ts[max(0,i-8):i]]
            marker=["new","https",".","Agent","(","{"]
            if before[-len(marker):]==marker:
                matches.append((ts[i+2],"true","Enable certificate verification on this explicit HTTPS agent option. Test with the correct trusted certificate configuration."))
    if len(matches)!=1:return None
    token,replacement,note=matches[0]
    return {"text":text[:token.start]+replacement+text[token.end:],"description":note,
            "kind":"behavior_change" if rid=="JS-001" else "literal_change"}

def check_draft(path,original,draft,target):
    """Compare static rule counts in the memory-only draft, not live behavior."""
    try:
        bf,bc,bi=analyze_text(path,original)
        af,ac,ai=analyze_text(path,draft)
    except (RecursionError,ValueError,MemoryError):
        return {"status":"unknown","before":None,"after":None,"introduced":[],"incomplete":True}
    b=Counter(f["rule_id"] for f in bf);a=Counter(f["rule_id"] for f in af)
    introduced=[{"rule_id":rid,"title":RULE_MAP[rid].title,"additional":n-b[rid]} for rid,n in sorted(a.items()) if n>b[rid]]
    if target not in bc or target not in ac or target in bi or target in ai:
        status="unknown"
    elif a[target]<b[target]:status="reduced"
    elif a[target]>b[target]:status="increased"
    else:status="unchanged"
    changes=[{"rule_id":rid,"title":RULE_MAP[rid].title,"before":b[rid],"after":a[rid]} for rid in sorted(b.keys()|a.keys()) if b[rid]!=a[rid] and rid in bc and rid in ac and rid not in bi and rid not in ai]
    return {"changes":changes,"status":status,"before":b[target] if target in bc and target not in bi else None,
            "after":a[target] if target in ac and target not in ai else None,
            "introduced":introduced,"incomplete":bool(bi or ai)}
