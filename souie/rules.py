"""Small, versioned static review rules. No execution, network or source excerpts."""
from __future__ import annotations

from dataclasses import dataclass, asdict
import ast
import json
import re
from pathlib import PurePosixPath
from .extended import lex_script, for_path, script_checks, python_checks
from .frameworks import clean_jsonc, dotenv_entry

@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    weight: int
    scope: str
    explanation: str
    fix: str

RULES = (
    Rule("SEC-001", "Credential-like literal in source", "Secrets", "high", 5, "text", "A sensitive-looking name has a non-placeholder literal value. Its validity is unknown.", "Move real credentials into a protected secret store, remove them from source and rotate any exposed value."),
    Rule("PY-001", "Flask-style debug enabled", "Configuration", "medium", 2, "python", "An app.run call explicitly enables debug mode. Deployment exposure is not established.", "Disable debugging in production and control development settings independently."),
    Rule("PY-002", "TLS certificate verification disabled", "Transport", "high", 5, "python", "A recognized Python HTTP client call explicitly sets verify=False. This is an observed source configuration, not a live TLS test.", "Keep certificate verification enabled and configure trusted certificates correctly."),
    Rule("PY-003", "Constructed SQL passed to execution", "Data access", "high", 5, "python", "A query-style execution call receives a constructed string with a literal SQL-shaped beginning. This does not establish that untrusted data reaches it.", "Use bound query parameters for data and allowlisted identifiers for variable SQL structure."),
    Rule("PY-004", "Dynamic code evaluation", "Runtime safety", "medium", 2, "python", "A direct eval or exec call needs contextual review of its input and trust boundary.", "Replace dynamic evaluation with a restricted parser or explicit operations where possible."),
    Rule("JS-001", "Raw HTML rendering", "Browser safety", "medium", 2, "js", "An HTML assignment or raw HTML rendering API is present; input origin and sanitization are not verified.", "Render untrusted text as text. If HTML is necessary, validate and sanitize it with a maintained implementation."),
    Rule("JS-002", "Browser-persistent token storage", "Sessions", "medium", 2, "js", "A literal credential-like storage key is passed to browser local storage. This does not prove that a usable token is stored.", "Review session exposure and consider protected HttpOnly cookies with appropriate CSRF controls or a short-lived in-memory session design."),
    Rule("CFG-001", "Wildcard CORS header", "Configuration", "low", 1, "text", "A literal wildcard Access-Control-Allow-Origin policy merits review. Public read-only resources may legitimately use it.", "Restrict origins for private APIs and assess credentialed requests separately."),
    Rule("SEC-002", "Private key marker in source", "Secrets", "high", 5, "text", "A private-key header appears in inspected source or configuration; it may be a fixture rather than a real key.", "Keep private keys outside source control. Rotate any exposed real key and review its usage."),
    Rule("PY-005", "JWT verification option disabled", "Authentication", "high", 5, "python", "A recognized JWT decode call explicitly disables signature or expiry verification. Its role in authentication is not established.", "Keep verification enabled when trusting tokens; enforce expected issuer, audience, expiry and algorithm at the authentication boundary."),
    Rule("PY-006", "Explicit CSRF exemption", "Authentication", "medium", 2, "python", "A Django CSRF exemption decorator is present. A non-cookie endpoint may legitimately use an exemption.", "Review whether the endpoint is state-changing and uses ambient credentials; retain framework CSRF protection where required."),
    Rule("PY-007", "Pickle deserialization", "Runtime safety", "medium", 2, "python", "A recognized pickle loading call requires review of its input trust boundary.", "Use a data-only serialization format for untrusted inputs. Keep trusted serialized data authenticated and isolated."),
    Rule("PY-008", "Cookie protection setting disabled", "Sessions", "high", 5, "python", "A recognized settings assignment explicitly disables Secure or HttpOnly protection. Local development may intentionally differ from production.", "Review production cookie flags, TLS, session design and CSRF controls; enable the appropriate protections."),
    Rule("PY-009", "Debug setting enabled", "Configuration", "medium", 2, "python", "A settings-style Python module explicitly enables DEBUG. The deployed configuration is not known.", "Disable production debug output and manage development settings separately."),
    Rule("PY-010", "Wildcard allowed-host setting", "Configuration", "medium", 2, "python", "A settings-style Python module allows every host. Reverse proxy policy is not verified.", "Set an explicit production host allowlist and validate the proxy configuration."),
    Rule("PY-011", "Unsafe YAML loader selection", "Runtime safety", "medium", 2, "python", "A recognized YAML load call selects a loader requiring trusted input.", "Use a data-only safe loader when processing untrusted YAML and constrain input size."),
    Rule("PY-012", "Legacy digest algorithm", "Data protection", "low", 1, "python", "MD5 or SHA-1 appears in a recognized hash call. Non-security checksums may be legitimate.", "Review the purpose. Use modern algorithms for integrity and dedicated password hashing for passwords."),
    Rule("PY-013", "Explicit open permission policy", "Authorization", "medium", 2, "python", "A Django REST Framework permission setting explicitly includes AllowAny. Public endpoints may correctly use this policy; endpoint sensitivity and object permissions are not assessed.", "Review the endpoint purpose and enforce server-side role and ownership checks for private operations. Leave deliberately public endpoints public."),
    Rule("JS-003", "TLS rejection setting disabled", "Transport", "high", 5, "js", "A literal rejectUnauthorized false property appears in script source. Its actual receiver and runtime effect are unknown.", "Review the HTTP/TLS client options and retain certificate verification."),
    Rule("JS-004", "Document HTML writing", "Browser safety", "medium", 2, "js", "A document.write or writeln call merits review of input origin.", "Use DOM APIs that set text without interpreting untrusted markup."),
    Rule("JS-005", "Dynamic JavaScript evaluation", "Runtime safety", "medium", 2, "js", "An eval or new Function call is present. Input origin and authorization are not established.", "Prefer data-only parsing or explicit operations rather than evaluating dynamic input."),
    Rule("JS-006", "JWT decoding without verification in this call", "Authentication", "medium", 2, "js", "A jwt.decode call is present. Decode-only behavior can be legitimate for display; later verification is not assessed.", "Do not trust decoded claims for authorization unless the token has been verified with the expected policy."),
    Rule("JS-007", "Constructed SQL in script query", "Data access", "high", 5, "js", "A recognized query-style method receives an SQL-looking string with concatenation or template interpolation. Input origin and actual database semantics are not established.", "Use the database driver's bound parameters for values and explicit allowlists for any variable identifiers. Review the entire query before modifying it."),
    Rule("CFG-002", "Node TLS verification environment override", "Transport", "high", 5, "dotenv", "A dotenv assignment sets NODE_TLS_REJECT_UNAUTHORIZED to zero; whether it is loaded is unknown.", "Remove the production override and configure trusted certificates."),
    Rule("DEP-001", "Dependency lockfile not found", "Dependencies", "low", 1, "node", "A package manifest with dependencies has no recognized lockfile in the same directory or an ancestor within the scanned project. Workspace configuration may explain this.", "Commit and use an appropriate lockfile for reproducible installs. Review dependency risks separately."),
)
GAPS = (
    ("GAP-001", "Identity and authentication enforcement", "Authentication", 5),
    ("GAP-002", "Server-side authorization and object ownership", "Authorization", 5),
    ("GAP-003", "Session expiry, logout and revocation", "Sessions", 5),
    ("GAP-004", "Live transport, headers and deployment policy", "Transport", 5),
    ("GAP-005", "Known dependency vulnerabilities", "Dependencies", 5),
    ("GAP-006", "Storage encryption and deletion guarantees", "Data protection", 5),
    ("GAP-007", "Business logic and functional behavior", "Correctness", 5),
)
RULE_MAP = {r.id: r for r in RULES}
PY_IDS = {r.id for r in RULES if r.scope=="python"} | {"SEC-001","SEC-002"}
JS_IDS = {r.id for r in RULES if r.scope=="js"} | {"SEC-001","SEC-002","CFG-001"}
KEY_MARKER = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
SECRET_NAME = re.compile(r"(?i)(?:^|[_-])(?:password|passwd|pwd|secret|api[_-]?key|api[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret)(?:$|[_-])|(?i:password|secret|apiKey|apiToken|accessToken|refreshToken|privateKey|clientSecret)$")
SECRET_LINE = re.compile(r'''(?ix)(?:^|[\s,{;])["']?([A-Za-z_$][\w$-]{0,95})["']?\s*[:=]\s*(["'])([^\r\n"'\\]{1,256})\2''')
PLACEHOLDER = re.compile(r"(?i)^(?:\$\{|<|\{\{|your[_ -]|example|sample|dummy|placeholder|replace|changeme|change_me|insert|todo|test[_ -]|demo[_ -]|development[_ -]|redacted|\*+|x{4,}|none$|null$)")
JS_SUFFIX = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
TEXT_SUFFIX = JS_SUFFIX | {".py", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".properties", ".html", ".htm", ".css", ".sql", ".txt", ".md", ".conf", ".xml", ".lock"}
LOCK_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}
KNOWN_NAMES = {"dockerfile", "makefile", "pipfile", "pipfile.lock", ".env", "requirements.txt", "package.json"} | LOCK_NAMES

def kind(path: str) -> str:
    return PurePosixPath(path).suffix.lower()

def supported(path: str) -> bool:
    p = PurePosixPath(path)
    name = p.name.lower()
    return bool(applicable_rule_ids(path))

def applicable_rule_ids(path: str) -> set[str]:
    """Rules whose input scope could be affected by a skipped file."""
    suffix = kind(path)
    name = PurePosixPath(path).name.lower()
    if name in LOCK_NAMES:
        return set()  # Inventory presence only, no vulnerability database.
    if suffix == ".py":
        return set(PY_IDS)
    if suffix in JS_SUFFIX:
        return set(JS_IDS)
    if suffix in {".json",".yaml",".yml",".toml",".ini",".cfg",".env",".properties",".conf",".html",".htm"} or name == ".env" or name.startswith(".env.") or name in {"dockerfile","wrangler.jsonc"}:
        return {"SEC-001", "SEC-002", "CFG-001"} | ({"DEP-001"} if name == "package.json" else set()) | ({"CFG-002"} if name == ".env" or name.startswith(".env.") else set())
    return set()

def _credential(name: str, value: object) -> bool:
    return bool(SECRET_NAME.search(name) and isinstance(value, str) and len(value.strip()) >= 8 and not PLACEHOLDER.search(value.strip()))

def _finding(rule_id: str, path: str, line: int, confidence: str = "review") -> dict:
    r = RULE_MAP[rule_id]
    return {"rule_id": r.id, "title": r.title, "category": r.category,
            "severity": r.severity, "confidence": confidence, "path": path,
            "line": max(1, line), "evidence": "Pattern matched; source values intentionally omitted.",
            "explanation": r.explanation, "remediation": r.fix}

def _callee(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_callee(node.value)}.{node.attr}"
    return ""

def _string_construction(node: ast.AST) -> bool:
    return (isinstance(node, ast.JoinedStr)
            or isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod))
            or isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format")

def _sql_prefix(node: ast.AST) -> bool:
    # Narrow heuristic: static leading SQL text only. Variable/aliased query
    # assembly is outside this rule's scope.
    while isinstance(node,ast.BinOp) and isinstance(node.op,(ast.Add,ast.Mod)):
        node=node.left
    if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=="format":
        node=node.func.value
    if isinstance(node,ast.JoinedStr):
        node=node.values[0] if node.values else None
    return isinstance(node,ast.Constant) and isinstance(node.value,str) and bool(re.match(r"(?i)^\s*(?:select|insert|update|delete|with|replace)\b",node.value))


def analyze_text(path: str, text: str, diagnostics=None, framework=None) -> tuple[list[dict], set[str], set[str]]:
    """Returns findings, rules actually checked, rules whose analysis was incomplete."""
    found: list[dict] = []
    checked: set[str] = set()
    incomplete: set[str] = set()
    def emit(rule_id: str, path: str, line: int, confidence: str = "review"):
        if len(found) >= 150:
            incomplete.update(applicable_rule_ids(path))
            return
        found.append(_finding(rule_id, path, line, confidence))
    suffix = kind(path)
    name = PurePosixPath(path).name.lower()
    is_config = suffix in {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".properties", ".conf"} or name == ".env" or name.startswith(".env.")
    # Wrangler JSONC is parsed as JSON (without executing code), and comments
    # must not introduce false flags. Preserve source line numbering.
    if name == "wrangler.jsonc":
        try:
            text=clean_jsonc(text)
            if not isinstance(json.loads(text),dict):raise ValueError("expected object")
            is_config=True
        except (ValueError,RecursionError):
            if diagnostics is not None:diagnostics.append({"reason":"jsonc_parse_error","line":None})
            return [],set(),applicable_rule_ids(path)
    # Comments, docs and CSS are intentionally not included in literal pattern checks.
    if is_config or suffix in {".html", ".htm"} or name == "dockerfile":
        checked.update({"SEC-001", "SEC-002", "CFG-001"})
        if name == ".env" or name.startswith(".env."): checked.add("CFG-002")
        for i, raw in enumerate(text.splitlines(), 1):
            if raw.lstrip().startswith(("//", "#", "<!--", "*")):
                continue
            if KEY_MARKER.search(raw): emit("SEC-002",path,i)
            if re.fullmatch(r"""\s*NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*(?:0|['"]0['"])\s*(?:#.*)?""",raw) and "CFG-002" in checked: emit("CFG-002",path,i,"observed")
            if name.startswith(".env.") or name == ".env":
                entry=dotenv_entry(raw)
                if entry and _credential(*entry):emit("SEC-001",path,i)
            else:
                for m in SECRET_LINE.finditer(raw):
                    if _credential(m.group(1), m.group(3)):
                        emit("SEC-001", path, i)
            if re.search(r"""(?i)access-control-allow-origin["']?\s*[:=,]\s*["']\*["']""", raw):
                emit("CFG-001", path, i)

    if suffix == ".py":
        try:
            tree = ast.parse(text, filename="<source>")
        except (SyntaxError, ValueError, RecursionError) as exc:
            incomplete.update(applicable_rule_ids(path))
            if diagnostics is not None: diagnostics.append({"reason":"python_parse_error","line":getattr(exc,"lineno",1) or 1})
        else:
            checked.update(PY_IDS)
            if framework is not None:framework.observe(path,text,tree)
            python_checks(path,tree,lambda rule,line,confidence="review":emit(rule,path,line,confidence))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if isinstance(node.value, ast.Constant):
                        for target in targets:
                            if _credential(_callee(target).split(".")[-1], node.value.value):
                                emit("SEC-001", path, node.lineno)
                if not isinstance(node, ast.Call):
                    continue
                call = _callee(node.func)
                kws = {k.arg: k.value for k in node.keywords if k.arg}
                if call == "app.run" and isinstance(kws.get("debug"), ast.Constant) and kws["debug"].value is True:
                    emit("PY-001", path, node.lineno, "observed")
                if re.match(r"^(requests|httpx)\.(get|post|put|patch|delete|head|request|Client|AsyncClient)$", call):
                    if isinstance(kws.get("verify"), ast.Constant) and kws["verify"].value is False:
                        emit("PY-002", path, node.lineno, "observed")
                if call.rsplit(".", 1)[-1] in {"execute", "executemany"} and node.args and _string_construction(node.args[0]) and _sql_prefix(node.args[0]):
                    emit("PY-003", path, node.lineno)
                if call in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                    emit("PY-004", path, node.lineno)
    if suffix in JS_SUFFIX:
        checked.update(JS_IDS)
        lexed=lex_script(text,jsx=for_path(path))
        tokens=[(t.value,t.line,t.kind) for t in lexed.tokens]
        script_checks(tokens,lambda rule,line,confidence="review":emit(rule,path,line,confidence),_credential,path)
        for value,line,typ in tokens:
            if typ in {"string","template"} and KEY_MARKER.search(value):
                emit("SEC-002",path,line)
        if lexed.issue or suffix in {".vue",".svelte"}:
            incomplete.update(JS_IDS)
            if diagnostics is not None: diagnostics.append({"reason":lexed.issue or "mixed_template_format","line":lexed.line})
    return found, checked, incomplete

def analyze_manifest(path: str, text: str, all_paths: set[str], inventory_complete: bool) -> tuple[list[dict], set[str], set[str]]:
    if PurePosixPath(path).name != "package.json":
        return [], set(), set()
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return [], set(), {"DEP-001"}
    if not isinstance(obj, dict):
        return [], set(), {"DEP-001"}
    has_deps = any(isinstance(obj.get(key), dict) and obj[key] for key in ("dependencies", "devDependencies", "optionalDependencies"))
    if not has_deps:
        return [], set(), set()
    if not inventory_complete:
        return [], set(), {"DEP-001"}
    parent = PurePosixPath(path).parent
    while True:
        if any((parent / lock).as_posix() in all_paths for lock in LOCK_NAMES):
            return [], {"DEP-001"}, set()
        if parent == PurePosixPath("."):
            break
        parent = parent.parent
    return [_finding("DEP-001", path, 1)], {"DEP-001"}, set()
