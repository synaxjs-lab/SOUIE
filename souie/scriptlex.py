"""Bounded JS/TS/JSX lexical analysis. Not a compiler or grammar validator.

Separate code from JSX text, attribute strings, comments, regex literals and
template text. Inspect embedded code expressions, including nested templates.
Offsets refer to the original Python string, for exact reviewable edits.
"""
from __future__ import annotations
from dataclasses import dataclass
import re

TOKEN = re.compile(r"""(?P<space>\s+)|(?P<comment>//[^\r\n]*|/\*[\s\S]*?\*/)|(?P<string>"(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*')|(?P<ident>[A-Za-z_$][\w$]*)|(?P<op>===|!==|==|!=|=>|\?\.|\+=|&&|\|\||\?\?|<=|>=|\.\.\.)|(?P<other>.)""")
REGEX_LITERAL = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\r\n])*\]|[^/\\\[\r\n])+/[A-Za-z]*")
TAG = re.compile(r"[A-Za-z][\w.:-]*")
ATTR = re.compile(r"[A-Za-z_$][\w$:-]*")
MAX_TOKENS=200000
MAX_DEPTH=80
EXPRESSION_START={"=","(","[",":",",","return","=>","!","&&","||","??","?",";","{","yield","case"}
OPEN={"(":")","[":"]","{":"}"}
CLOSE={")","]","}"}

@dataclass(frozen=True,slots=True)
class Token:
    value:str
    line:int
    kind:str
    start:int
    end:int

@dataclass
class LexResult:
    tokens:list[Token]
    issue:str|None=None
    line:int=1

class LexIssue(Exception):
    pass

class Lexer:
    def __init__(self,text,jsx):
        self.text=text
        self.jsx=jsx
        self.pos=0
        self.line=1
        self.tokens=[]
    def advance(self,end):
        self.line+=self.text.count("\n",self.pos,end)
        self.pos=end
    def emit(self,end,kind,value=None):
        if len(self.tokens)>=MAX_TOKENS:raise LexIssue("script_token_limit")
        self.tokens.append(Token(self.text[self.pos:end] if value is None else value,self.line,kind,self.pos,end))
        self.advance(end)
    def previous(self):
        return self.tokens[-1].value if self.tokens else ""
    def space(self):
        p=self.pos
        while p<len(self.text) and self.text[p].isspace():p+=1
        self.advance(p)
    def guard(self,depth):
        if depth>MAX_DEPTH:raise LexIssue("script_nesting_limit")
    def jsx_start(self):
        if not self.jsx or self.text[self.pos]!="<" or self.previous() not in EXPRESSION_START|{""}:return False
        if self.text.startswith("<>",self.pos):return True
        m=TAG.match(self.text,self.pos+1)
        if not m:return False
        tail=self.text[m.end():m.end()+160]
        if not tail or tail[0] not in " \t\r\n/>":return False
        # Common TSX generic arrow form, not an opening markup element.
        if re.match(r"\s+extends\b",tail) and re.search(r">\s*\(",tail):return False
        return True
    def code(self,depth=0,embedded=False):
        self.guard(depth)
        stack=[]
        t=self.text
        while self.pos<len(t):
            p=self.pos;c=t[p]
            if t.startswith("/*",p) and t.find("*/",p+2)<0:raise LexIssue("unterminated_comment")
            if c=="`":
                self.template(depth+1);continue
            if c=="<" and self.jsx_start():
                self.element(depth+1);continue
            if c=="/" and not t.startswith(("//","/*"),p) and self.previous() in EXPRESSION_START|{""}:
                m=REGEX_LITERAL.match(t,p)
                if m:self.emit(m.end(),"regex");continue
            m=TOKEN.match(t,p)
            if not m:raise LexIssue("unsupported_script_character")
            typ=m.lastgroup;value=m.group()
            if typ=="other" and value in {"'",'"'}:raise LexIssue("unterminated_string")
            if typ in {"comment","space"}:
                self.advance(m.end());continue
            if typ=="other":
                if value in OPEN:
                    stack.append(OPEN[value])
                    if len(stack)>MAX_DEPTH*8:raise LexIssue("script_nesting_limit")
                elif value in CLOSE:
                    if embedded and not stack and value=="}":
                        self.emit(m.end(),typ);return
                    if not stack or stack.pop()!=value:raise LexIssue("unbalanced_script_delimiter")
            self.emit(m.end(),typ)
        if stack or embedded:raise LexIssue("unclosed_script_delimiter")
    def expression(self,depth):
        self.guard(depth)
        self.emit(self.pos+1,"other")
        self.code(depth+1,embedded=True)
    def template(self,depth):
        self.guard(depth)
        t=self.text
        self.emit(self.pos+1,"boundary","`")
        while self.pos<len(t):
            end=self.pos
            while end<len(t):
                if t[end]=="\\":end=min(len(t),end+2);continue
                if t[end]=="`" or t.startswith("${",end):break
                end+=1
            if end>self.pos:self.emit(end,"template")
            if end>=len(t):break
            if t[self.pos]=="`":
                self.emit(self.pos+1,"boundary","`");return
            self.emit(self.pos+1,"boundary","$")
            self.expression(depth+1)
        raise LexIssue("unterminated_template")
    def element(self,depth):
        self.guard(depth)
        t=self.text
        # Tag names are boundary tokens, not executable code.
        start=self.pos
        if t.startswith("<>",start):
            name="";self.emit(start+2,"boundary","<jsx>")
        else:
            m=TAG.match(t,start+1)
            if not m:raise LexIssue("unsupported_jsx_tag")
            name=m.group()
            self.emit(m.end(),"boundary","<jsx>")
            while self.pos<len(t):
                self.space()
                if self.pos>=len(t):break
                if t.startswith("/>",self.pos):
                    self.emit(self.pos+2,"boundary","</jsx>");return
                if t[self.pos]==">":
                    self.emit(self.pos+1,"boundary",">jsx");break
                if t[self.pos]=="{":
                    self.expression(depth+1);continue
                m=ATTR.match(t,self.pos)
                if not m:raise LexIssue("unsupported_jsx_attribute")
                self.emit(m.end(),"ident")
                self.space()
                if self.pos<len(t) and t[self.pos]=="=":
                    self.emit(self.pos+1,"other")
                    self.space()
                    if self.pos>=len(t):raise LexIssue("unclosed_jsx_attribute")
                    if t[self.pos]=="{":self.expression(depth+1)
                    elif t[self.pos] in {'"',"'"}:
                        end=t.find(t[self.pos],self.pos+1)
                        if end<0:raise LexIssue("unterminated_jsx_attribute")
                        self.emit(end+1,"jsx_string")
                    elif t[self.pos]=="<":self.element(depth+1)
                    else:raise LexIssue("unsupported_jsx_attribute")
            else:raise LexIssue("unclosed_jsx_tag")
        while self.pos<len(t):
            p=self.pos
            if t.startswith("</",p):
                if not name and t.startswith("</>",p):
                    self.emit(p+3,"boundary","</jsx>");return
                m=TAG.match(t,p+2)
                if not m or m.group()!=name:raise LexIssue("mismatched_jsx_tag")
                end=m.end()
                while end<len(t) and t[end].isspace():end+=1
                if end>=len(t) or t[end]!=">":raise LexIssue("unclosed_jsx_tag")
                self.emit(end+1,"boundary","</jsx>");return
            if t[p]=="<":self.element(depth+1);continue
            if t[p]=="{":self.expression(depth+1);continue
            # Ordinary JSX text may contain apostrophes, quotes and words that
            # resemble source. Never tokenize it as JavaScript.
            end=p+1
            while end<len(t) and t[end] not in "<{":end+=1
            self.advance(end)
        raise LexIssue("unclosed_jsx_element")

def lex_script(text,jsx=False):
    lexer=Lexer(text,jsx)
    try:
        lexer.code()
    except (LexIssue,RecursionError) as e:
        return LexResult(lexer.tokens,str(e) if isinstance(e,LexIssue) else "script_nesting_limit",lexer.line)
    return LexResult(lexer.tokens,None,lexer.line)

def script_tokens(text,jsx=False):
    r=lex_script(text,jsx)
    return [(t.value,t.line,t.kind) for t in r.tokens], bool(r.issue)

def for_path(path):
    return path.lower().endswith((".jsx",".tsx",".js",".mjs",".cjs"))
