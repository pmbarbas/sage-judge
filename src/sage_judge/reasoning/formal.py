"""Lossless bounded EPR formal grammar and source-bound grounding."""
from __future__ import annotations
import re, json, hashlib, unicodedata, itertools
class Unsupported(ValueError): pass
class Limit(ValueError): pass
def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(x):return hashlib.sha256(x if isinstance(x,bytes) else canon(x)).hexdigest()

TOK=re.compile(r"\s*(∀|∃|¬|∧|∨|⊕|→|↔|[(),=]|[^\W\d]\w*)",re.UNICODE)
ID=re.compile(r"[^\W\d]\w*\Z",re.UNICODE)
class Parser:
    def __init__(self,s):
        if not isinstance(s,str) or not s.strip():raise Unsupported("empty_formula")
        self.ts=[];i=0
        while i<len(s):
            if not s[i:].strip():break
            m=TOK.match(s,i)
            if not m:raise Unsupported("unsupported_token")
            self.ts.append(m[1]);i=m.end()
        if len(self.ts)>700:raise Limit("formula_token_limit")
        self.i=0
    def peek(self):return self.ts[self.i] if self.i<len(self.ts) else None
    def pop(self,w=None):
        p=self.peek()
        if p is None or w is not None and p!=w:raise Unsupported("malformed_formula")
        self.i+=1;return p
    def name(self):
        p=self.pop()
        if not ID.fullmatch(p):raise Unsupported("malformed_identifier")
        return p
    def parse(self):
        n=self.expr({},0)
        if self.peek() is not None:raise Unsupported("trailing_formula_tokens")
        return n
    def expr(self,env,minp):
        n=self.unary(env);seen_xor=False
        prec={"↔":1,"→":2,"∨":3,"⊕":3,"∧":4};ops={"↔":"iff","→":"imp","∨":"or","⊕":"xor","∧":"and"}
        while self.peek() in prec and prec[self.peek()]>=minp:
            op=self.pop();p=prec[op]
            # Chained XOR and mixed unparenthesized OR/XOR are ambiguous.
            if op=="⊕" and (seen_xor or n[0]=="or"):raise Unsupported("ambiguous_xor")
            if op=="∨" and seen_xor:raise Unsupported("ambiguous_xor")
            if op=="⊕":seen_xor=True
            rhs=self.expr(env,p if op=="→" else p+1)
            n=[ops[op],n,rhs]
        return n
    def unary(self,env):
        p=self.peek()
        if p=="¬":self.pop();return ["not",self.unary(env)]
        if p in ("∀","∃"):
            kind="all" if self.pop()=="∀" else "ex";name=self.name()
            if name in env:raise Unsupported("shadowed_variable")
            # Scope of unparenthesized prefix extends through expression.
            v=name
            env2={**env,name:v}
            # If parenthesized matrix, consume just that matrix. Otherwise whole expression.
            body=self.unary(env2) if self.peek() in ("∀","∃","(") else self.expr(env2,0)
            return [kind,v,body]
        if p=="(":
            self.pop();n=self.expr(env,0);self.pop(")");return n
        name=self.name();self.pop("(")
        args=[]
        while True:
            a=self.name()
            if a in env:term=["v",env[a]]
            else:
                if re.fullmatch(r"[xyzuvw][0-9]*",a):raise Unsupported("unbound_variable_symbol")
                term=["c",a]
            args.append(term)
            if self.peek()!=",":break
            self.pop()
        self.pop(")");return ["atom",name,args]

def parse(s):return Parser(s).parse()
def neg(n):return ["not",n]
def prefix_matrix(n):
    # Only leading quantifiers/negations may introduce binders. Flipping leading
    # not is valid; all remaining inner quantifiers are rejected.
    prefix=[];flip=False
    while n[0] in ("all","ex","not"):
        if n[0]=="not":flip=not flip;n=n[1];continue
        k,v,n=n
        if flip:k="ex" if k=="all" else "all"
        prefix.append((k,v))
    if flip:n=neg(n)
    bound=set();saw_all=False
    for k,v in prefix:
        if v in bound:raise Unsupported("duplicate_variable")
        if k=="all":saw_all=True
        elif saw_all:raise Unsupported("dependent_existential_outside_EPR")
        bound.add(v)
    def visit(x):
        k=x[0]
        if k in ("all","ex"):raise Unsupported("nested_quantifier_outside_prefix")
        if k=="atom":
            if not x[2]:raise Unsupported("zero_arity")
            if any(a[0]=="v" and a[1] not in bound for a in x[2]):raise Unsupported("free_variable")
            if any(a[0] not in ("v","c") for a in x[2]):raise Unsupported("unsupported_term")
        elif k in ("not","and","or","xor","imp","iff"):
            if len(x)!=(2 if k=="not" else 3):raise Unsupported("bad_connective")
            for ch in x[1:]:visit(ch)
        else:raise Unsupported("unsupported_formula")
    visit(n);return prefix,n

def atoms(n):
    if n[0]=="atom":yield n
    else:
        for x in n[1:]:
            if isinstance(x,list):yield from atoms(x)
def check_forms(prem,q):
    if not prem:raise Unsupported("no_premises")
    signatures={}
    for node in [*prem,q,neg(q)]:
        _,m=prefix_matrix(node)
        for a in atoms(m):
            if signatures.setdefault(a[1],len(a[2]))!=len(a[2]):raise Unsupported("predicate_arity_conflict")
    return signatures
DEFAULT={"max_ground_formulas":2000,"max_atoms":500,"max_cnf_vars":6000,"max_clauses":24000,"max_search_steps":2000000,"max_depth":256}
def ground(prem,q,scenario,limits=None):
    lim=limits or DEFAULT
    forms=[("P"+str(i+1),n) for i,n in enumerate(prem)]
    if scenario=="query":forms.append(("Q",q))
    elif scenario=="neg_query":forms.append(("NQ",neg(q)))
    elif scenario!="base":raise Unsupported("unknown_scenario")
    processed=[];constants=set()
    # Use one common vocabulary across three scenarios, including query constants.
    for n in [*prem,q]:
        _,m=prefix_matrix(n)
        constants|={a[1] for atom in atoms(m) for a in atom[2] if a[0]=="c"}
    for sid,n in forms:
        prefix,m=prefix_matrix(n);e={};us=[]
        for kind,name in prefix:
            if kind=="ex":
                # Prefix is existential* universal*. Fresh object witnesses per sentence.
                c="__sage_r2_witness_"+sid+"_"+name
                if c in constants:raise Unsupported("witness_namespace_collision")
                constants.add(c);e[name]=c
            else:us.append(name)
        processed.append((sid,m,e,us))
    if not constants:constants={"__sage_r2_domain_0"}
    constants=sorted(constants);result=[]
    if sum(len(constants)**len(us) for _,_,_,us in processed)>lim["max_ground_formulas"]:raise Limit("ground_formula_limit")
    def inst(n,env):
        if n[0]=="atom":
            return ["atom",n[1],[["c",env[a[1]]] if a[0]=="v" else a for a in n[2]]]
        return [n[0],*(inst(x,env) for x in n[1:])]
    for sid,m,e,us in processed:
        for vs in itertools.product(constants,repeat=len(us)):
            env={**e,**dict(zip(us,vs))}
            result.append({"source":sid,"substitution":env,"expr":inst(m,env)})
    if len({sha(a) for r in result for a in atoms(r["expr"])})>lim["max_atoms"]:raise Limit("ground_atom_limit")
    return {"scenario":scenario,"domain":constants,"formulas":result}
def atom_key(n):return canon(n).decode()
def evaluate(n,assignment):
    k=n[0]
    if k=="atom":return bool(assignment[atom_key(n)])
    if k=="not":return not evaluate(n[1],assignment)
    a=evaluate(n[1],assignment);b=evaluate(n[2],assignment)
    return {"and":a and b,"or":a or b,"xor":a!=b,"imp":not a or b,"iff":a==b}[k]
def render(n):
    """For exact syntax where R1 can represent it, including author parser conversion."""
    k=n[0]
    if k=="atom":return n[1]+"("+",".join(a[1] for a in n[2])+")"
    if k=="not":return "¬("+render(n[1])+")"
    if k in ("all","ex"):return ("∀" if k=="all" else "∃")+n[1]+" ("+render(n[2])+")"
    op={"and":"∧","or":"∨","xor":"⊕","imp":"→","iff":"↔"}[k]
    return "("+render(n[1])+op+render(n[2])+")"
