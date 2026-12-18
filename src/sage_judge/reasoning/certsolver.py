"""Deterministic bounded Tseitin CNF + certificate-producing DPLL."""
from .formal import canon,sha,atom_key,Limit
import itertools
def compile_cnf(grounded,lim):
    clauses=[];origins=[];vmap={};atom_vars={};count=0
    def new():
        nonlocal count
        count+=1
        if count>lim["max_cnf_vars"]:raise Limit("cnf_variable_limit")
        return count
    def add(lits,origin):
        s=set(lits)
        if any(-l in s for l in s):return
        clauses.append(sorted(s,key=lambda x:(abs(x),x)));origins.append(origin)
        if len(clauses)>lim["max_clauses"]:raise Limit("cnf_clause_limit")
    def enc(n,source):
        k=n[0];key=atom_key(n)
        if k=="not":return -enc(n[1],source)
        if key in vmap:return vmap[key]
        if k=="atom":
            v=new();vmap[key]=v;atom_vars[key]=v;return v
        a=enc(n[1],source);b=enc(n[2],source);v=new();vmap[key]=v
        for av,bv in itertools.product((False,True),repeat=2):
            out={"and":av and bv,"or":av or bv,"xor":av!=bv,"imp":not av or bv,"iff":av==bv}[k]
            add([-a if av else a,-b if bv else b,v if out else -v],{"source":source,"subexpr_sha256":sha(n),"kind":"tseitin"})
        return v
    for f in grounded["formulas"]:
        source=f["source"];v=enc(f["expr"],source)
        add([v],{"source":source,"ground_formula_sha256":sha(f),"kind":"assert"})
    return {"nvars":count,"clauses":clauses,"atom_vars":atom_vars,"origins":origins}

from .portfolio import solve
