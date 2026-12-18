"""Certificate checker. Does not call the SAT search algorithm."""
from .formal import evaluate,sha
class InvalidCertificate(ValueError):pass
def require(cond,code):
    if not cond:raise InvalidCertificate(code)
def verify(cnf,grounded,sol,lim):
    clauses=cnf["clauses"];n=cnf["nvars"];cert=sol["certificate"];checks=0
    def check_lit(l):return type(l) is int and l!=0 and abs(l)<=n
    def value(l,env):return env[abs(l)]==(l>0) if abs(l) in env else None
    if sol["status"]=="SAT":
        a=cert["assignment"]
        require(type(a) is list and len(a)==n and all(check_lit(l) for l in a),"bad_sat_assignment")
        require({abs(l) for l in a}==set(range(1,n+1)),"duplicate_assignment_variable")
        env={abs(l):l>0 for l in a}
        require(all(any(value(l,env) is True for l in c) for c in clauses),"sat_clause_unsatisfied")
        original={key:env[v] for key,v in cnf["atom_vars"].items()}
        require(all(evaluate(f["expr"],original) for f in grounded["formulas"]),"sat_source_formula_unsatisfied")
        return {"valid":True,"kind":"SAT_MODEL","checked_clauses":len(clauses),"checked_formulas":len(grounded["formulas"])}
    require(sol["status"]=="UNSAT","unknown_solver_status")
    def walk(node,env,depth):
        nonlocal checks
        checks+=1
        require(checks<=lim["max_search_steps"] and depth<=lim["max_depth"],"certificate_budget")
        require(type(node) is dict and type(node.get("units")) is list,"bad_proof_node")
        env=dict(env)
        for pair in node["units"]:
            checks+=1;require(checks<=lim["max_search_steps"],"certificate_budget")
            require(type(pair) is list and len(pair)==2,"bad_unit_step")
            lit,idx=pair
            require(check_lit(lit) and type(idx) is int and 0<=idx<len(clauses),"bad_unit_reason")
            c=clauses[idx]
            require(lit in c and abs(lit) not in env and all(value(l,env) is False for l in c if l!=lit),"not_a_unit_clause")
            env[abs(lit)]=lit>0
        if "conflict" in node:
            require(set(node)=={"units","conflict"},"conflict_node_fields")
            i=node["conflict"]
            require(type(i) is int and 0<=i<len(clauses) and all(value(l,env) is False for l in clauses[i]),"not_a_conflict")
        else:
            require(set(node)=={"units","branch","positive","negative"},"branch_node_fields")
            v=node["branch"];require(type(v) is int and 1<=v<=n and v not in env,"invalid_branch")
            walk(node["positive"],{**env,v:True},depth+1);walk(node["negative"],{**env,v:False},depth+1)
    walk(cert,{},0)
    return {"valid":True,"kind":"UNSAT_REFUTATION","checked_proof_steps":checks}
