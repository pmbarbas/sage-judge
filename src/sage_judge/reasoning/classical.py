"""Separate classical arm; all conclusions certificate-backed or fail closed."""
from .formal import check_forms,ground,sha,DEFAULT,Unsupported,Limit
from .certsolver import compile_cnf,solve
from .certverify import verify,InvalidCertificate
from .portfolio import PortfolioLimit, valid_trace
from .z3_provider import solve as external_solve, valid_route, ProviderUnavailable
def analyze(prem,q,limits=None,*,provider=None):
    lim=dict(DEFAULT if limits is None else limits)
    result={"input_sha256":sha({"premises":prem,"query":q}),"limits":lim,"scenarios":{},"external_identity":None if provider is None else dict(provider.identity)}
    try:
        check_forms(prem,q)
        for name in ("base","query","neg_query"):
            g=ground(prem,q,name,lim);c=compile_cnf(g,lim);s=solve(c,lim) if provider is None else external_solve(c,lim,provider);v=verify(c,g,s,lim)
            result["scenarios"][name]={"ground_sha256":sha(g),"cnf_sha256":sha(c),"ground_count":len(g["formulas"]),"atom_count":len(c["atom_vars"]),"clause_count":len(c["clauses"]),"solver":s,"certificate_check":v}
            if name=="base" and s["status"]=="UNSAT":
                result["posture"]="INCONSISTENT";break
        else:
            p=result["scenarios"]["query"]["solver"]["status"];n=result["scenarios"]["neg_query"]["solver"]["status"]
            result["posture"]={("SAT","UNSAT"):"SUPPORTED",("UNSAT","SAT"):"REFUTED",("SAT","SAT"):"UNKNOWN"}.get((p,n),"INTEGRITY_HOLD")
    except (Unsupported,Limit,InvalidCertificate,ProviderUnavailable) as e:
        result["posture"]="UNSUPPORTED" if isinstance(e,Unsupported) else "RESOURCE_LIMIT" if isinstance(e,Limit) else "BACKEND_UNAVAILABLE" if isinstance(e,ProviderUnavailable) else "INTEGRITY_HOLD"
        result["reason"]=str(e)
        if isinstance(e,PortfolioLimit):result["held_search"]={"scenario":name,**e.trace}
    result["digest"]=sha(result);return result
def validate_record(record,prem,q,*,external_identity=None):
    """Certificate-based verification without re-running SAT search."""
    try:
        if record.get("digest")!=sha({k:v for k,v in record.items() if k!="digest"}):return False
        if record.get("input_sha256")!=sha({"premises":prem,"query":q}):return False
        if record.get("external_identity")!=external_identity:return False
        lim=record["limits"]
        if set(lim)!=set(DEFAULT) or any(type(v) is not int or v<1 or v>DEFAULT[k] for k,v in lim.items()):return False
        posture=record["posture"]
        if posture not in {"SUPPORTED","REFUTED","UNKNOWN","INCONSISTENT"}:return False
        check_forms(prem,q)
        expected={"base"} if posture=="INCONSISTENT" else {"base","query","neg_query"}
        if set(record["scenarios"])!=expected:return False
        sts={}
        for name in sorted(expected):
            c0=record["scenarios"][name];g=ground(prem,q,name,lim);c=compile_cnf(g,lim)
            if (c0["ground_sha256"],c0["cnf_sha256"])!=(sha(g),sha(c)):return False
            if (c0["ground_count"],c0["atom_count"],c0["clause_count"])!=(len(g["formulas"]),len(c["atom_vars"]),len(c["clauses"])):return False
            if not valid_route(c0["solver"],lim,external_identity):return False
            if verify(c,g,c0["solver"],lim)!=c0["certificate_check"]:return False
            sts[name]=c0["solver"]["status"]
        if sts["base"]=="UNSAT":return posture=="INCONSISTENT" and set(sts)=={"base"}
        return posture=={("SAT","UNSAT"):"SUPPORTED",("UNSAT","SAT"):"REFUTED",("SAT","SAT"):"UNKNOWN"}.get((sts["query"],sts["neg_query"]))
    except (ValueError,TypeError,KeyError,IndexError,RecursionError):return False
