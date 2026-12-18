"""Private local Z3 C API worker: integer clauses only, no SMT-LIB commands."""
import ctypes as C, json, os, sys, hashlib, resource, socket

MAX_VARS=6000;MAX_CLAUSES=24000;MAX_INPUT=2_000_000;MAX_RLIMIT=2_000_000;TIMEOUT=750
def guard(event,args):
    if event.startswith("socket.") or event in {"subprocess.Popen","os.system","os.exec","os.posix_spawn","os.fork","os.forkpty"}:
        raise PermissionError("worker denied "+event)
def api(path):
    z=C.CDLL(path)
    P=C.c_void_p;I=C.c_int;U=C.c_uint;B=C.c_bool;S=C.c_char_p
    def fn(name,ret,*args):
        f=getattr(z,"Z3_"+name);f.restype=ret;f.argtypes=list(args);return f
    getver=fn("get_version",None,*([C.POINTER(U)]*4));v=[U() for _ in range(4)]
    getver(*(C.byref(x) for x in v));version=".".join(str(x.value) for x in v)
    f={}
    for name,ret,args in [
      ("mk_config",P,()),("del_config",None,(P,)),("mk_context",P,(P,)),("del_context",None,(P,)),
      ("mk_solver",P,(P,)),("solver_inc_ref",None,(P,P)),("solver_dec_ref",None,(P,P)),
      ("mk_params",P,(P,)),("params_inc_ref",None,(P,P)),("params_dec_ref",None,(P,P)),
      ("mk_string_symbol",P,(P,S)),("params_set_uint",None,(P,P,P,U)),("solver_set_params",None,(P,P,P)),
      ("mk_bool_sort",P,(P,)),("mk_const",P,(P,P,P)),("mk_not",P,(P,P)),("mk_false",P,(P,)),
      ("mk_or",P,(P,U,C.POINTER(P))),("solver_assert",None,(P,P,P)),("solver_check",I,(P,P)),
      ("solver_get_model",P,(P,P)),("model_inc_ref",None,(P,P)),("model_dec_ref",None,(P,P)),
      ("model_eval",B,(P,P,P,B,C.POINTER(P))),("get_bool_value",I,(P,P))]:
        f[name]=fn(name,ret,*args)
    return z,version,f

def validate(r):
    if type(r) is not dict or set(r)!={"nvars","clauses","rlimit"}:raise ValueError("request_schema")
    n=r["nvars"];cs=r["clauses"];rl=r["rlimit"]
    if type(n) is not int or not 0<=n<=MAX_VARS or type(rl) is not int or not 1<=rl<=MAX_RLIMIT:raise ValueError("request_bounds")
    if type(cs) is not list or len(cs)>MAX_CLAUSES:raise ValueError("clause_bounds")
    for cl in cs:
        if type(cl) is not list or len(cl)>MAX_VARS or any(type(x) is not int or not 1<=abs(x)<=n for x in cl):raise ValueError("invalid_literal")
    return n,cs,rl

def solve(f,r):
    n,cs,rl=validate(r)
    cfg=f["mk_config"]();ctx=f["mk_context"](cfg);f["del_config"](cfg)
    s=None;params=None;m=None
    try:
        s=f["mk_solver"](ctx);f["solver_inc_ref"](ctx,s)
        params=f["mk_params"](ctx);f["params_inc_ref"](ctx,params)
        for k,v in ((b"timeout",TIMEOUT),(b"rlimit",rl),(b"random_seed",0)):
            f["params_set_uint"](ctx,params,f["mk_string_symbol"](ctx,k),v)
        f["solver_set_params"](ctx,s,params)
        sort=f["mk_bool_sort"](ctx)
        variables=[f["mk_const"](ctx,f["mk_string_symbol"](ctx,("v"+str(i)).encode()),sort) for i in range(1,n+1)]
        for cl in cs:
            lits=[variables[l-1] if l>0 else f["mk_not"](ctx,variables[-l-1]) for l in cl]
            a=f["mk_false"](ctx) if not lits else lits[0] if len(lits)==1 else f["mk_or"](ctx,len(lits),(C.c_void_p*len(lits))(*lits))
            f["solver_assert"](ctx,s,a)
        status=f["solver_check"](ctx,s)
        if status==-1:return {"status":"UNSAT"}
        if status==0:return {"status":"UNKNOWN"}
        if status!=1:raise RuntimeError("unexpected_solver_status")
        m=f["solver_get_model"](ctx,s);f["model_inc_ref"](ctx,m);assignment=[]
        for i,v in enumerate(variables,1):
            val=C.c_void_p()
            if not f["model_eval"](ctx,m,v,True,C.byref(val)):raise RuntimeError("model_eval_failed")
            b=f["get_bool_value"](ctx,val)
            if b not in (-1,1):raise RuntimeError("unassigned_model_variable")
            assignment.append(i if b==1 else -i)
        return {"status":"SAT","assignment":assignment}
    finally:
        if m:f["model_dec_ref"](ctx,m)
        if params:f["params_dec_ref"](ctx,params)
        if s:f["solver_dec_ref"](ctx,s)
        f["del_context"](ctx)

def main():
    if len(sys.argv)!=4:raise SystemExit(2)
    path,digest,version=sys.argv[1:]
    sys.addaudithook(guard)
    try:socket.socket()
    except PermissionError:pass
    else:raise RuntimeError("socket_guard")
    resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(180,180))
    if not os.path.isabs(path) or hashlib.sha256(open(path,"rb").read()).hexdigest()!=digest:raise RuntimeError("library_identity")
    z,actual,f=api(path)
    if actual!=version:raise RuntimeError("library_version")
    print(json.dumps({"ready":True,"version":actual,"sha256":digest}),flush=True)
    while True:
        line=sys.stdin.buffer.readline(MAX_INPUT+1)
        if not line:break
        if len(line)>MAX_INPUT or not line.endswith(b"\n"):raise RuntimeError("oversized_request")
        try:r=solve(f,json.loads(line))
        except (ValueError,TypeError,KeyError,RuntimeError,MemoryError):r={"status":"ERROR"}
        print(json.dumps(r,separators=(",",":")),flush=True)
if __name__=="__main__":main()
