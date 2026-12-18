"""Certificate-producing, deterministic, shared-credit portfolio.

Credits count explicitly instrumented operations; not CPU cycles, memory,
wall time, or historical R3's differently counted steps. No benchmark inputs
or gold are consulted. A failed strategy cannot renew the global budget.
"""
import collections
from .formal import Limit

POLICY="C1-PORTFOLIO/1"
SCHEDULE=(("indexed_pure", 10), ("short_id", 25), ("weighted_pure", 65))

class BudgetStop(Limit): pass
class PortfolioLimit(Limit):
    def __init__(self,reason,trace):
        super().__init__(reason);self.trace=trace

class Credits:
    def __init__(self,limit):
        self.limit=limit;self.used=0;self.ceiling=limit
    def charge(self,n=1):
        if n<0:raise ValueError("negative_charge")
        if n>self.ceiling-self.used:
            # Work past the ceiling is not executed. Mark the remaining slice
            # unavailable (conservative), even when the next operation costs >1.
            self.used=self.ceiling
            raise BudgetStop("sat_search_limit")
        self.used+=n

def _search(cnf,lim,credits,strategy):
    clauses=cnf["clauses"];occ=collections.defaultdict(list);initial={}
    pay=credits.charge
    for i,c in enumerate(clauses):
        pay(1+len(c));initial[i]=len(c)
        for lit in c:occ[lit].append(i)
    def assign(lit,env,active,queue):
        pay();env[abs(lit)]=lit>0
        for i in occ[lit]:
            pay();active.pop(i,None)
        for i in occ[-lit]:
            pay()
            if i in active:
                active[i]-=1
                if active[i]==0:return i
                if active[i]==1:queue.append(i)
        return None
    def dpll(env,active,depth,decision=None):
        pay(1+len(env)+len(active))
        if depth>lim["max_depth"]:raise BudgetStop("sat_depth_limit")
        env=dict(env);active=dict(active);units=[];queue=collections.deque()
        def conflict(i):return "UNSAT",{"units":units,"conflict":i}
        if decision is None:
            for i,k in active.items():
                pay()
                if k==0:return conflict(i)
                if k==1:queue.append(i)
        else:
            c=assign(decision,env,active,queue)
            if c is not None:return conflict(c)
        while True:
            while queue:
                i=queue.popleft();pay()
                if active.get(i)!=1:continue
                pay(len(clauses[i]))
                pend=[l for l in clauses[i] if abs(l) not in env]
                if len(pend)!=1:raise RuntimeError("unit_index_invariant")
                lit=pend[0];units.append([lit,i]);c=assign(lit,env,active,queue)
                if c is not None:return conflict(c)
            if not active:
                pay(cnf["nvars"])
                return "SAT",{"assignment":[i if env.get(i,False) else -i for i in range(1,cnf["nvars"]+1)]}
            counts=collections.Counter();weights=collections.Counter();short=None
            for i,k in active.items():
                pay(1+len(clauses[i]));pend=[l for l in clauses[i] if abs(l) not in env]
                if len(pend)!=k or k<2:raise RuntimeError("clause_index_invariant")
                counts.update(pend)
                if strategy=="weighted_pure":
                    # Integer inverse-length weights avoid float nondeterminism.
                    w=max(1,1024//(2**min(k,10)))
                    for l in pend:weights[l]+=w
                key=(k,tuple(pend)) if strategy=="short_id" else (k,i)
                if short is None or key<short[0]:short=(key,pend)
            # Pure assignments satisfy every active occurrence, so no remaining
            # active clause contains that literal OR its opposite. Such removed
            # clauses cannot be used as proof reasons; the unchanged checker
            # independently checks all recorded unit/conflict reasons from scratch.
            # Pure steps are deliberately not inserted as fictitious unit steps.
            if strategy!="short_id":
                pay(len(counts))
                pure=[l for l in counts if -l not in counts]
                if pure:
                    for l in sorted(pure,key=lambda l:(abs(l),l)):
                        c=assign(l,env,active,queue)
                        if c is not None:raise RuntimeError("pure_literal_conflict")
                    continue
            if strategy=="short_id":
                v=min(map(abs,short[1]));first=v
            elif strategy=="weighted_pure":
                pay(len(weights))
                v=min({abs(l) for l in weights},key=lambda v:(-(weights[v]+weights[-v]),-max(weights[v],weights[-v]),v))
                first=v if weights[v]>=weights[-v] else -v
            else:
                v=min(map(abs,short[1]),key=lambda v:(-(counts[v]+counts[-v]),v))
                first=v if counts[v]>=counts[-v] else -v
            a,p=dpll(env,active,depth+1,first)
            if a=="SAT":return a,p
            b,q=dpll(env,active,depth+1,-first)
            if b=="SAT":return b,q
            return "UNSAT",{"units":units,"branch":v,"positive":p if first==v else q,"negative":q if first==v else p}
    return dpll({},initial,0)

def solve(cnf,lim):
    cap=lim["max_search_steps"];credits=Credits(cap);attempts=[];cum=0
    for i,(name,percentage) in enumerate(SCHEDULE):
        cum+=percentage
        # Unspent credits can carry forward; spent credits never reset.
        ceiling=(cap*cum)//100
        if ceiling<=credits.used:continue
        credits.ceiling=ceiling;start=credits.used
        try:
            status,cert=_search(cnf,lim,credits,name)
        except BudgetStop as e:
            attempts.append({"strategy":name,"start":start,"end":credits.used,"ceiling":ceiling,"outcome":str(e)})
        else:
            attempts.append({"strategy":name,"start":start,"end":credits.used,"ceiling":ceiling,"outcome":status})
            return {"status":status,"certificate":cert,"steps":credits.used,
                    "portfolio":{"policy":POLICY,"cap":cap,"attempts":attempts}}
    raise PortfolioLimit("sat_portfolio_limit",{"policy":POLICY,"cap":cap,"steps":credits.used,"attempts":attempts})

def valid_trace(sol,lim,held=False):
    """Check record accounting shape, not independent evidence of actual runtime."""
    try:
        cap=lim["max_search_steps"];p=sol if held else sol["portfolio"]
        if p["policy"]!=POLICY or type(p["cap"]) is not int or p["cap"]!=cap:return False
        trace=p["attempts"];end=0;cum=0;expected=[]
        for name,share in SCHEDULE:
            cum+=share;expected.append((name,cap*cum//100))
        if not isinstance(trace,list) or len(trace)>len(expected):return False
        j=0
        for name,ceiling in expected:
            if ceiling<=end:continue
            if j>=len(trace):break
            r=trace[j];j+=1
            if set(r)!={"strategy","start","end","ceiling","outcome"}:return False
            if any(type(r[k]) is not int for k in ("start","end","ceiling")):return False
            if (r["strategy"],r["start"],r["ceiling"])!=(name,end,ceiling) or not end<=r["end"]<=ceiling:return False
            if j<len(trace) and r["outcome"] not in {"sat_search_limit","sat_depth_limit"}:return False
            if r["outcome"]=="sat_search_limit" and r["end"]!=ceiling:return False
            end=r["end"]
        if j!=len(trace) or type(sol["steps"]) is not int or end!=sol["steps"]:return False
        if held:
            return all(r["outcome"] in {"sat_search_limit","sat_depth_limit"} for r in trace) and (len(trace)==len([x for x in expected if x[1]>0]) or end==cap)
        return bool(trace) and trace[-1]["outcome"]==sol["status"] and sol["status"] in {"SAT","UNSAT"}
    except (TypeError,KeyError,IndexError):return False
