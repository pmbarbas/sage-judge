"""One local, pinned Z3 process; it proposes witnesses, never authority."""
from pathlib import Path
import hashlib,json,os,select,subprocess,sys,time
from .formal import Limit
from .certverify import InvalidCertificate
from .portfolio import solve as reference_solve,valid_trace,PortfolioLimit

TIMEOUT_MS=750;PARENT_SECONDS=2.0
class ProviderUnavailable(RuntimeError):pass

def identity(path,version,digest):
    if not isinstance(path,str) or not os.path.isabs(path) or not isinstance(version,str) or not isinstance(digest,str) or len(digest)!=64:
        raise ValueError("explicit_absolute_path_version_hash_required")
    if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:raise ProviderUnavailable("Z3_library_hash_mismatch")
    return {"backend":"Z3_WITNESS_C1_PROOF","version":version,"library_sha256":digest,"timeout_ms":TIMEOUT_MS,"parent_timeout_ms":int(PARENT_SECONDS*1000)}

class Z3Provider:
    def __init__(self,path,version,digest):
        self.identity=identity(path,version,digest)
        self.process=None;self.calls=0;self.dead=False
        worker=str(Path(__file__).with_name("z3_worker.py").resolve())
        self.argv=[sys.executable,"-I","-S",worker,path,digest,version]
    def __enter__(self):
        if self.process is not None or self.dead:raise ProviderUnavailable("provider_not_reusable")
        self.process=subprocess.Popen(self.argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        try:
            a=self._read(time.monotonic()+PARENT_SECONDS)
            if a!={"ready":True,"version":self.identity["version"],"sha256":self.identity["library_sha256"]}:raise ProviderUnavailable("bad_worker_attestation")
        except Exception:
            self.close();raise
        return self
    def _read(self,deadline):
        fd=self.process.stdout.fileno();data=bytearray()
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0 or not select.select([fd],[],[],remaining)[0]:raise TimeoutError("Z3_watchdog")
            chunk=os.read(fd,65536)
            if not chunk:raise ProviderUnavailable("worker_closed")
            data.extend(chunk)
            if len(data)>100_000:raise ProviderUnavailable("worker_frame_limit")
            if b"\n" in data:
                if not data.endswith(b"\n") or data.count(b"\n")!=1:raise ProviderUnavailable("worker_frame_invalid")
                return json.loads(data)
    def propose(self,cnf,lim):
        if self.process is None or self.dead:raise ProviderUnavailable("worker_unavailable")
        request=json.dumps({"nvars":cnf["nvars"],"clauses":cnf["clauses"],"rlimit":lim["max_search_steps"]},separators=(",",":")).encode()+b"\n"
        if len(request)>2_000_000:raise ProviderUnavailable("request_frame_limit")
        self.calls+=1;deadline=time.monotonic()+PARENT_SECONDS;fd=self.process.stdin.fileno();i=0
        try:
            while i<len(request):
                remaining=deadline-time.monotonic()
                if remaining<=0 or not select.select([],[fd],[],remaining)[1]:raise TimeoutError("Z3_write_watchdog")
                i+=os.write(fd,request[i:i+4096])
            r=self._read(deadline)
        except (OSError,ValueError,TimeoutError,ProviderUnavailable):
            self.close();raise ProviderUnavailable("worker_transport_or_timeout")
        if type(r) is not dict or r.get("status") not in {"SAT","UNSAT","UNKNOWN","ERROR"}:raise InvalidCertificate("external_response_schema")
        if set(r)!=({"status","assignment"} if r["status"]=="SAT" else {"status"}):raise InvalidCertificate("external_response_fields")
        if r["status"]=="ERROR":raise ProviderUnavailable("worker_error")
        return r
    def close(self):
        if self.process is not None:
            p=self.process
            if p.poll() is None:
                p.stdin.close()
                try:p.wait(timeout=1)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            for s in (p.stdin,p.stdout):
                if not s.closed:s.close()
            self.process=None
        self.dead=True
    def __exit__(self,*args):self.close()

def solve(cnf,lim,provider):
    """External SAT proposal or local C1 proof. An external UNSAT assertion is never a certificate."""
    reply=provider.propose(cnf,lim)
    meta={"identity":dict(provider.identity),"rlimit":lim["max_search_steps"],"response":reply["status"]}
    if reply["status"]=="SAT":
        return {"status":"SAT","certificate":{"assignment":reply["assignment"]},"steps":0,"external":meta,"route":"EXTERNAL_MODEL"}
    try:r=reference_solve(cnf,lim)
    except PortfolioLimit as e:
        e.trace["external"]=meta;raise
    if reply["status"]=="UNSAT" and r["status"]!="UNSAT":raise InvalidCertificate("external_reference_disagreement")
    return {**r,"external":meta,"route":"REFERENCE_CERTIFICATE"}

def valid_route(sol,lim,expected=None):
    if expected is None:return "external" not in sol and valid_trace(sol,lim)
    try:
        m=sol["external"]
        if m!={"identity":expected,"rlimit":lim["max_search_steps"],"response":m["response"]}:return False
        if sol["route"]=="EXTERNAL_MODEL":
            return m["response"]=="SAT" and sol["status"]=="SAT" and type(sol["steps"]) is int and sol["steps"]==0 and set(sol)=={"status","certificate","steps","external","route"}
        if sol["route"]=="REFERENCE_CERTIFICATE":
            return m["response"] in {"UNSAT","UNKNOWN"} and (m["response"]!="UNSAT" or sol["status"]=="UNSAT") and valid_trace(sol,lim)
        return False
    except (TypeError,KeyError):return False
