"""Small file-based developer workflow; explicit caller expectations only."""
import json,re
from pathlib import Path
from . import evaluate_formal,verify_formal,Z3Provider,ProviderUnavailable,_input,_limits

REQUEST_BYTES=4*1024*1024
RECORD_BYTES=32*1024*1024
def _pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError("duplicate_json_key")
        result[key]=value
    return result
def _no_constant(_):
    raise ValueError("nonfinite_json_number")
def read_json(path,cap):
    with Path(path).open("rb") as f:raw=f.read(cap+1)
    if len(raw)>cap:raise ValueError("json_file_too_large")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=_pairs,parse_constant=_no_constant)
def request(path):
    r=read_json(path,REQUEST_BYTES)
    if type(r) is not dict or not {"premises","query","opt_in"}<=set(r) or set(r)-{"premises","query","opt_in","limits","external_identity"}:
        raise ValueError("invalid_request_fields")
    if type(r["opt_in"]) is not bool:raise ValueError("explicit_boolean_policy_required")
    _input(r["premises"],r["query"])
    lim=r.get("limits")
    if lim is not None and type(lim) is not dict:raise ValueError("invalid_limits")
    r["limits"]=_limits(lim)
    identity=r.get("external_identity")
    if identity is not None:
        if not r["opt_in"] or type(identity) is not dict or set(identity)!={"backend","version","library_sha256","timeout_ms","parent_timeout_ms"}:
            raise ValueError("invalid_external_identity")
        if (identity["backend"]!="Z3_WITNESS_C1_PROOF" or type(identity["version"]) is not str
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+",identity["version"])
            or type(identity["library_sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}",identity["library_sha256"])
            or type(identity["timeout_ms"]) is not int or identity["timeout_ms"]!=750
            or type(identity["parent_timeout_ms"]) is not int or identity["parent_timeout_ms"]!=2000):
            raise ValueError("invalid_external_identity")
    r["external_identity"]=identity
    return r
def verify_request(r,record):
    return verify_formal(record,r["premises"],r["query"],opt_in=r["opt_in"],limits=r["limits"],external_identity=r["external_identity"])
def evaluate_request(r,library=None):
    p,q=r["premises"],r["query"]
    opts={"opt_in":r["opt_in"],"limits":r["limits"]}
    identity=r["external_identity"]
    if identity is None:
        if library is not None:raise ValueError("unexpected_external_library")
        return evaluate_formal(p,q,**opts)
    if library is None:raise ValueError("external_library_required")
    provider=Z3Provider(library,identity["version"],identity["library_sha256"])
    if provider.identity!=identity:raise ValueError("provider_identity_mismatch")
    with provider as z:return evaluate_formal(p,q,provider=z,**opts)
def create_record(path,record):
    raw=(json.dumps(record,ensure_ascii=False,sort_keys=True,allow_nan=False,separators=(",",":"))+"\n").encode("utf-8")
    if len(raw)>RECORD_BYTES:raise ValueError("record_file_too_large")
    with Path(path).open("xb") as f:f.write(raw)
def workflow(argv):
    import argparse
    parser=argparse.ArgumentParser(prog="python -m sage_judge.reasoning")
    sub=parser.add_subparsers(dest="action",required=True)
    for action in ("evaluate","verify"):
        command=sub.add_parser(action)
        command.add_argument("--request",required=True);command.add_argument("--record",required=True)
        if action=="evaluate":command.add_argument("--z3-library")
    a=parser.parse_args(argv)
    try:
        r=request(a.request)
        if a.action=="evaluate":
            # Never initiate a provider if the explicit output path already exists.
            if Path(a.record).exists() or Path(a.record).is_symlink():raise FileExistsError("record_exists")
            record=evaluate_request(r,a.z3_library)
            valid=verify_request(r,record)
            create_record(a.record,record)
            result={"record_verified":valid,"certificate_valid":record["certificate_valid"],
                    "posture":record["classical"]["posture"],"proposed_conclusion":record["proposed_conclusion"],
                    "business_verdict":"REVIEW","execution_authority":"NONE"}
        else:
            record=read_json(a.record,RECORD_BYTES)
            valid=verify_request(r,record)
            result={"record_verified":valid,"certificate_valid":valid and record["certificate_valid"] is True}
        print(json.dumps(result,sort_keys=True))
        return 0 if valid else 3
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,ProviderUnavailable,TimeoutError) as e:
        # Never suggest an invalid/partial result was independently checked.
        print(json.dumps({"record_verified":False,"certificate_valid":False,"error":type(e).__name__},sort_keys=True))
        return 2
