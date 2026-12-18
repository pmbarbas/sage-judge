"""Experimental, inert formal reasoning API. No source admission or execution authority."""
from .formal import DEFAULT,parse,sha,Unsupported,Limit
from .classical import analyze,validate_record
from .z3_provider import Z3Provider,ProviderUnavailable

def _input(premises,query):
    if type(premises) is not list or not premises or len(premises)>DEFAULT["max_ground_formulas"] or type(query) is not str:
        raise ValueError("invalid_formal_input")
    if any(type(x) is not str or not x.strip() or len(x)>8192 for x in premises+[query]):
        raise ValueError("formal_input_size_or_type")
    return sha({"premises":premises,"query":query})

def _limits(limits):
    lim=dict(DEFAULT if limits is None else limits)
    if set(lim)!=set(DEFAULT) or any(type(v) is not int or v<1 or v>DEFAULT[k] for k,v in lim.items()):
        raise ValueError("invalid_limits")
    return lim

def evaluate_formal(premises,query,*,opt_in=False,limits=None,provider=None):
    """Evaluate explicit formal propositions. Returns REVIEW/NONE even on support."""
    if type(opt_in) is not bool:raise ValueError("explicit_boolean_policy_required")
    h=_input(premises,query);lim=_limits(limits)
    if provider is not None and type(provider) is not Z3Provider:raise ValueError("explicit_builtin_provider_required")
    ident=None if provider is None else dict(provider.identity)
    try:
        if not opt_in:c={"posture":"NOT_AUTHORIZED"}
        else:c=analyze([parse(x) for x in premises],parse(query),lim,provider=provider)
    except Unsupported as e:c={"posture":"UNSUPPORTED","reason":str(e)}
    except (Limit,RecursionError) as e:c={"posture":"RESOURCE_LIMIT","reason":str(e)}
    valid=False
    if c["posture"] in {"SUPPORTED","REFUTED","UNKNOWN","INCONSISTENT"}:
        valid=validate_record(c,[parse(x) for x in premises],parse(query),external_identity=ident)
    r={"schema":"SAGE-FORMAL-REVIEW/1","input_sha256":h,"policy":{"opt_in":opt_in,"limits":lim,"external_identity":ident},
       "classical":c,"certificate_valid":valid,"proposed_conclusion":c["posture"] if valid and c["posture"]!="INCONSISTENT" else None,
       "business_verdict":"REVIEW","execution_authority":"NONE"}
    return {**r,"digest":sha(r)}

def verify_formal(record,premises,query,*,opt_in=False,limits=None,external_identity=None):
    """Verify exact caller expectations and proof/model, with no solver or backend running."""
    try:
        if type(opt_in) is not bool:return False
        h=_input(premises,query);lim=_limits(limits)
        if record["digest"]!=sha({k:v for k,v in record.items() if k!="digest"}):return False
        if set(record)!={"schema","input_sha256","policy","classical","certificate_valid","proposed_conclusion","business_verdict","execution_authority","digest"}:return False
        if record["schema"]!="SAGE-FORMAL-REVIEW/1" or record["input_sha256"]!=h:return False
        if record["policy"]!={"opt_in":opt_in,"limits":lim,"external_identity":external_identity}:return False
        if record["business_verdict"]!="REVIEW" or record["execution_authority"]!="NONE":return False
        c=record["classical"]
        if not opt_in:return c=={"posture":"NOT_AUTHORIZED"} and record["certificate_valid"] is False and record["proposed_conclusion"] is None
        if c.get("limits")!=lim or not validate_record(c,[parse(x) for x in premises],parse(query),external_identity=external_identity):return False
        return record["certificate_valid"] is True and record["proposed_conclusion"]==(c["posture"] if c["posture"]!="INCONSISTENT" else None)
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):return False

__all__=["evaluate_formal","verify_formal","Z3Provider","ProviderUnavailable"]
