"""Local demo/explicit formal reasoning. No network or provider by default."""
import argparse,json,sys
from . import evaluate_formal,verify_formal,Z3Provider
def main():
    if len(sys.argv)>1 and sys.argv[1] in {"evaluate","verify"}:
        from .request import workflow
        return workflow(sys.argv[1:])
    p=argparse.ArgumentParser(prog="python -m sage_judge.reasoning", epilog="File workflow: evaluate --request REQUEST --record RECORD; verify --request REQUEST --record RECORD")
    p.add_argument("--premise",action="append",required=True);p.add_argument("--query",required=True);p.add_argument("--opt-in",action="store_true")
    p.add_argument("--z3-library");p.add_argument("--z3-version");p.add_argument("--z3-sha256")
    a=p.parse_args()
    if any((a.z3_library,a.z3_version,a.z3_sha256)):
        if not a.opt_in or not all((a.z3_library,a.z3_version,a.z3_sha256)):p.error("external requires opt-in, library, version, SHA-256")
        with Z3Provider(a.z3_library,a.z3_version,a.z3_sha256) as z:
            r=evaluate_formal(a.premise,a.query,opt_in=True,provider=z)
            v=verify_formal(r,a.premise,a.query,opt_in=True,external_identity=z.identity)
    else:
        r=evaluate_formal(a.premise,a.query,opt_in=a.opt_in);v=verify_formal(r,a.premise,a.query,opt_in=a.opt_in)
    print(json.dumps({"verified":v,"record":r},indent=2));return 0 if v else 3
if __name__=="__main__":raise SystemExit(main())
