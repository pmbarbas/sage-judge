import copy,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from sage_judge.reasoning import evaluate_formal,verify_formal
from sage_judge.reasoning.formal import DEFAULT,sha
from sage_judge.reasoning.request import request,verify_request,read_json
class Workflow(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.req=self.root/"request.json";self.out=self.root/"record.json"
        self.data={"premises":["P(alice)","∀x (P(x)→Q(x))"],"query":"Q(alice)","opt_in":True}
        self.write(self.data)
    def write(self,obj):self.req.write_text(json.dumps(obj),encoding="utf-8")
    def cli(self,action,expect,extra=()):
        p=subprocess.run([sys.executable,"-m","sage_judge.reasoning",action,"--request",str(self.req),"--record",str(self.out),*extra],capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,expect,(p.stdout,p.stderr));return json.loads(p.stdout)
    def test_roundtrip(self):
        self.assertEqual(self.cli("evaluate",0)["posture"],"SUPPORTED")
        self.assertEqual(self.cli("verify",0),{"record_verified":True,"certificate_valid":True})
        r=json.loads(self.out.read_text())
        self.assertEqual((r["business_verdict"],r["execution_authority"]),("REVIEW","NONE"))
    def test_no_overwrite(self):
        self.cli("evaluate",0);original=self.out.read_bytes()
        self.cli("evaluate",2);self.assertEqual(original,self.out.read_bytes())
    def test_changed_request(self):
        self.cli("evaluate",0);self.write({**self.data,"query":"R(alice)"})
        self.assertFalse(self.cli("verify",3)["record_verified"])
    def test_changed_limits(self):
        self.cli("evaluate",0);self.write({**self.data,"limits":{**DEFAULT,"max_depth":100}})
        self.cli("verify",3)
    def test_duplicate_nonfinite_unknown_and_missing(self):
        bad=['{"premises":["P(alice)"],"query":"P(alice)","opt_in":true,"opt_in":false}', '{"premises":["P(alice)"],"query":NaN,"opt_in":true}',json.dumps({**self.data,"extra":True}),json.dumps({"premises":["P(alice)"],"query":"P(alice)"}),json.dumps({**self.data,"opt_in":1}),json.dumps({**self.data,"limits":[]})]
        for x in bad:
            with self.subTest(x=x):
                self.req.write_text(x);self.cli("evaluate",2);self.assertFalse(self.out.exists())
    def test_disabled(self):
        self.write({**self.data,"opt_in":False})
        r=self.cli("evaluate",0);self.assertEqual(r["posture"],"NOT_AUTHORIZED");self.assertFalse(r["certificate_valid"])
        self.assertEqual(self.cli("verify",0),{"record_verified":True,"certificate_valid":False})
    def test_unknown_refutation_inconsistency(self):
        for p,q,posture,conclusion in [(["P(alice)"],"R(alice)","UNKNOWN","UNKNOWN"),(["¬P(alice)"],"P(alice)","REFUTED","REFUTED"),(["P(alice)","¬P(alice)"],"Q(alice)","INCONSISTENT",None)]:
            with self.subTest(posture=posture):
                self.write({"premises":p,"query":q,"opt_in":True});r=self.cli("evaluate",0);self.assertEqual((r["posture"],r["proposed_conclusion"]),(posture,conclusion));self.cli("verify",0);self.out.unlink()
    def test_holds(self):
        for data,posture in [({**self.data,"premises":["∀x ∃y R(x,y)"]},"UNSUPPORTED"),({**self.data,"limits":{**DEFAULT,"max_search_steps":1}},"RESOURCE_LIMIT")]:
            with self.subTest(posture=posture):
                self.write(data);r=self.cli("evaluate",3);self.assertEqual(r["posture"],posture);self.assertIsNone(r["proposed_conclusion"]);self.cli("verify",3);self.out.unlink()
    def test_corrupted_json(self):
        self.out.write_text("{");self.cli("verify",2)
    def test_bad_record(self):
        self.out.write_text("[]");self.cli("verify",3)
    def test_external_pin(self):
        pin={"backend":"Z3_WITNESS_C1_PROOF","version":"4.13.3.0","library_sha256":"a"*64,"timeout_ms":750,"parent_timeout_ms":2000}
        self.cli("evaluate",0);self.write({**self.data,"external_identity":pin});self.cli("verify",3)
        self.out.unlink();self.cli("evaluate",2);self.assertFalse(self.out.exists())
        self.write({**self.data,"external_identity":{**pin,"timeout_ms":True}});self.cli("evaluate",2)
    def test_unexpected_library(self):
        self.cli("evaluate",2,("--z3-library","not-needed"));self.assertFalse(self.out.exists())
    def test_rehashed_certificate_tamper(self):
        r=evaluate_formal(self.data["premises"],self.data["query"],opt_in=True)
        for scenario,change in [("base",lambda sol:sol["certificate"]["assignment"].__setitem__(0,0)),("neg_query",lambda sol:sol["certificate"].__setitem__("units",[[0,0]]))]:
            with self.subTest(scenario=scenario):
                b=copy.deepcopy(r);c=b["classical"];change(c["scenarios"][scenario]["solver"])
                c["digest"]=sha({k:v for k,v in c.items() if k!="digest"});b["digest"]=sha({k:v for k,v in b.items() if k!="digest"})
                self.out.write_text(json.dumps(b));self.cli("verify",3)
    def test_rehashed_authority_and_conclusion(self):
        r=evaluate_formal(self.data["premises"],self.data["query"],opt_in=True)
        for key,value in [("business_verdict","PERMIT"),("execution_authority","EXECUTE"),("proposed_conclusion","REFUTED"),("certificate_valid",False)]:
            b={**r,key:value};b["digest"]=sha({k:v for k,v in b.items() if k!="digest"})
            self.out.write_text(json.dumps(b));self.cli("verify",3)
    def test_size_cap(self):
        self.req.write_bytes(b" "*20)
        with self.assertRaises(ValueError):read_json(self.req,10)
    def test_verifier_does_no_search(self):
        from unittest.mock import patch
        r=request(self.req);record=evaluate_formal(r["premises"],r["query"],opt_in=True)
        with patch("sage_judge.reasoning.classical.solve",side_effect=AssertionError("solver invoked")),patch("sage_judge.reasoning.z3_provider.subprocess.Popen",side_effect=AssertionError("worker invoked")):
            self.assertTrue(verify_request(r,record))
if __name__=="__main__":unittest.main()
