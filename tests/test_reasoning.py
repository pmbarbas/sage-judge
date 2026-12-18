import copy, unittest
from sage_judge.reasoning import evaluate_formal,verify_formal
from sage_judge.reasoning.formal import sha,DEFAULT
class Reasoning(unittest.TestCase):
    def test_explicit_opt_in(self):
        p=["P(alice)"];q="P(alice)";r=evaluate_formal(p,q)
        self.assertEqual(r["classical"]["posture"],"NOT_AUTHORIZED")
        self.assertTrue(verify_formal(r,p,q));self.assertFalse(verify_formal(r,p,q,opt_in=True))
    def test_support_refute_unknown_conflict(self):
        for p,q,expected in [(["P(alice)"],"P(alice)","SUPPORTED"),(["¬P(alice)"],"P(alice)","REFUTED"),(["P(alice)"],"Q(alice)","UNKNOWN"),(["P(alice)","¬P(alice)"],"Q(alice)","INCONSISTENT")]:
            r=evaluate_formal(p,q,opt_in=True)
            self.assertEqual(r["classical"]["posture"],expected);self.assertEqual(r["execution_authority"],"NONE")
            self.assertTrue(verify_formal(r,p,q,opt_in=True))
    def test_input_binding(self):
        r=evaluate_formal(["P(alice)"],"P(alice)",opt_in=True)
        self.assertFalse(verify_formal(r,["P(alice)"],"Q(alice)",opt_in=True))
    def test_authority_forgery(self):
        p=["P(alice)"];q="P(alice)";v=evaluate_formal(p,q,opt_in=True)
        v["execution_authority"]="PERMIT";v["digest"]=sha({k:x for k,x in v.items() if k!="digest"})
        self.assertFalse(verify_formal(v,p,q,opt_in=True))
    def test_bounded_hold(self):
        r=evaluate_formal(["P(alice)"],"P(alice)",opt_in=True,limits={**DEFAULT,"max_search_steps":1})
        self.assertEqual(r["classical"]["posture"],"RESOURCE_LIMIT");self.assertIsNone(r["proposed_conclusion"])
    def test_unsupported(self):
        r=evaluate_formal(["∀x ∃y R(x,y)"],"P(alice)",opt_in=True)
        self.assertEqual(r["classical"]["posture"],"UNSUPPORTED");self.assertIsNone(r["proposed_conclusion"])
if __name__=="__main__":unittest.main()
