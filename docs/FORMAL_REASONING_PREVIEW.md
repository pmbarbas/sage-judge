# 0.2.0 experimental formal reasoning

The original source-admission and signed adjudication API remains unchanged. This optional formal-only API accepts explicitly supplied formulas, not natural-language documents, and does not add any facts to that registry or authorize actions.

```python
from sage_judge.reasoning import evaluate_formal, verify_formal
premises = ["Approved(acme)", "∀x (Approved(x)→Registered(x))"]
query = "Registered(acme)"
record = evaluate_formal(premises, query, opt_in=True)
assert verify_formal(record, premises, query, opt_in=True)
print(record["proposed_conclusion"])  # SUPPORTED
assert record["execution_authority"] == "NONE"
```

CLI: `python -m sage_judge.reasoning --premise 'P(alice)' --query 'P(alice)' --opt-in`. Without --opt-in the classical path is disabled. Supported, refuted and unknown are conclusions relative to the supplied formal premises and the admitted equality-free function-free relational logic. Inconsistency, malformed/out-of-scope syntax, unavailable backend or resource limits withhold conclusions. Formal premise truth and source authenticity are not established. No automatic NL translation.

Optional local Z3: obtain an independently trusted native Z3 C library, calculate its SHA-256 and identify its four-part version, then pass absolute path, version and digest to `Z3Provider` as a context manager. No third-party library is shipped; no automatic download; default pure Python. Qualified on Linux x86_64 with Z3 4.13.3.0. Other systems not qualified. The native code is trusted for local execution; outputs are not trusted as logical truth. External SAT models are independently verified against original clauses/formulas, and external UNSAT/UNKNOWN use the bounded local proof generator. Failure to contact or validate the worker does not silently bypass review. Verification takes explicit expected `external_identity=provider.identity` and does not need the native binary or worker. Resource configuration: one external call per scenario, Z3 rlimit <= 2m (different unit), 750-ms timeout, 2-s parent deadline, Linux 768-MiB AS and 180-s cumulative child CPU bounds, C1 proof fallback cap <=2m credits, not equivalent to a single work budget. This is not a native-code containment guarantee or hard total latency bound.

The MIT licence and copyright notice are included unchanged. Upstream benchmark datasets, evaluation adapters and native binaries are not distributed. Z3 is a separate project (https://github.com/Z3Prover/z3); obtain and license the optional native library independently. Scientific semantic accuracy, novel intelligence, generalization, commercial superiority and production safety are not established.

For the request-file workflow, see [FORMAL_WORKFLOW](../src/sage_judge/docs/FORMAL_WORKFLOW.md). The persisted record is independently verified against caller-owned request expectations without the inference provider.
