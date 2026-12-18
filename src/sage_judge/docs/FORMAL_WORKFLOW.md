# Formal reasoning: run, save, independently verify (experimental)

This is the separate formal API. It does not read or authenticate real-world evidence, translate prose, update the signed source registry, or authorize an action. Supply the logical premises you mean. Verify the record against a request retained independently of the result.

1. With Python 3.11+ and the release wheel, run:
   `python -m pip install --no-index --no-deps sage_judge-0.2.0-py3-none-any.whl`.
2. Save this UTF-8 request as request.json:
   ```json
   {"premises":["Approved(acme)","∀x (Approved(x)→Registered(x))"],"query":"Registered(acme)","opt_in":true}
   ```
   The example assumes approval and the rule that approved entities are registered. Those assumptions are not validated as facts.
3. `python -m sage_judge.reasoning evaluate --request request.json --record record.json`
4. `python -m sage_judge.reasoning verify --request request.json --record record.json`
   The checker rebuilds the logic and checks the actual proof or satisfying assignment without running a solver. A successful record is bound to the exact original request and explicit limits. Keep that request separately; a hash is an integrity check, not a signature proving provenance.

Expected: SUPPORTED, certificate_valid true, business_verdict REVIEW, execution_authority NONE.
Try replacing the query with Other(acme) in a *new* request; UNKNOWN is not a negative answer. Explicit ¬Registered(acme) alone refutes Registered(acme). Contradictory premises yield INCONSISTENT, no proposed conclusion. Unsupported syntax or bounded search exhaustion: no certificate and no conclusion. opt_in false: an internally consistent disabled record may verify, but certificate_valid remains false. Verification never authorizes action.

Exit 0 = independently verified record (may be disabled or inconsistent); 3 = record cannot be verified as a completed result, including resource/unsupported holds; 2 = input/I/O/provider startup error. Inspect record fields; never treat an exit code as business permission. Evaluation creates the requested output exclusively and never overwrites it. An I/O failure can leave an incomplete file; do not use it as evidence. Verification does not create files. Request/record file ceilings are 4/32 MiB respectively; formula and computation limits also apply. Duplicate JSON keys and nonfinite numbers are rejected. Only premises, query, opt_in, optional limits (all six positive integer entries, no greater than defaults), optional external_identity are allowed. The caller must supply expected identity independently. If absent/null, the pure Python route is used. External identity requires backend Z3_WITNESS_C1_PROOF, exact four-part version, library_sha256 (lowercase hex), timeout_ms 750, parent_timeout_ms 2000, and opt_in true. Evaluation additionally requires --z3-library with absolute independently trusted library path. No discovery, download, or silent fallback. Verification needs no library and starts no native worker. Native execution is not an OS security boundary; native support is platform-qualified separately.

The existing flag-based demonstration CLI and signed adjudication API remain available. No commercial or scientific superiority is claimed.
