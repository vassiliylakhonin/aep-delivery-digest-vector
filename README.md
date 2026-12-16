# Delivery-digest criterion: external application profile vector pair

Built for [Discussion #114](https://github.com/A-Comm-Tech/a-comm-evidence-protocol/discussions/114)
in `A-Comm-Tech/a-comm-evidence-protocol`, following the maintainer's read that the paired delivery
vector belongs in an external application profile rather than the AEP conformance suite.

Base spec: **aep-1.0.3-rc.2**. Nothing here changes core hash, signature, or section 5 verification
semantics. The profile adds two payload fields and leaves the digest comparison to the consuming
application, which also owns the acceptance and settlement decision.

## The pair

| File | Setup | Core result (section 5) | Profile verdict |
|---|---|---|---|
| `vector-p-valid-chain-unmet-criterion.json` | Agreed digest (sealed in the intent artifact) names `expected-artifact.json`; delivered bytes are `delivered-artifact.json` | evidence chain valid | delivery fails the agreed digest criterion |
| `vector-c-valid-chain-matching-control.json` | Same setup, agreed digest equals the delivered digest | evidence chain valid | delivery meets the agreed digest criterion |

Both chains are full 8-artifact `ai_referral_agent_session` chains in the exact envelope of suite
vector (b): same hash-input fields, same canonicalization (RFC 8785 + NFC, UTF-16 key order,
whole-second RFC 3339 timestamps, integer minor units), Ed25519 `server_signature` over the raw 32
digest bytes, seal at the authorization artifact.

## Profile fields

- `intent.payload.expected_delivery_artifact_digest`: the acceptance criterion. Recorded pre-seal
  inside the hash input, so it is tamper-evident within the recorded chain. Chain position shows relative ordering, not independently verified wall-clock time or buyer identity.
- `fulfillment.payload.delivered_artifact_digest`: `sha256:` + lowercase hex over the exact
  delivered byte stream (`delivered-artifact.json` here).

## Layout

- `profile.delivery-digest-criterion.json` - the profile definition (fields, digest rule,
  evaluation rule, conformance note about strict validators stripping unknown payload fields).
- `delivered-artifact.json`, `expected-artifact.json` - the actual bytes behind the digests.
- `keys.json` - the repo's published deterministic Ed25519 TEST keypair. Test vectors only, never
  for production. Signatures are reproducible by anyone from the published seed.
- `generate.mjs` - regenerates both vectors deterministically (Node, no dependencies).
- `verify.mjs` - offline verifier (Node, no dependencies).
- `verification-log.txt` - the run that produced the results below.

## Verify

Use Node.js 22 (the version used in CI). These commands assume you are in the checkout;
you can also invoke either script by path from another directory. Local fixtures and generated
files stay next to the scripts. An optional upstream-vector path is relative to the calling directory.

```
node verify.mjs
node verify.mjs path-to-aep-repo/vectors/v1.0.3-rc.2
node verify.mjs path-to-aep-repo/vectors/v1.0.3
```

With either official vector directory as argument it replays (a), (b), and (h), then verifies the same local rc.2 pair. The stable 1.0.3 upstream fixture has seven artifacts; rc.2 has eight. This check does not migrate the external profile to 1.0.3 or imply general AEP conformance. For each vector it checks canonical bytes, hash
recomputation, `previous_hash` linkage, Ed25519 signatures, the seal, chain completeness, that the
recorded delivered digest equals the digest of the delivered bytes, and that both the core result
and the profile verdict match the expected values declared in the vector file.

The historic rc.2 run is in `verification-log.txt`. CI checks byte-identical regeneration and both upstream fixture sets at [the pinned snapshot](https://github.com/A-Comm-Tech/a-comm-evidence-protocol/tree/7b39d5b046797bbf3e18f155d680de51595d4289/vectors).

## Note on Issue #20

If a delivered-digest field lands in the core fulfillment artifact in v1.0.4, the profile fields
here can be replaced by the core field and it is worth revisiting whether any verifier behavior it
introduces needs a suite vector.

## License

Apache-2.0, see LICENSE. `keys.json` is redistributed verbatim from
[A-Comm-Tech/a-comm-evidence-protocol](https://github.com/A-Comm-Tech/a-comm-evidence-protocol)
(Apache-2.0, see NOTICE); its deterministic Ed25519 key is published there for test vectors and
must never be used outside test vectors.
