# CRATON Offline Verifier

Use this kit to check a retained CRATON Boundary Receipt. A Receipt records the responsibility and conditions declared at a supported point before execution. An institution retains control of its policy, authorization and execution.

## Choose a verifier

| Tool | Input | Where the record goes | Result |
| --- | --- | --- | --- |
| `verify.py` | Retained verification bundle, or a Receipt and pinned public keys | Stays on the machine running Python | Checks signature integrity and reports whether the signing key is bound to the pinned CRATON root |
| `verify.html` opened from disk | Receipt and a standard public JWKS with exactly one matching Ed25519 verification key | Stays in the browser | Checks signature consistency with the supplied key. Issuer identity remains unverified |
| [Hosted verifier](https://cratonlayer.com/verify) | Retained record or verification bundle | Selecting **Verify record** sends the input to CRATON's service | The server reports signature integrity and the available issuer binding |

Use an offline tool when the record must stay within your institution. Use the hosted service only for material you may submit. This kit does not specify the hosted service's retention period.

## Check a retained bundle

For tagged versions and fixed download assets, see [GitHub Releases](https://github.com/cratonlayer/craton-verify/releases). Check the downloaded kit against the SHA-256 published for that exact asset. Use the copy of the verifier approved by your institution. Record its version or commit with your result. The command uses Python's standard library.

```sh
python verify.py path/to/craton_verification_bundle.json
```

The CLI verifies the Ed25519 signature over the exact decoded `receipt.payload_b64` bytes and checks the signed protocol `craton.receipt.protocol.v1`. A bundle contains a Receipt and a public key bundle. Issuer binding also requires a valid root-signed attestation for the matching operational key and its Receipt-signing use. The verifier evaluates the attestation's validity window at the `issued_at` in the signed Receipt. The issuer supplies that time. If you also pass an explicit pinned JWKS with the bundle, its matching public key must agree with the retained key.

### Interpret the result

The following contract applies to this revision of the v0.2.0 CLI.

| Exit | Meaning | What an automated caller can conclude |
| --- | --- | --- |
| `0` | `verified: true` | Both `signature_valid` and `issuer_identity_verified` are true |
| `2` | A valid signature with no issuer attestation | Integrity is established against the supplied key. An issuer-verification requirement remains open |
| `1` | Verification failed, including malformed input, an invalid signature or invalid trust material | Inspect the report. A signature can be valid even when its attestation is rejected |

An absent attestation and an explicitly empty, expired or invalid attestation have different outcomes. Only absence qualifies for exit `2` after a valid signature. Require exit `0` and an explicit JSON `verified: true` for issuer-verified acceptance. Preserve the inputs and outcome together. The CLI can print the signed payload to standard output. Apply the record's handling rules to logs and reports as well.

**Version compatibility.** The published `v0.1.0` requires `--jwks` and its `verified: true` establishes signature consistency only. Earlier development builds with bundle support could return exit `0` with `verified: false`. Keep historical reports associated with the generating version.

## Check a legacy Receipt or try the sample

```sh
python verify.py path/to/receipt.json --jwks path/to/pinned-public-key.jwks.json
python verify.py examples/sample_receipt.json --jwks keys/public_key.jwks.json
```

The included sample has a public test key and no issuer attestation. Expect `signature_valid: true`, `issuer_identity_verified: false`, `verified: false` and exit `2` with this revision. For the offline browser check, open `verify.html`, select **Load sample**, then **Verify receipt**. Expect **Signature valid / issuer unanchored**.

Retain the public verification material delivered with each record. The [published JWKS](https://cratonlayer.com/protocol/v1/jwks.json) shows the keys served at retrieval time. It cannot establish which keys were retained earlier.

## What the evidence establishes

Signature integrity binds the signed bytes to a key. A verified issuer attestation binds that key to the trust root pinned in this verifier. Neither check independently establishes the truth or completeness of supplied facts, organizational or legal authority, actual execution, or an independent trusted timestamp. The offline verifier is one verification resource within CRATON's pre-execution responsibility infrastructure.

See [SECURITY.md](SECURITY.md) for reporting and [CHANGELOG.md](CHANGELOG.md) for version history.
