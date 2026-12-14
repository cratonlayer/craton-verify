# Changelog

Published tags, dates and download assets are listed on [GitHub Releases](https://github.com/cratonlayer/craton-verify/releases).

## v0.2.0

- Test Ed25519 against RFC 8032 section 7.1 (vectors 1-3) in the CLI and standalone browser and cross-check with Node.js OpenSSL. Private vulnerability reporting is available on GitHub.

- Apply the declared signature-verification purpose and unique key ID to standard JWKs in the standalone HTML verifier.

- Accept a retained verification bundle in the offline CLI, including wrapped public JWK entries. Continue to accept a Receipt and pinned JWKS in two-file mode.
- Verify the root-signed attestation binding the operational key to the issuer. Check its validity window against the signed Receipt's self-reported issue time for archival verification.
- Report signature integrity and issuer binding separately. Exit 0 requires both. Exit 2 means a valid signature without an issuer attestation. Invalid signatures, malformed inputs and invalid attestations exit 1.
- The standalone HTML verifier reports signature consistency with the supplied public key and leaves issuer identity unverified. The hosted verifier submits records to a server.
- Use a disclosure-safe public example. The CLI and HTML can display the signed payload. The example contains synthetic data.
- Add automated CLI and offline browser regression checks.

Migration from v0.1.0: the older two-file verifier used `verified: true` for a matching signature alone. Retain the verifier version when interpreting archived reports.

## v0.1.0

Initial public verifier kit for `craton.receipt.protocol.v1`.

- Added `verify.html`, a standalone browser verifier with no network calls.
- Added `verify.py`, a command-line verifier using only the Python standard library.
- Added sample receipt and pinned sample public key fixtures.
- Added Ed25519 verification over exact decoded `receipt.payload_b64` bytes.
- Added checks for unsupported signature algorithms, non-canonical Ed25519 points, small-order points, and non-v1 payloads.
- Added repository hygiene files for public distribution.
