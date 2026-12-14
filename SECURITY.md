# Security policy

## Report a verifier issue privately

The CRATON Founder receives and coordinates private security reports. Use GitHub's [private vulnerability reporting form](https://github.com/cratonlayer/craton-verify/security/advisories/new) for this repository. Include the affected version and a minimal synthetic example where possible.

If the GitHub channel is unavailable, use the company email published on the [official CRATON website](https://cratonlayer.com/) to request a private security handoff. Send only the repository name, affected version and a request for a secure reply until the recipient and transfer method are confirmed. Keep customer records, credentials and private keys in their approved custody. Avoid posting confidential reports in public issues or submitting them to the hosted Receipt verifier.

This project has no published response-time commitment or designated backup coordinator.

## Scope

This repository contains the offline CLI, standalone HTML verifier, synthetic fixtures and related instructions. Reports concerning false acceptance, false rejection, trust reporting and local data handling are in scope. The hosted verifier processes submitted material on CRATON's servers and has a separate operational boundary.

## Verification and disclosure limits

The offline tools verify the signature before presenting signed content. The CLI can also bind the operational signing key to its pinned CRATON public root. The validity window uses the issuer's signed time claim. A valid signature with a supplied key alone leaves issuer identity unverified.

The kit requires public verification material only. Test trust material belongs in tests. Public reports should describe the verification contract and preserve customer confidentiality, private signing material and internal production details. Verification does not independently establish business facts, legal authority, evidence completeness, physical execution or trusted time.
