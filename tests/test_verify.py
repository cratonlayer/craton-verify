"""Public-only test vectors. Their signing keys are not retained."""
import base64
import copy
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify", ROOT / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
VECTORS = json.loads((ROOT / "tests/fixtures/verification-vectors.json").read_bytes())


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.bundle = copy.deepcopy(VECTORS["bundle"])
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        anchor = VECTORS["test_root"]
        trust = patch.dict(verify.CRATON_ROOT_TRUST_ANCHORS, {anchor["root_key_id"]: anchor}, clear=True)
        trust.start()
        self.addCleanup(trust.stop)

    def check(self, document, outcome, signature, issuer, *, jwks=None, reason=None):
        input_path = Path(self.folder.name) / "input.json"
        input_path.write_text(json.dumps(document), encoding="utf-8")
        args = [str(input_path)]
        if jwks is not None:
            key_path = input_path.with_name("jwks.json")
            key_path.write_text(json.dumps(jwks), encoding="utf-8")
            args.extend(["--jwks", str(key_path)])
        output = io.StringIO()
        with redirect_stdout(output):
            status = verify.main(args)
        report = json.loads(output.getvalue())
        self.assertEqual(outcome, status, report)
        self.assertIs(signature, report["signature_valid"], report)
        self.assertIs(issuer, report["issuer_identity_verified"], report)
        self.assertIs(outcome == 0, report["verified"], report)
        if reason:
            self.assertIn(reason, report.get("attestation_failure_reason", report.get("reason", "")))
        return report


    def test_published_ed25519_vectors(self):
        vectors = json.loads((ROOT / "tests/fixtures/rfc8032-ed25519.json").read_bytes())
        for vector in vectors:
            with self.subTest(vector=vector["id"]):
                public_key = bytes.fromhex(vector["publicKey"])
                signature = bytes.fromhex(vector["signature"])
                message = bytes.fromhex(vector["message"])
                self.assertTrue(verify.verify_ed25519(signature, message, public_key))
                self.assertFalse(verify.verify_ed25519(signature, message + bytes([0]), public_key))

    def test_anchored_and_archival_window(self):
        self.check(self.bundle, 0, True, True)
        for name, code in (("first", 0), ("last", 0), ("early", 1), ("late", 1)):
            with self.subTest(name=name):
                self.bundle["receipt"] = VECTORS["receipt_cases"][name]
                self.check(self.bundle, code, True, code == 0)

    def test_missing_proof_and_legacy(self):
        del self.bundle["attestation"]
        self.assertEqual("missing", self.check(self.bundle, 2, True, False)["attestation_status"])
        self.check(self.bundle["receipt"], 2, True, False, jwks=self.bundle["key_bundle"])

    def test_explicit_invalid_proof(self):
        for value in (None, {}, [], "", False):
            with self.subTest(value=value):
                self.bundle["attestation"] = value
                self.check(self.bundle, 1, True, False, reason="malformed_operational_key_attestation")

    def test_attestation_aliases(self):
        self.bundle["operational_key_attestation"] = self.bundle.pop("attestation")
        self.check(self.bundle, 0, True, True)
        self.bundle["attestation"] = VECTORS["other_operational_attestation"]
        self.check(self.bundle, 1, True, False, reason="conflicting_operational_key_attestations")

    def test_wrong_root_and_proof_signature(self):
        for key, value, reason in [
            ("root_key_id", "another-root", "unknown_root"),
            ("root_public_key_fingerprint_sha256", "incorrect", "fingerprint_mismatch"),
            ("signature", base64.b64encode(bytes(64)).decode(), "root_signature"),
            ("sig_alg", "unsupported", "unsupported_attestation"),
        ]:
            with self.subTest(field=key):
                doc = copy.deepcopy(self.bundle)
                doc["attestation"][key] = value
                self.check(doc, 1, True, False, reason=reason)

    def test_different_attested_operational_key(self):
        self.bundle["attestation"] = VECTORS["other_operational_attestation"]
        self.check(self.bundle, 1, True, False, reason="subject_public_key_mismatch")

    def test_modified_payload_signature_and_algorithm(self):
        for field, value in [
            ("payload_b64", base64.b64encode(b"changed test bytes").decode()),
            ("signature", base64.b64encode(bytes(64)).decode()),
            ("sig_alg", "unsupported"),
            ("kid", "unknown-kid"),
            ("payload_b64", "!"),
        ]:
            with self.subTest(field=field):
                doc = copy.deepcopy(self.bundle)
                doc["receipt"][field] = value
                self.check(doc, 1, False, False)

    def test_preserve_signature_on_invalid_signed_content(self):
        for name in ("missing_time", "bad_time", "wrong_protocol", "not_json"):
            with self.subTest(name=name):
                self.bundle["receipt"] = VECTORS["receipt_cases"][name]
                self.check(self.bundle, 1, True, False)

    def test_key_formats(self):
        jwk = self.bundle["key_bundle"]["keys"][0]
        raw = base64.b64encode(verify.b64_decode(jwk["x"])).decode()
        wrapped = {"kid": jwk["kid"], "public_key_jwk": jwk}
        for entry in (wrapped, dict(wrapped, public_key_b64=raw), {"kid": jwk["kid"], "public_key_b64": raw}):
            with self.subTest(fields=list(entry)):
                self.bundle["key_bundle"]["keys"] = [entry]
                self.check(self.bundle, 0, True, True)

    def test_wrong_operational_key_or_inconsistent_key_bundle(self):
        jwk = self.bundle["key_bundle"]["keys"][0]
        wrong = VECTORS["test_root"]["public_key_b64"]
        for entries in ([dict(jwk, x=wrong)], [dict(jwk, public_key_b64=wrong)], [jwk, jwk], None):
            with self.subTest(entries_type=type(entries).__name__):
                self.bundle["key_bundle"]["keys"] = entries
                self.check(self.bundle, 1, False, False)

    def test_additional_pin_must_match(self):
        pin = copy.deepcopy(self.bundle["key_bundle"])
        self.check(self.bundle, 0, True, True, jwks=pin)
        pin["keys"][0]["x"] = VECTORS["test_root"]["public_key_b64"]
        self.check(self.bundle, 1, False, False, jwks=pin, reason="explicit pinned key differs")

    def test_explicit_key_metadata(self):
        original = self.bundle["key_bundle"]["keys"][0]
        for field, value in (("alg", "ES256"), ("use", "enc"), ("crv", "X25519"),
                             ("sig_alg", "unsupported"), ("key_ops", ["sign"])):
            with self.subTest(field=field):
                self.bundle["key_bundle"]["keys"] = [dict(original, **{field: value})]
                self.check(self.bundle, 1, False, False)

    def test_stock_cli_subprocess(self):
        fixture = ["examples/sample_receipt.json", "--jwks", "keys/public_key.jwks.json"]
        malformed = Path(self.folder.name) / "bad.json"
        malformed.write_text("{", encoding="utf-8")
        untrusted_bundle = malformed.with_name("untrusted-bundle.json")
        untrusted_bundle.write_text(json.dumps(self.bundle), encoding="utf-8")
        for args, expected in ((fixture, 2), ([str(malformed)], 1), ([str(untrusted_bundle)], 1), ([], 1)):
            with self.subTest(args=args):
                process = subprocess.run([sys.executable, "-I", "-B", "verify.py", *args], cwd=ROOT,
                                         capture_output=True, text=True)
                self.assertEqual(expected, process.returncode, process.stdout)
                self.assertIs(json.loads(process.stdout)["verified"], False)


if __name__ == "__main__":
    unittest.main()
