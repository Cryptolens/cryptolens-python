import base64
import json
import unittest
from pathlib import Path

from licensing import mldsa


class MlDsaLicenseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = Path(__file__).with_name("fixtures") / "mldsa44_license.json"
        data = json.loads(fixture.read_text(encoding="utf-8"))
        cls.public_key = data["publicKey"].encode("ascii")
        cls.response = data["response"]

    def test_verifies_license_server_response(self):
        claims = mldsa.verify(json.dumps(self.response), self.public_key, 7, "BENCHMARK-1")
        self.assertEqual(claims["ProductId"], 7)
        self.assertEqual(claims["Key"], "BENCHMARK-1")
        self.assertEqual(claims["ActivatedMachines"][0]["Mid"], "benchmark-machine-0000")

    def test_verifies_one_line_public_key_text(self):
        compact_key = b"".join(self.public_key.splitlines()[1:-1]).decode("ascii")
        claims = mldsa.verify(json.dumps(self.response), compact_key, 7, "BENCHMARK-1")
        self.assertEqual(claims["Key"], "BENCHMARK-1")

    def test_rejects_modified_payload_or_signature(self):
        for name in ("signedPayload", "signature"):
            with self.subTest(field=name):
                response = dict(self.response)
                raw = base64.b64decode(response[name])
                response[name] = base64.b64encode(raw[:-1] + bytes((raw[-1] ^ 1,))).decode("ascii")
                with self.assertRaisesRegex(ValueError, "signature is invalid"):
                    mldsa.verify(json.dumps(response), self.public_key, 7, "BENCHMARK-1")

    def test_rejects_signature_with_wrong_length(self):
        response = dict(self.response)
        signature = base64.b64decode(response["signature"])[:-1]
        response["signature"] = base64.b64encode(signature).decode("ascii")
        with self.assertRaisesRegex(ValueError, "signature is invalid"):
            mldsa.verify(json.dumps(response), self.public_key, 7, "BENCHMARK-1")

    def test_rejects_wrong_pinned_public_key(self):
        key_lines = self.public_key.splitlines()
        der = base64.b64decode(b"".join(key_lines[1:-1]))
        altered = der[:-1] + bytes((der[-1] ^ 1,))
        public_key = b"\n".join((key_lines[0], base64.b64encode(altered), key_lines[-1]))
        with self.assertRaisesRegex(ValueError, "signature is invalid"):
            mldsa.verify(json.dumps(self.response), public_key, 7, "BENCHMARK-1")

    def test_rejects_wrong_public_key_encoding(self):
        key_lines = self.public_key.splitlines()
        der = base64.b64decode(b"".join(key_lines[1:-1])) + b"\x00"
        public_key = b"\n".join((key_lines[0], base64.b64encode(der), key_lines[-1]))
        with self.assertRaisesRegex(ValueError, "trusted ML-DSA-44 public key"):
            mldsa.verify(json.dumps(self.response), public_key, 7, "BENCHMARK-1")

    def test_rejects_unexpected_product_or_license_key(self):
        for product_id, license_key in ((8, "BENCHMARK-1"), (7, "WRONG-KEY")):
            with self.subTest(product_id=product_id, license_key=license_key):
                with self.assertRaisesRegex(ValueError, "claims do not match"):
                    mldsa.verify(json.dumps(self.response), self.public_key, product_id, license_key)

    def test_rejects_duplicate_response_fields(self):
        response = '{"result":0,' + json.dumps(self.response)[1:]
        with self.assertRaisesRegex(ValueError, "Duplicate member"):
            mldsa.verify(response, self.public_key, 7, "BENCHMARK-1")
