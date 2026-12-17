import base64
import json
import unittest
from itertools import product
from pathlib import Path

from unittest.mock import patch

from licensing import mldsa
from licensing.configured import KeyClient
from licensing.internal import HelperMethods
from licensing.methods import Key
from licensing.models import LicenseKey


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

    def test_verification_preserves_the_signed_key_when_case_differs(self):
        for entered in ("benchmark-1", "BeNcHmArK-1"):
            with self.subTest(entered=entered):
                claims = mldsa.verify(json.dumps(self.response), self.public_key, 7, entered)
                self.assertEqual(claims["Key"], "BENCHMARK-1")

    def test_configured_client_verifies_mldsa_activate_and_get_key(self):
        client = KeyClient(self.public_key, signature_algorithm="ml-dsa-44", server_url="http://localhost:8080")
        with patch.object(HelperMethods, "send_request", return_value=json.dumps(self.response)) as request:
            self.assertEqual(client.activate("test", 7, "BENCHMARK-1", "benchmark-machine-0000")["Key"], "BENCHMARK-1")
            self.assertEqual(client.get_key("test", 7, "BENCHMARK-1")["Key"], "BENCHMARK-1")
            self.assertEqual([call[0][1]["LicenseFormat"] for call in request.call_args_list], ["MLDsaV1", "MLDsaV1"])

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
        for product_id, license_key in ((8, "BENCHMARK-1"), (7, "WRONG-KEY"), (7, "benchmark-1 "),
                                        (7, "BENCHMAR\u212a-1")):
            with self.subTest(product_id=product_id, license_key=license_key):
                with self.assertRaisesRegex(ValueError, "claims do not match"):
                    mldsa.verify(json.dumps(self.response), self.public_key, product_id, license_key)

    def test_rejects_duplicate_response_fields(self):
        response = '{"result":0,' + json.dumps(self.response)[1:]
        with self.assertRaisesRegex(ValueError, "Duplicate member"):
            mldsa.verify(response, self.public_key, 7, "BENCHMARK-1")


class LegacyKeySigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures = Path(__file__).with_name("fixtures")
        cls.rsa = json.loads((fixtures / "rsa_legacy_license.json").read_text(encoding="utf-8"))
        cls.ml = json.loads((fixtures / "mldsa44_license.json").read_text(encoding="utf-8"))

    def test_existing_online_methods_and_offline_loader_use_both_signatures(self):
        for fixture, format_name in ((self.rsa, None), (self.ml, "MLDsaV1")):
            keys = [fixture["publicKey"]]
            if format_name:
                keys.append("".join(keys[0].splitlines()[1:-1]))
            for key, keyword in product(keys, ("public_key", "rsa_pub_key")):
                for method in (Key.activate, Key.get_key):
                    with self.subTest(format_name=format_name, method=method.__name__, keyword=keyword):
                        envelope = fixture["response"]
                        options = {"machine_code": "benchmark-machine-0000", "max_overdraft": 1,
                                   "friendly_name": "Test device"} if method == Key.activate else {}
                        options[keyword] = key
                        with patch.object(HelperMethods, "send_request", return_value=json.dumps(envelope)) as request:
                            license_key, message = method(
                                token="test", product_id=7, key="BENCHMARK-1",
                                floating_time_interval=60, **options)
                        self.assertIsNotNone(license_key, message)
                        self.assertEqual(license_key.product_id, 7)
                        self.assertEqual(license_key.activated_machines[0].Mid, "benchmark-machine-0000")
                        fields = request.call_args[0][1]
                        self.assertEqual(fields.get("LicenseFormat"), format_name)
                        self.assertEqual(fields["FloatingTimeInterval"], 60)
                        if method == Key.activate:
                            self.assertEqual(fields["MaxOverdraft"], 1)
                            self.assertEqual(fields["FriendlyName"], "Test device")
                        saved = license_key.save_as_string()
                        self.assertEqual(json.loads(saved)["signature"], envelope["signature"])
                        loaded = LicenseKey.load_from_string(string=saved, **{keyword: key})
                        self.assertEqual(loaded.key, "BENCHMARK-1")

    def test_online_methods_match_the_signed_product_and_key(self):
        for fixture, method in product((self.rsa, self.ml), (Key.activate, Key.get_key)):
            options = {"machine_code": "benchmark-machine-0000"} if method == Key.activate else {}
            response = json.dumps(fixture["response"])
            with patch.object(HelperMethods, "send_request", return_value=response):
                with self.subTest(method=method.__name__, rsa=fixture is self.rsa):
                    license_key, message = method("test", fixture["publicKey"], 7, "BeNcHmArK-1", **options)
                    self.assertIsNotNone(license_key, message)
                    self.assertEqual(license_key.key, "BENCHMARK-1")

                for product_id, key in ((8, "BENCHMARK-1"), (7, "BENCHMARK-2")):
                    with self.subTest(method=method.__name__, rsa=fixture is self.rsa, product_id=product_id, key=key):
                        license_key, message = method("test", fixture["publicKey"], product_id, key, **options)
                        self.assertIsNone(license_key)
                        self.assertIn("claims do not match", message)

    def test_rsa_methods_keep_decimal_product_ids_and_reject_invalid_signatures(self):
        for method in (Key.activate, Key.get_key):
            options = {"machine_code": "benchmark-machine-0000"} if method == Key.activate else {}
            with self.subTest(method=method.__name__):
                response = self.rsa["response"]
                with patch.object(HelperMethods, "send_request", return_value=json.dumps(response)):
                    license_key, _ = method("test", self.rsa["publicKey"], "7", "benchmark-1", **options)
                    self.assertEqual(license_key.product_id, 7)
                    self.assertIsNone(method("test", self.rsa["publicKey"], "8", "benchmark-1", **options)[0])

                invalid = dict(response, signature=base64.b64encode(bytes(256)).decode("ascii"))
                with patch.object(HelperMethods, "send_request", return_value=json.dumps(invalid)):
                    license_key, message = method("test", self.rsa["publicKey"], 7, "benchmark-1", **options)
                    self.assertIsNone(license_key)
                    self.assertIn("signature check failed", message)

    def test_rsa_activation_checks_the_license_before_metadata(self):
        response = dict(self.rsa["response"], metadata={"signature": "test"})
        with patch.object(HelperMethods, "send_request", return_value=json.dumps(response)), \
                patch.object(HelperMethods, "verify_signature_metadata", return_value=(True, b'{"seats": 2}')) as verify:
            result = Key.activate("test", self.rsa["publicKey"], 8, "BENCHMARK-1", "device", metadata=True)
            self.assertIsNone(result[0])
            self.assertIn("claims do not match", result[1])
            verify.assert_not_called()

            license_key, _, metadata = Key.activate(
                "test", self.rsa["publicKey"], 7, "benchmark-1", "device", metadata=True)
            self.assertEqual(license_key.key, "BENCHMARK-1")
            self.assertEqual(metadata, {"seats": 2})

    def test_configured_clients_preserve_request_and_signed_key_casing(self):
        entered = "BeNcHmArK-1"
        for algorithm, fixture in (("rsa", self.rsa), ("ml-dsa-44", self.ml)):
            with self.subTest(algorithm=algorithm):
                client = KeyClient(fixture["publicKey"], signature_algorithm=algorithm)
                response = json.dumps(fixture["response"])
                with patch.object(HelperMethods, "send_request", return_value=response) as request:
                    activated = client.activate("test", 7, entered, "benchmark-machine-0000")
                    fetched = client.get_key("test", 7, entered)
                    self.assertEqual(activated["Key"], "BENCHMARK-1")
                    self.assertEqual(fetched["Key"], "BENCHMARK-1")
                    self.assertEqual([call[0][1]["Key"] for call in request.call_args_list], [entered, entered])
                    with self.assertRaisesRegex(ValueError, "claims do not match"):
                        client.get_key("test", 7, "benchmark-2")

    def test_public_key_must_be_supplied_exactly_once(self):
        public_key = self.rsa["publicKey"]
        calls = (
            (Key.activate, ("test",), dict(product_id=7, key="BENCHMARK-1", machine_code="device")),
            (Key.get_key, ("test",), dict(product_id=7, key="BENCHMARK-1")),
            (LicenseKey.load_from_string, (), dict(string=json.dumps(self.rsa["response"]))),
        )
        with patch.object(HelperMethods, "send_request") as request:
            for method, args, options in calls:
                with self.subTest(method=method.__name__):
                    with self.assertRaises(TypeError):
                        method(*args, **options)
                    with self.assertRaises(TypeError):
                        method(*args, public_key=public_key, rsa_pub_key=public_key, **options)
                    for keyword in ("public_key", "rsa_pub_key"):
                        duplicate = options.copy()
                        duplicate[keyword] = public_key
                        with self.assertRaises(TypeError):
                            method(*(args + (public_key,)), **duplicate)
            request.assert_not_called()

    def test_restricted_floating_activation_and_offline_reload(self):
        # The signed list contains a null placeholder before the floating device.
        path = Path(__file__).with_name("fixtures") / "restricted_floating.json"
        fixtures = json.loads(path.read_text(encoding="utf-8"))
        for algorithm, fixture in fixtures.items():
            with self.subTest(algorithm=algorithm):
                public_key = fixture["publicKey"]
                response = fixture["response"]
                with patch.object(HelperMethods, "send_request", return_value=json.dumps(response)):
                    license_key, message = Key.activate(
                        "test", public_key, 7, "BENCHMARK-1", "test-device",
                        fields_to_return=263, floating_time_interval=60)

                self.assertIsNotNone(license_key, message)
                saved = license_key.save_as_string()
                saved_response = json.loads(saved)
                for field in ("signature", "signedPayload", "licenseKey"):
                    if field in response:
                        self.assertEqual(saved_response[field], response[field])

                reloaded = LicenseKey.load_from_string(public_key, saved)
                self.assertIsNotNone(reloaded)
                for license_data in (license_key, reloaded):
                    machines = license_data.activated_machines
                    self.assertEqual(len(machines), 1)
                    self.assertEqual(machines[0].Mid, "floating:test-device")
                    self.assertEqual(machines[0].FloatingExpires, 1796000060)

    def test_omitted_machine_list_stays_distinct_from_null_entries(self):
        claims = {"ProductId": 7, "Key": "BENCHMARK-1"}
        self.assertIsNone(LicenseKey._from_claims(claims, None, mldsa=True).activated_machines)
        claims["ActivatedMachines"] = [None]
        self.assertEqual(LicenseKey._from_claims(claims, None, mldsa=True).activated_machines, [])

    def test_offline_loader_rejects_mismatched_keys_and_modified_payload(self):
        self.assertIsNone(LicenseKey.load_from_string(self.rsa["publicKey"], json.dumps(self.ml["response"])))
        self.assertIsNone(LicenseKey.load_from_string(self.ml["publicKey"], json.dumps(self.rsa["response"])))
        response = dict(self.ml["response"])
        payload = base64.b64decode(response["signedPayload"])
        response["signedPayload"] = base64.b64encode(payload + b" ").decode()
        self.assertIsNone(LicenseKey.load_from_string(self.ml["publicKey"], json.dumps(response)))

    def test_bad_key_is_rejected_before_an_activation_request(self):
        with patch.object(HelperMethods, "send_request") as request:
            self.assertIsNone(Key.activate("test", "invalid", 7, "BENCHMARK-1", "machine")[0])
        request.assert_not_called()
