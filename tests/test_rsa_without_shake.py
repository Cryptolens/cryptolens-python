import os
import subprocess
import sys
import textwrap
import unittest


class RsaImportCompatibilityTests(unittest.TestCase):
    def test_rsa_works_without_shake(self):
        fixture = os.path.join(os.path.dirname(__file__), "fixtures", "rsa_legacy_license.json")
        # Use a fresh interpreter so other tests cannot preload the ML-DSA verifier.
        probe = textwrap.dedent(r"""
            import hashlib
            import json
            import sys
            from unittest.mock import patch

            for name in ("shake_128", "shake_256"):
                if hasattr(hashlib, name):
                    delattr(hashlib, name)

            from licensing.configured import KeyClient
            from licensing.internal import HelperMethods
            from licensing.methods import Key
            from licensing.models import LicenseKey

            with open(sys.argv[1]) as fixture:
                data = json.load(fixture)
            public_key = data["publicKey"]
            response = json.dumps(data["response"])
            license_key = "BENCHMARK-1"
            with patch.object(HelperMethods, "send_request", return_value=response) as request:
                activated, message = Key.activate("test", public_key, 7, license_key, "machine")
                assert activated is not None, message
                assert activated.key == license_key
                fetched, message = Key.get_key("test", public_key, 7, license_key)
                assert fetched is not None, message
                assert fetched.key == license_key
                assert LicenseKey.load_from_string(public_key, activated.save_as_string()).key == license_key

                client = KeyClient(public_key)
                assert client.activate("test", 7, license_key, "machine")["Key"] == license_key
                assert client.get_key("test", 7, license_key)["Key"] == license_key
                assert request.call_count == 4
                assert all("LicenseFormat" not in call[0][1] for call in request.call_args_list)
                assert "licensing.mldsa" not in sys.modules
                assert "licensing._mldsa44" not in sys.modules

                result, message = Key.get_key("test", "mldsa-key", 7, license_key)
                assert result is None and "SHAKE" in message, message
                assert LicenseKey.load_from_string("mldsa-key", response) is None
                try:
                    KeyClient("mldsa-key", signature_algorithm="ml-dsa-44").get_key("test", 7, license_key)
                except ImportError as error:
                    assert "SHAKE" in str(error), error
                else:
                    raise AssertionError("Expected ML-DSA without SHAKE to fail")
                assert request.call_count == 4
        """)
        subprocess.check_call([sys.executable, "-c", probe, os.path.abspath(fixture)])
