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
            import codecs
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
            xml = data["publicKey"]
            key_formats = (
                ("plain XML", xml),
                ("leading whitespace", " \t\n" + xml),
                ("UTF-8 BOM decoded text", "\ufeff" + xml),
                ("UTF-8 BOM bytes", xml.encode("utf-8-sig")),
                ("UTF-16LE BOM bytes", codecs.BOM_UTF16_LE + xml.encode("utf-16-le")),
                ("UTF-16BE BOM bytes", codecs.BOM_UTF16_BE + xml.encode("utf-16-be")),
                ("UTF-16LE bytes", xml.encode("utf-16-le")),
                ("UTF-16BE bytes", xml.encode("utf-16-be")),
            )
            response = json.dumps(data["response"])
            license_key = "BENCHMARK-1"
            expected_requests = 4 * len(key_formats)
            with patch.object(HelperMethods, "send_request", return_value=response) as request:
                for encoding, public_key in key_formats:
                    activated, message = Key.activate("test", public_key, 7, license_key, "machine")
                    assert activated is not None, (encoding, message)
                    assert activated.key == license_key, encoding
                    fetched, message = Key.get_key("test", public_key, 7, license_key)
                    assert fetched is not None, (encoding, message)
                    assert fetched.key == license_key, encoding
                    loaded = LicenseKey.load_from_string(public_key, activated.save_as_string())
                    assert loaded is not None and loaded.key == license_key, encoding

                    client = KeyClient(public_key)
                    assert client.activate("test", 7, license_key, "machine")["Key"] == license_key, encoding
                    assert client.get_key("test", 7, license_key)["Key"] == license_key, encoding
                assert request.call_count == expected_requests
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
                assert request.call_count == expected_requests
        """)
        subprocess.check_call([sys.executable, "-c", probe, os.path.abspath(fixture)])
