import base64
import json
import os
import time
import unittest
from unittest.mock import patch

from licensing.internal import HelperMethods
from licensing.methods import Helpers
from licensing.models import LicenseKey

HOUR = 3600
DAY = 24 * HOUR
TIME_ZONES = ("UTC", "Asia/Kolkata", "America/Los_Angeles")
RSA_PUBLIC_KEY = "<RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"


def license_string(expires, sign_date):
    claims = dict.fromkeys(("ID", "Period", "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "Notes", "Block",
                            "GlobalId", "Customer", "ActivatedMachines", "TrialActivation", "MaxNoOfMachines",
                            "AllowedMachines", "DataObjects"))
    claims.update(ProductId=1, Key="A", Created=0, Expires=int(expires), SignDate=int(sign_date))
    return json.dumps({"licenseKey": base64.b64encode(json.dumps(claims).encode("utf-8")).decode("ascii"),
                       "signature": "", "result": 0, "message": ""})


def load(expires=0, sign_date=0, signature_expiration_interval=-1):
    with patch.object(HelperMethods, "verify_signature", return_value=True):
        return LicenseKey.load_from_string(RSA_PUBLIC_KEY, license_string(expires, sign_date),
                                           signature_expiration_interval)


@unittest.skipUnless(hasattr(time, "tzset"), "time.tzset is not available on Windows")
class ExpiryTimeZoneTests(unittest.TestCase):
    def setUp(self):
        previous = os.environ.get("TZ")

        def restore():
            if previous is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous
            time.tzset()

        self.addCleanup(restore)

    def set_time_zone(self, name):
        os.environ["TZ"] = name
        time.tzset()

    def test_has_not_expired_ignores_the_local_time_zone(self):
        for name in TIME_ZONES:
            for allow_usage_on_expiry_date in (True, False):
                with self.subTest(time_zone=name, allow_usage_on_expiry_date=allow_usage_on_expiry_date):
                    self.set_time_zone(name)
                    expired = load(expires=time.time() - HOUR)
                    valid = load(expires=time.time() + HOUR)
                    self.assertFalse(Helpers.HasNotExpired(expired, allow_usage_on_expiry_date))
                    self.assertTrue(Helpers.HasNotExpired(valid, allow_usage_on_expiry_date))

    def test_signature_expiration_ignores_the_local_time_zone(self):
        for name in TIME_ZONES:
            with self.subTest(time_zone=name):
                self.set_time_zone(name)
                self.assertIsNone(load(sign_date=time.time() - 3 * DAY - HOUR, signature_expiration_interval=3))
                self.assertIsNotNone(load(sign_date=time.time() - 3 * DAY + HOUR, signature_expiration_interval=3))


if __name__ == "__main__":
    unittest.main()
