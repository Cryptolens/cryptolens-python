"""Activate and retrieve licenses with a configured trusted signing key."""

import base64
import json
from urllib.parse import urlsplit

from .internal import HelperMethods, _license_keys_match
from .models import Response, RSAPublicKey


class KeyClient:
    """Return verified claims for RSA (default) or ML-DSA-44."""

    def __init__(self, public_key, signature_algorithm="rsa", server_url="https://api.cryptolens.io"):
        if signature_algorithm not in ("rsa", "ml-dsa-44"):
            raise ValueError("Unknown license signature algorithm.")
        address = urlsplit(server_url)
        if (address.scheme not in ("http", "https") or not address.hostname or address.username is not None
                or address.query or address.fragment):
            raise ValueError("Supply an HTTP or HTTPS License Server base URL.")

        self._public_key = public_key
        self._algorithm = signature_algorithm
        self._base_url = server_url.rstrip("/")

    def activate(self, token, product_id, license_key, machine_code, floating_time_interval=0):
        return self._request("key/activate", token, product_id, license_key, {
            "MachineCode": machine_code, "FloatingTimeInterval": floating_time_interval,
        })

    def get_key(self, token, product_id, license_key):
        return self._request("key/getkey", token, product_id, license_key, {})

    def _request(self, method, token, product_id, license_key, parameters):
        if self._algorithm == "ml-dsa-44":
            from . import mldsa

            response = mldsa._request(self._base_url, method, token, product_id, license_key, parameters)
            return mldsa.verify(response, self._public_key, product_id, license_key)

        public_key = RSAPublicKey.from_string(self._public_key)
        parameters.update({"token": token, "ProductId": product_id, "Key": license_key,
                           "Sign": "True", "SignMethod": 1, "ModelVersion": 3})
        raw = HelperMethods.send_request(method, parameters, self._base_url + "/api/")
        response = Response.from_string(raw)
        if response.result != 0 or not HelperMethods.verify_signature(response, public_key):
            raise ValueError(response.message or "The RSA signature is invalid.")

        claims = json.loads(base64.b64decode(response.license_key, validate=True).decode("utf-8"))
        if claims.get("ProductId") != product_id or not _license_keys_match(claims.get("Key"), license_key):
            raise ValueError("The signed license claims do not match the request.")
        return claims
