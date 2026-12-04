"""ML-DSA-44 licenses from an on-premises Devolens License Server."""

import base64
import hashlib
import json
from urllib.error import HTTPError
from urllib.parse import urlsplit

from .internal import HelperMethods

LICENSE_FORMAT = "MLDsaV1"


def verify(response_json, trusted_public_key_pem, product_id, license_key):
    """Verify a saved response and return its signed license claims.

    The application must enforce its own machine, lease and expiry rules.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat, load_pem_public_key,
        )
    except ImportError as error:
        raise RuntimeError("ML-DSA verification requires the licensing[mldsa] extra.") from error

    response = json.loads(response_json)
    if type(response.get("result")) is not int or response["result"] != 0:
        raise ValueError(response.get("message") or "The License Server request failed.")
    if not response.get("signedPayload") or not response.get("signature"):
        raise ValueError("The response does not contain an ML-DSA license.")

    signed_bytes = base64.b64decode(response["signedPayload"], validate=True)
    signature = base64.b64decode(response["signature"], validate=True)
    public_key = load_pem_public_key(trusted_public_key_pem)
    if not isinstance(public_key, MLDSA44PublicKey):
        raise ValueError("A trusted ML-DSA-44 public key is required.")

    try:
        public_key.verify(signature, signed_bytes)
    except InvalidSignature as error:
        raise ValueError("The ML-DSA signature is invalid.") from error

    public_key_der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    signed = json.loads(signed_bytes.decode("utf-8"), object_pairs_hook=_unique_members)
    claims = signed.get("license")
    if (signed.get("format") != LICENSE_FORMAT or signed.get("algorithm") != "ML-DSA-44"
            or signed.get("keyId") != hashlib.sha256(public_key_der).hexdigest()
            or not isinstance(claims, dict) or type(claims.get("ProductId")) is not int
            or claims["ProductId"] != product_id or not isinstance(claims.get("Key"), str)
            or claims["Key"] != license_key):
        raise ValueError("The signed license claims do not match the request.")

    return claims


def activate(server_url, token, product_id, license_key, machine_code, floating_time_interval=0):
    """Request a local activation response. Pass it to verify() before using it."""
    return _request(server_url, "key/activate", token, product_id, license_key, {
        "MachineCode": machine_code, "FloatingTimeInterval": floating_time_interval,
    })


def get_key(server_url, token, product_id, license_key):
    """Request a local license response. Pass it to verify() before using it."""
    return _request(server_url, "key/getkey", token, product_id, license_key, {})


def _request(server_url, method, token, product_id, license_key, parameters):
    address = urlsplit(server_url)
    if (address.scheme not in ("http", "https") or not address.hostname or address.username is not None
            or address.query or address.fragment):
        raise ValueError("Supply an HTTP or HTTPS License Server base URL.")

    parameters.update({
        "ProductId": product_id, "Key": license_key, "token": token,
        "LicenseFormat": LICENSE_FORMAT, "SignMethod": 1, "Sign": "True",
        "ModelVersion": 3,
    })
    try:
        return HelperMethods.send_request(method, parameters, server_url.rstrip("/") + "/api/")
    except HTTPError as error:
        return error.read().decode("utf-8")


def _unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate member in signed license data.")
        result[key] = value
    return result
