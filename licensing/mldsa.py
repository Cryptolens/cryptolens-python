"""ML-DSA-44 licenses from the hosted API or an on-premises License Server."""

import base64
import hashlib
import json
from urllib.error import HTTPError
from urllib.parse import urlsplit

from . import _mldsa44
from .internal import HelperMethods

LICENSE_FORMAT = "MLDsaV1"
_HOSTED_API = "https://api.cryptolens.io"

# RFC 9881 SubjectPublicKeyInfo header for a 1312-byte ML-DSA-44 key
# with absent algorithm parameters and zero unused bits.
_ML_DSA_44_SPKI_HEADER = bytes.fromhex("30820532300b06096086480165030403110382052100")


# Each entry pins both the signature implementation and the wire format to the DER key type.
_SIGNING_PROFILES = {
    _ML_DSA_44_SPKI_HEADER: ("ML-DSA-44", LICENSE_FORMAT, _mldsa44.PUBLIC_KEY_BYTES, _mldsa44.verify),
}


def _signing_profile(der):
    for header, profile in _SIGNING_PROFILES.items():
        if len(der) == len(header) + profile[2] and der.startswith(header):
            return profile
    raise ValueError("A trusted ML-DSA-44 public key is required.")


def _uses_legacy_rsa(public_key):
    # Existing RSA callers supply XML. Preserve their current verification path.
    if isinstance(public_key, str):
        return public_key.lstrip().startswith("<")
    return isinstance(public_key, bytes) and public_key.lstrip().startswith(b"<")


def verify(response_json, trusted_public_key_pem, product_id, license_key):
    """Verify a saved response and return its signed license claims.

    The application must enforce its own machine, lease and expiry rules.
    """
    if type(product_id) is not int or not isinstance(license_key, str):
        raise ValueError("The signed license claims do not match the request.")
    return _verified_claims(response_json, trusted_public_key_pem, product_id, license_key)["license"]


def _verified_claims(response_json, trusted_public_key_pem, product_id=None, license_key=None):
    signed = _verify_envelope(response_json, trusted_public_key_pem)
    claims = signed.get("license")
    if (not isinstance(claims, dict) or type(claims.get("ProductId")) is not int
            or not isinstance(claims.get("Key"), str)
            or (product_id is not None and claims["ProductId"] != product_id)
            or (license_key is not None and claims["Key"] != license_key)):
        raise ValueError("The signed license claims do not match the request.")
    return signed


def _verify_envelope(response_json, trusted_public_key_pem):
    response = json.loads(response_json, object_pairs_hook=_unique_members)
    if not isinstance(response, dict):
        raise ValueError("The License Server response must be an object.")
    if type(response.get("result")) is not int or response["result"] != 0:
        raise ValueError(response.get("message") or "The License Server request failed.")
    encoded_payload = response.get("signedPayload")
    encoded_signature = response.get("signature")
    if (not isinstance(encoded_payload, str) or not encoded_payload
            or not isinstance(encoded_signature, str) or not encoded_signature):
        raise ValueError("The response does not contain an ML-DSA license.")

    signed_bytes = base64.b64decode(encoded_payload, validate=True)
    signature = base64.b64decode(encoded_signature, validate=True)
    public_key_der = _read_public_key(trusted_public_key_pem)
    algorithm, expected_format, key_bytes, verify_signature = _signing_profile(public_key_der)
    public_key = public_key_der[-key_bytes:]
    if not verify_signature(public_key, signed_bytes, signature):
        raise ValueError("The ML-DSA signature is invalid.")

    signed = json.loads(signed_bytes.decode("utf-8"), object_pairs_hook=_unique_members)
    if not isinstance(signed, dict):
        raise ValueError("The signed license payload must be an object.")
    if (signed.get("format") != expected_format or signed.get("algorithm") != algorithm
            or signed.get("keyId") != hashlib.sha256(public_key_der).hexdigest()):
        raise ValueError("The signed ML-DSA format or key identifier is invalid.")
    return signed


def verify_activation_file(path, trusted_publisher_key_pem, product_id, license_key):
    """Read a hosted .skm file and verify it with the trusted publisher key."""
    max_size = 8 * 1024 * 1024
    with open(path, "rb") as activation_file:
        data = activation_file.read(max_size + 1)
    if len(data) > max_size:
        raise ValueError("The activation file exceeds 8 MiB.")

    return verify(data.decode("utf-8"), trusted_publisher_key_pem, product_id, license_key)


def activate(server_url, token, product_id, license_key, machine_code, floating_time_interval=0):
    """Request a local activation response. Pass it to verify() before using it."""
    return _request(server_url, "key/activate", token, product_id, license_key, {
        "MachineCode": machine_code, "FloatingTimeInterval": floating_time_interval,
    })


def get_key(server_url, token, product_id, license_key):
    """Request a local license response. Pass it to verify() before using it."""
    return _request(server_url, "key/getkey", token, product_id, license_key, {})


def activate_hosted(token, trusted_publisher_key_pem, product_id, license_key, machine_code):
    """Activate a hosted license and return its verified claims."""
    response = activate(_HOSTED_API, token, product_id, license_key, machine_code)
    return verify(response, trusted_publisher_key_pem, product_id, license_key)


def get_hosted_key(token, trusted_publisher_key_pem, product_id, license_key):
    """Retrieve and verify a hosted license without activating a device."""
    response = get_key(_HOSTED_API, token, product_id, license_key)
    return verify(response, trusted_publisher_key_pem, product_id, license_key)


def _request(server_url, method, token, product_id, license_key, parameters, license_format=LICENSE_FORMAT):
    api_root = None
    if server_url is not None:
        address = urlsplit(server_url)
        if (address.scheme not in ("http", "https") or not address.hostname or address.username is not None
                or address.query or address.fragment):
            raise ValueError("Supply an HTTP or HTTPS License Server base URL.")
        api_root = server_url.rstrip("/") + "/api/"

    parameters.update({
        "ProductId": product_id, "Key": license_key, "token": token,
        "LicenseFormat": license_format, "SignMethod": 1, "Sign": "True",
        "ModelVersion": 3,
    })
    try:
        return HelperMethods.send_request(method, parameters, api_root)
    except HTTPError as error:
        return error.read().decode("utf-8")


def _read_public_key(pem):
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    if not isinstance(pem, (bytes, bytearray, memoryview)):
        raise ValueError("A trusted ML-DSA-44 public key is required.")

    encoded = bytes(pem).strip()
    if encoded.startswith(b"-----BEGIN PUBLIC KEY-----"):
        lines = encoded.splitlines()
        if len(lines) < 3 or lines[-1] != b"-----END PUBLIC KEY-----":
            raise ValueError("Invalid public key PEM.")
        encoded = b"".join(line.strip() for line in lines[1:-1])

    der = base64.b64decode(encoded, validate=True)
    _signing_profile(der)
    return der


def _unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate member in license data.")
        result[key] = value
    return result
