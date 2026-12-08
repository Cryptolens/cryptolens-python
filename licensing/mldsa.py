"""ML-DSA-44 licenses from the hosted API or an on-premises License Server."""

import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlencode
from urllib.error import HTTPError
from urllib.parse import urlsplit

from . import _mldsa44
from .internal import HelperMethods

LICENSE_FORMAT = "MLDsaV1"
_HOSTED_API = "https://api.cryptolens.io"

# RFC 9881 SubjectPublicKeyInfo header for a 1312-byte ML-DSA-44 key
# with absent algorithm parameters and zero unused bits.
_ML_DSA_44_SPKI_HEADER = bytes.fromhex("30820532300b06096086480165030403110382052100")


def verify(response_json, trusted_public_key_pem, product_id, license_key):
    """Verify a saved response and return its signed license claims.

    The application must enforce its own machine, lease and expiry rules.
    """
    signed = _verify_envelope(response_json, trusted_public_key_pem, LICENSE_FORMAT)
    claims = signed.get("license")
    if (not isinstance(claims, dict) or type(claims.get("ProductId")) is not int
            or claims["ProductId"] != product_id or not isinstance(claims.get("Key"), str)
            or claims["Key"] != license_key):
        raise ValueError("The signed license claims do not match the request.")
    return claims


def _verify_envelope(response_json, trusted_public_key_pem, expected_format):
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
    public_key = public_key_der[len(_ML_DSA_44_SPKI_HEADER):]
    if not _mldsa44.verify(public_key, signed_bytes, signature):
        raise ValueError("The ML-DSA signature is invalid.")

    signed = json.loads(signed_bytes.decode("utf-8"), object_pairs_hook=_unique_members)
    if not isinstance(signed, dict):
        raise ValueError("The signed license payload must be an object.")
    if (signed.get("format") != expected_format or signed.get("algorithm") != "ML-DSA-44"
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


def begin_delegated_login(parent_token, machine_code, app_name, expires):
    """Return an approval URL and a function to redeem it after browser approval.

    Redeeming returns None while approval is pending. Signing requires the
    optional cryptography package with ML-DSA-44 support.
    """
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
    from threading import Lock

    token_id = int(json.loads(base64.b64decode(parent_token, validate=True))[0])
    if not 0 < token_id <= 2147483647 or not machine_code or not app_name or type(expires) is not int or expires <= 0:
        raise ValueError("Invalid delegated authorization settings.")
    private_key = MLDSA44PrivateKey.generate()
    authorization_token = _b64(secrets.token_bytes(30))
    approval_url = "https://app.cryptolens.io/User/AuthorizeApp?" + urlencode({
        "Algorithm": 1, "TokenId": token_id, "MachineCode": machine_code, "VendorAppName": app_name,
        "Expires": expires, "PublicKey": _b64(private_key.public_key().public_bytes_raw()),
        "AuthorizationToken": authorization_token, "Scope": json.dumps({"GetLicenseKeys": True}),
    })
    lock = Lock()
    consumed = False

    def complete():
        nonlocal consumed
        with lock:
            if consumed:
                raise ValueError("The authorization approval was already used.")
            response = json.loads(_delegated_request("auth/GetChallenge", parent_token, {
                "AuthorizationToken": authorization_token,
            }), object_pairs_hook=_unique_members)
            if response.get("result") == 1 and response.get("message") == "The authorization request could not be found.":
                return None
            if response.get("result") != 0 or response.get("algorithm") != 1:
                raise ValueError("Invalid ML-DSA approval challenge.")
            challenge = base64.b64decode(response.get("challenge", ""), validate=True)
            if len(challenge) != 30:
                raise ValueError("Invalid ML-DSA approval challenge.")

            date = int(time.time())
            proof = private_key.sign(challenge + date.to_bytes(8, "little", signed=True),
                                     context=b"DevolensDelegatedAccessTokenV1")
            result = json.loads(_delegated_request("auth/GetToken", parent_token, {
                "AuthorizationToken": authorization_token, "Date": date, "SignedChallenge": _b64(proof),
            }), object_pairs_hook=_unique_members)
            if result.get("result") != 0 or not isinstance(result.get("token"), str) or not result["token"]:
                raise ValueError("Delegated authorization failed.")
            consumed = True
            return result["token"]

    return approval_url, complete


def verify_delegated_licenses(response_json, trusted_publisher_key_pem, machine_code):
    """Verify the publisher, freshness and machine binding of a delegated collection."""
    claims = _verify_envelope(response_json, trusted_publisher_key_pem, "MLDsaLicenseKeysV1")
    date = claims.get("signDate")
    now = int(time.time())
    machines = claims.get("activatedMachineCodes")
    licenses = claims.get("licenses")
    if (type(date) is not int or not now - 300 <= date <= now + 30
            or not isinstance(machines, list) or not all(isinstance(code, str) for code in machines)
            or (machines and machine_code not in machines) or not isinstance(licenses, list)):
        raise ValueError("Invalid or unauthorized signed license collection.")
    for license in licenses:
        if (not isinstance(license, dict) or type(license.get("ProductId")) is not int or license["ProductId"] <= 0
                or not isinstance(license.get("Key"), str) or not license["Key"].strip()):
            raise ValueError("Invalid license identity in the signed collection.")
    return licenses


def get_delegated_licenses(token, trusted_publisher_key_pem, machine_code):
    """Retrieve the licenses authorized for a device and verify the signed collection."""
    response = _delegated_request("user/GetLicenseKeys", token, {
        "MachineCode": machine_code, "LicenseFormat": LICENSE_FORMAT,
    })
    return verify_delegated_licenses(response, trusted_publisher_key_pem, machine_code)


def _b64(value):
    return base64.b64encode(value).decode("ascii")


def _delegated_request(endpoint, token, parameters):
    from urllib.request import build_opener, HTTPRedirectHandler, Request

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    data = urlencode({**parameters, "token": token}).encode("ascii")
    request = Request(_HOSTED_API + "/api/" + endpoint, data=data,
                      headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        limit = 8 * 1024 * 1024
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError("The delegated response exceeds 8 MiB.")
        return body.decode("utf-8")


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


def _read_public_key(pem):
    if not isinstance(pem, (bytes, bytearray, memoryview)):
        raise ValueError("A trusted ML-DSA-44 public key in PEM format is required.")
    lines = bytes(pem).strip().splitlines()
    if (len(lines) < 3 or lines[0] != b"-----BEGIN PUBLIC KEY-----"
            or lines[-1] != b"-----END PUBLIC KEY-----"):
        raise ValueError("A trusted ML-DSA-44 public key in PEM format is required.")

    der = base64.b64decode(b"".join(line.strip() for line in lines[1:-1]), validate=True)
    if (len(der) != len(_ML_DSA_44_SPKI_HEADER) + _mldsa44.PUBLIC_KEY_BYTES
            or not der.startswith(_ML_DSA_44_SPKI_HEADER)):
        raise ValueError("A trusted ML-DSA-44 public key is required.")
    return der


def _unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate member in license data.")
        result[key] = value
    return result
