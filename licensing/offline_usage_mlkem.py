"""Opt-in ML-KEM-768 encryption for offline usage batches."""

import base64
import json
import secrets
from itertools import islice
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, Request
from uuid import UUID

DATA_FORMAT = "MLKem768Aes256GcmV1"


def create_upload(public_key_pem, product_id, license_key, batch_id, entries):
    """Prepare a key-specific upload. Reuse the returned request when retrying."""
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    if (type(product_id) is not int or not 1 <= product_id <= 2147483647
            or not isinstance(license_key, str) or not license_key.strip()):
        raise ValueError("Supply a valid product and license key.")
    batch = UUID(str(batch_id))
    if not batch.int:
        raise ValueError("Supply a nonzero batch UUID.")
    operations = []
    for object_id, increment in islice(entries, 1001):
        if (type(object_id) is not int or not 1 <= object_id <= 9223372036854775807
                or type(increment) is not int or abs(increment) > 2147483647):
            raise ValueError("Invalid usage entry.")
        operations.append({"dataObjectId": object_id, "increment": increment})
    if not 1 <= len(operations) <= 1000:
        raise ValueError("Supply 1 to 1000 usage entries.")

    recipient = load_pem_public_key(public_key_pem)
    if not isinstance(recipient, MLKEM768PublicKey):
        raise ValueError("Supply an ML-KEM-768 SubjectPublicKeyInfo public key.")
    plaintext = json.dumps({"batchId": str(batch), "entries": operations}, separators=(",", ":")).encode("utf-8")
    secret, ciphertext = recipient.encapsulate()
    nonce = secrets.token_bytes(12)
    aad = "{}\n{}\n{}".format(DATA_FORMAT, product_id, license_key).encode("utf-8")
    payload = AESGCM(secret).encrypt(nonce, plaintext, aad)
    return {
        "ProductId": product_id, "Key": license_key, "DataFormat": DATA_FORMAT,
        "Data": base64.b64encode(ciphertext + nonce + payload).decode("ascii"),
    }


def upload_values(token, upload):
    """Submit a prepared batch and return Devolens's JSON result."""
    if upload.get("DataFormat") != DATA_FORMAT:
        raise ValueError("Supply a prepared ML-KEM upload.")

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    fields = {name: upload[name] for name in ("ProductId", "Key", "DataFormat", "Data")}
    fields["token"] = token
    request = Request("https://api.cryptolens.io/api/data/UploadValuesToKey",
                      data=urlencode(fields).encode("ascii"), method="POST",
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        return json.load(response)
