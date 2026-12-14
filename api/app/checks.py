import base64
import hashlib
from cryptography.exceptions import UnsupportedAlgorithm, InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pydantic_core import to_json
from .schemas import Event
from . import hklib as h


EVENT_FIELDS = tuple(sorted(Event.model_fields))


def check(batch, raw, bits, fingerprint, now, leaves=None):
    if not h.pow_ok(batch.pow_challenge, batch.payload_hash, batch.pow_nonce, bits):
        return "pow"
    # Tableau canonique sans espaces, formé à partir des événements originaux.
    # Event interdit les champs supplémentaires et ne contient que des
    # scalaires. Trier ses noms une seule fois préserve le format de hklib.
    encoded = [to_json({k: event[k] for k in EVENT_FIELDS}) for event in raw["logs"]]
    digest = hashlib.sha256(b"[" + b",".join(encoded) + b"]").digest()
    if digest.hex() != batch.payload_hash:
        return "hash"
    try:
        if h.key_fingerprint(batch.public_key) != fingerprint:
            return "key"
        key = h.load_public_key(batch.public_key)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return "key"
    try:
        key.verify(base64.b64decode(batch.signature, validate=True), digest,
                   ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (InvalidSignature, ValueError):
        return "signature"
    if abs((now - batch.created_at).total_seconds()) >= 120:
        return "clock"
    if leaves is not None:
        leaves.extend(hashlib.sha256(event).digest() for event in encoded)
