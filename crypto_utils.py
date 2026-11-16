import base64
import hashlib
import json
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def generate_verifier_nonce() -> bytes:
    """
    Generate the Verifier's fresh 256-bit nonce.

    Protocol statement:

        n_V <-R {0,1}^256

    n_V binds later proofs and presence attestations
    to one specific verification session.
    """

    return secrets.token_bytes(32)


def generate_keypair():
    """
    Generate an Ed25519 private/public key pair.

    For a holder presence-session key:

        (sk_P, pk_P) <- KeyGen()

    This function can also generate the Presence Attester's
    signing key pair:

        (sk_A, pk_A)
    """

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    return private_key, public_key


def canonical_encode(data: dict) -> bytes:
    """
    Convert structured protocol data into a consistent byte representation.

    This lets multiple fields be combined unambiguously before hashing.

    Conceptually, this implements the structured equivalent of:

        value_1 || value_2 || value_3 || ...

    where || means concatenation.
    """

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def hash_protocol_message(data: dict) -> bytes:
    """
    Hash structured protocol data using SHA-256.

    This function will be used to create both:

        m_B = browser presence message
        m_P = phone presence message

    The exact fields included depend on which message is being created.
    """

    encoded_data = canonical_encode(data)

    return hashlib.sha256(encoded_data).digest()


def sign_attestation(
    attester_private_key: Ed25519PrivateKey,
    message: bytes,
) -> bytes:
    """
    Sign an attestation message using the Presence Attester's
    private signing key sk_A.

    Browser presence:

        sigma_A,B = Sign_skA(m_B)

    Phone presence:

        sigma_A,P = Sign_skA(m_P)
    """

    return attester_private_key.sign(message)


def verify_attester_signature(
    attester_public_key: Ed25519PublicKey,
    signature: bytes,
    message: bytes,
) -> bool:
    """
    Verify a signature created by the Presence Attester.

    Browser evidence:

        Verify_pkA(sigma_A,B, m_B) = 1

    Phone evidence:

        Verify_pkA(sigma_A,P, m_P) = 1
    """

    try:
        attester_public_key.verify(signature, message)
        return True

    except InvalidSignature:
        return False


def public_key_to_bytes(
    public_key: Ed25519PublicKey,
) -> bytes:
    """
    Convert a public key into raw bytes.

    This is needed when pk_P is included in the
    phone presence evidence.
    """

    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def to_base64(data: bytes) -> str:
    """
    Convert binary protocol data into printable Base64 text.

    This only changes how the value is represented for
    printing or JSON storage. It does not change its
    cryptographic meaning.
    """

    return base64.b64encode(data).decode("utf-8")