import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from zkp.group import GroupParameters, generate_group_parameters
from zkp.pedersen import create_commitment, verify_opening


@dataclass
class PresenceAttestation:
    """
    Signed evidence that a browser or device was verified in a hidden region during a session.
    """

    region_commitment: int
    role: str
    n_V: int
    sid: int
    device_public_key: bytes | None
    signature: bytes


@dataclass
class PresenceSecrets:
    """
    Private values needed later to prove information about the hidden region.
    """

    region_scalar: int
    region_randomness: int


def region_to_scalar(region: str, q: int) -> int:
    """
    Convert a private region label into a number that the ZKP can use.
    """

    if not region:
        raise ValueError("Region cannot be empty.")

    domain = b"PRESENCE_REGION_V1"
    region_bytes = region.encode("utf-8")

    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(len(region_bytes).to_bytes(4, byteorder="big"))
    hasher.update(region_bytes)
    region_hash = int.from_bytes(hasher.digest(), byteorder="big")

    return region_hash % q


def encode_int(value: int) -> bytes:
    """
    Encode a nonnegative integer with its length.
    """

    if value < 0:
        raise ValueError("Value cannot be negative.")
    value_bytes = value.to_bytes(max(1, (value.bit_length() + 7) // 8), byteorder="big")

    return len(value_bytes).to_bytes(4, byteorder="big") + value_bytes


def encode_bytes(value: bytes) -> bytes:
    """
    Encode bytes with their length.
    """

    return len(value).to_bytes(4, byteorder="big") + value


def encode_attestation(region_commitment: int, role: str, n_V: int, sid: int, device_public_key: bytes | None) -> bytes:
    """
    Encode all presence evidence into one message for the Presence Attester to sign.
    """

    role_bytes = role.encode("utf-8")

    if device_public_key is None:
        device_key_bytes = b""
    else:
        device_key_bytes = device_public_key

    return (b"PRESENCE_ATTESTATION_V1" + encode_int(region_commitment) + encode_bytes(role_bytes)
        + encode_int(n_V) + encode_int(sid) + encode_bytes(device_key_bytes))


class PresenceAttester:
    """
    Trusted authority that signs verified browser and device presence evidence.
    """

    def __init__(self):

        self._private_key = Ed25519PrivateKey.generate()
        self.public_key = self._private_key.public_key()


    def issue_attestation(self, region: str, role: str, n_V: int, sid: int, params: GroupParameters,
        device_public_key: bytes | None = None
    ) -> tuple[PresenceAttestation, PresenceSecrets]:
        """
        Issue signed evidence for a verified browser or device region.
        """

        # Step 1: Validate the role
        if role not in ("browser", "device"):
            raise ValueError("Role must be 'browser' or 'device'.")

        # Device evidence must be tied to a specific device public key.
        if role == "device" and device_public_key is None:
            raise ValueError("Device attestation requires a device public key.")

        # Browser evidence does not use a device key.
        if role == "browser" and device_public_key is not None:
            raise ValueError("Browser attestation should not contain a device public key.")

        # Step 2: Convert the verified region into a private scalar
        region_scalar = region_to_scalar(region, params.q)

        # Step 3: Hide the region in a Pedersen commitment
        region_commitment, region_randomness = (create_commitment(region_scalar, params))

        # Step 4: Sign the hidden region together with the session and role
        signature = self._private_key.sign(encode_attestation(region_commitment, role, n_V, sid, device_public_key))

        attestation = PresenceAttestation(region_commitment=region_commitment, role=role, n_V=n_V, sid=sid,
            device_public_key=device_public_key, signature=signature)
        secrets = PresenceSecrets(region_scalar=region_scalar, region_randomness=region_randomness)

        return attestation, secrets


def verify_presence_attestation(attestation: PresenceAttestation, attester_public_key: Ed25519PublicKey) -> bool:
    """
    Verify that the Presence Attester signed this exact presence evidence.
    """

    try:
        attester_public_key.verify(attestation.signature,
            encode_attestation(attestation.region_commitment, attestation.role, attestation.n_V,
                attestation.sid, attestation.device_public_key)
        )
        return True

    except Exception:
        return False


if __name__ == "__main__":

    params = generate_group_parameters(bits=512)
    attester = PresenceAttester()

    n_V = 111111111
    sid = 222222222

    # Example private region.
    # This represents a region already verified by the Presence Attester.
    region = "region-boise-01"

    # Create an example device key
    device_private_key = Ed25519PrivateKey.generate()
    device_public_key = (device_private_key.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw))

    # Issue browser presence evidence
    browser_attestation, browser_secrets = (attester.issue_attestation(region,"browser", n_V, sid, params))

    # Issue device presence evidence
    device_attestation, device_secrets = (attester.issue_attestation(region,"device", n_V, sid, params,
            device_public_key=device_public_key))

    print("\nBrowser attestation valid:")
    print(verify_presence_attestation(browser_attestation, attester.public_key))
    
    print("\nDevice attestation valid:")
    print(verify_presence_attestation(device_attestation, attester.public_key))

    # Confirm privately that the browse commitment contains the expected region
    valid_browser_opening = verify_opening(browser_attestation.region_commitment, browser_secrets.region_scalar,
        browser_secrets.region_randomness, params)

    print("\nCorrect browser region opens commitment:")
    print(valid_browser_opening)

    # Test session tampering
    tampered_session = PresenceAttestation(region_commitment=device_attestation.region_commitment,
        role=device_attestation.role, n_V=device_attestation.n_V, sid=device_attestation.sid + 1,
        device_public_key=device_attestation.device_public_key, signature=device_attestation.signature)

    print("\nAttestation accepted with wrong session:")
    print(verify_presence_attestation(tampered_session, attester.public_key))