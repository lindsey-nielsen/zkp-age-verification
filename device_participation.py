from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


@dataclass
class DeviceParticipationProof:
    """
    Proof that the device controls its private key and participated in the current session.
    """
    device_public_key: bytes
    signature: bytes


def encode_device_session(device_public_key: bytes, region_commitment: int, n_V: int, sid: int) -> bytes:
    """
    Encode the device and session information into one message to sign.
    """
    region_bytes = region_commitment.to_bytes(max(1, (region_commitment.bit_length() + 7) // 8), byteorder="big")
    nonce_bytes = n_V.to_bytes(max(1, (n_V.bit_length() + 7) // 8), byteorder="big")
    sid_bytes = sid.to_bytes(max(1, (sid.bit_length() + 7) // 8), byteorder="big")

    return (b"DEVICE_PARTICIPATION_V1"
            + len(device_public_key).to_bytes(4, byteorder="big") + device_public_key
            + len(region_bytes).to_bytes(4, byteorder="big") + region_bytes
            + len(nonce_bytes).to_bytes(4, byteorder="big") + nonce_bytes
            + len(sid_bytes).to_bytes(4, byteorder="big") + sid_bytes)


class Device:
    """
    Credential-bearing device with its own signing key.
    """

    def __init__(self):
        self._private_key = Ed25519PrivateKey.generate()
        self.public_key = self._private_key.public_key()

    def public_key_bytes(self) -> bytes:
        return self.public_key.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)

    def generate_participation_proof(self, region_commitment: int, n_V: int, sid: int) -> DeviceParticipationProof:
        device_public_key = self.public_key_bytes()
        message = encode_device_session(device_public_key, region_commitment, n_V, sid)
        signature = self._private_key.sign(message)

        return DeviceParticipationProof(device_public_key=device_public_key, signature=signature)


def verify_device_participation(proof: DeviceParticipationProof, region_commitment: int, n_V: int, sid: int) -> bool:
    """
    Verify that the device controlling the public key participated in this session.
    """
    try:
        public_key = Ed25519PublicKey.from_public_bytes(proof.device_public_key)
        message = encode_device_session(proof.device_public_key, region_commitment, n_V, sid)
        public_key.verify(proof.signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


if __name__ == "__main__":
    device = Device()

    region_commitment = 123456789
    n_V = 111111111
    sid = 222222222

    proof = device.generate_participation_proof(region_commitment, n_V, sid)

    valid = verify_device_participation(proof, region_commitment, n_V, sid)
    print("\nValid device participation accepted:")
    print(valid)

    wrong_session = verify_device_participation(proof, region_commitment, n_V, sid + 1)
    print("\nDevice participation accepted with wrong session:")
    print(wrong_session)

    wrong_region = verify_device_participation(proof, region_commitment + 1, n_V, sid)
    print("\nDevice participation accepted with wrong region commitment:")
    print(wrong_region)