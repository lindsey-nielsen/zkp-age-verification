from dataclasses import dataclass
from datetime import date

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from identity import create_identity_commitment
from zkp.group import GroupParameters
from zkp.pedersen import create_commitment, verify_opening
from device_participation import Device

# Fixed epoch used to convert dates into integers
DATE_EPOCH = date(1970, 1, 1)

@dataclass
class AgeCredential:
    """
    Credential issued after the issuer verifies a user's DOB.
    - identity_commitment: Public commitment hiding the user's cred_identity
    - dob_commitment: Public commitment containing the hidden DOB
    - signature: Issuer's digital signature over that commitment
    """
    identity_commitment: int
    dob_commitment: int
    device_public_key: bytes
    signature: bytes


@dataclass
class CredentialSecrets:
    """
    Private values needed later to prove possession of the credential
    """
    identity_scalar: int
    identity_randomness: int
    dob_days: int
    dob_randomness: int


def date_to_days(value: date) -> int:
    """
    Convert a calendar date into the number of days since DATE_EPOCH
    """
    if value < DATE_EPOCH:
        raise ValueError("Date cannot be earlier than the configured epoch.")

    return (value - DATE_EPOCH).days


def encode_credential(identity_commitment: int, dob_commitment: int, device_public_key: bytes) -> bytes:
    """
    Encode the credential fields so the issuer can sign them together.
    """
    if identity_commitment < 0 or dob_commitment < 0:
        raise ValueError("Commitments cannot be negative.")

    identity_bytes = identity_commitment.to_bytes(max(1, (identity_commitment.bit_length() + 7) // 8), byteorder="big")
    dob_bytes = dob_commitment.to_bytes(max(1, (dob_commitment.bit_length() + 7) // 8), byteorder="big")

    return (b"AGE_CREDENTIAL_V3"
            + len(identity_bytes).to_bytes(4, byteorder="big") + identity_bytes
            + len(dob_bytes).to_bytes(4, byteorder="big") + dob_bytes
            + len(device_public_key).to_bytes(4, byteorder="big") + device_public_key)


class Issuer:
    """
    Trusted authority responsible for issuing age credentials.
    """

    def __init__(self):
        # Generate the issuer's Ed25519 signing key
        self._private_key = Ed25519PrivateKey.generate()
        self.public_key = self._private_key.public_key()

    def issue_credential(self, cred_identity: str, cred_dob: date, device_public_key: bytes,
                         cred_params: GroupParameters) -> tuple[AgeCredential, CredentialSecrets]:
        """
        Issue a credential that binds a private cred_identity to a private DOB
        """

        # Step 1: Create the cred_identity commitment
        identity_commitment, identity_randomness, identity_scalar = create_identity_commitment(cred_identity, cred_params)

        # Step 2: Encode the DOB
        dob_days = date_to_days(cred_dob)

        # Step 3: Create the DOB commitment
        dob_commitment, dob_randomness = create_commitment(dob_days, cred_params)

        # Step 4: Sign both commitments together
        signature = self._private_key.sign(encode_credential(identity_commitment, dob_commitment, device_public_key))

        # Step 5: Create the public credential
        age_credential = AgeCredential(identity_commitment=identity_commitment, dob_commitment=dob_commitment,
                                       device_public_key=device_public_key, signature=signature)

        # Step 6: Store the private opening values
        secrets = CredentialSecrets(identity_scalar=identity_scalar, identity_randomness=identity_randomness,
                                    dob_days=dob_days, dob_randomness=dob_randomness)

        return age_credential, secrets


def verify_issuer_signature(age_credential: AgeCredential, issuer_public_key: Ed25519PublicKey) -> bool:
    """
    Verify that the trusted issuer signed both the cred_identity and the DOB commitments together
    """
    try:
        issuer_public_key.verify(age_credential.signature,
                                 encode_credential(
                                     age_credential.identity_commitment,
                                     age_credential.dob_commitment,
                                     age_credential.device_public_key
                                 )
        )
        return True
    except Exception:
        return False


if __name__ == "__main__":
    from zkp.group import generate_group_parameters

    params = generate_group_parameters(bits=512)
    issuer = Issuer()

    # Example private cred_identity and DOB
    identity = "issuer-subject-12345"
    dob = date(2001, 9, 20)

    device = Device()
    device_public_key = device.public_key_bytes()

    # Issue the credential
    credential, secrets = issuer.issue_credential(identity, dob, device_public_key, params)

    print("\nPrivate cred_identity:")
    print(identity)

    print("\nOriginal: DOB")
    print(dob)

    print("\nIdentity commitment:")
    print(credential.identity_commitment)

    print("\nDOB commitment:")
    print(credential.dob_commitment)

    print("\nIssuer signature valid:")
    print(verify_issuer_signature(credential,issuer.public_key))

    # Confirm that the cred_identity commitment opens correctly
    valid_identity = verify_opening(credential.identity_commitment, secrets.identity_scalar, secrets.identity_randomness, params)

    print("\nCorrect cred_identity opens commitment:")
    print(valid_identity)

    # Confirm that the DOB commitment opens correctly
    valid_dob = verify_opening(credential.dob_commitment, secrets.dob_days, secrets.dob_randomness, params)

    print("\nCorrect DOB opens commitment:")
    print(valid_dob)

    # Tamper with only the DOB commitment
    tampered_dob = AgeCredential(
        identity_commitment=credential.identity_commitment,
        dob_commitment=credential.dob_commitment + 1,
        device_public_key=device.public_key_bytes(),
        signature=credential.signature)

    print("\nTampered DOB commitment accepted:")
    print(verify_issuer_signature(tampered_dob, issuer.public_key))

    # Tamper with only the cred_identity commitment
    tampered_identity = AgeCredential(
        identity_commitment=credential.identity_commitment + 1,
        dob_commitment=credential.dob_commitment,
        device_public_key=device.public_key_bytes(),
        signature=credential.signature
    )

    print("\nTampered cred_identity commitment accepted:")
    print(verify_issuer_signature(tampered_identity, issuer.public_key))

    # Tamper with device
    wrong_device = Device()

    tampered_device = AgeCredential(
        identity_commitment=credential.identity_commitment,
        dob_commitment=credential.dob_commitment,
        device_public_key=wrong_device.public_key_bytes(),
        signature=credential.signature
    )

    print("\nTampered device key accepted:")
    print(verify_issuer_signature(tampered_device, issuer.public_key))