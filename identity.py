import hashlib

from zkp.group import GroupParameters, generate_group_parameters
from zkp.pedersen import create_commitment, verify_opening


def identity_to_scalar(identity: str, q: int) -> int:
    """
    Turn a private cred_identity label into a number that can be used by the ZKP.
    - For example: issuer-subject-12345
    - The number is reduced modulo q so it fits the number range used by the cryptographic group
    """

    if not identity:
        raise ValueError("Identity cannot be empty.")

    domain = b"AGE_CREDENTIAL_IDENTITY_V1"
    identity_bytes = identity.encode("utf-8")
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(len(identity_bytes).to_bytes(4, byteorder="big"))
    hasher.update(identity_bytes)
    identity_hash = int.from_bytes(hasher.digest(), byteorder="big")
    return identity_hash % q


def create_identity_commitment(identity: str, params:GroupParameters) -> tuple[int, int, int]:
    """
    Create a Pedersen commitment to a private cred_identity.
    :return:
        - commitment = public cred_identity commitment
        - randomness = private blinding value
        - identity_scalar = private encoded cred_identity
    """

    # Step 1: Convert the cred_identity into a group scalar
    identity_scalar = identity_to_scalar(identity, params.q)

    # Step 2: Hide the encoded cred_identity in a Pedersen commitment:
    # C_ID = g^ID * h^r_ID mod p
    commitment, randomness = create_commitment(identity_scalar, params)
    return commitment, randomness, identity_scalar


if __name__ == "__main__":
    params = generate_group_parameters(bits=512)

    # Example private issuer cred_identity
    identity = "issuer-subject-12345"

    commitment, randomness, identity_scalar = create_identity_commitment(identity, params)

    print("\nPrivate cred_identity:")
    print(identity)

    print("\nEncoded cred_identity:")
    print(identity_scalar)

    print("\nIdentity commitment:")
    print(commitment)

    # Confirm that the correct cred_identity scalar and randomness open the commitment
    valid = verify_opening(commitment, identity_scalar, randomness, params)
    print("\nCorrect cred_identity opens commitment:")
    print(valid)

    # Try encoding a different cred_identity
    wrong_identity_scalar = identity_to_scalar("issuer-subject-99999", params.q)
    invalid = verify_opening(commitment, wrong_identity_scalar, randomness, params)

    print("\nDifferent cred_identity opens commitment:")
    print(invalid)