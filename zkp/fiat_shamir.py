import hashlib

def int_to_bytes(value: int) -> bytes:
    """
    Convert a non-negative integer to bytes.
    This provides a consistent format for placing integers into the Fiat-Shamir hash transcript.
    """

    if value < 0:
        raise ValueError("Value must be non-negative.")

    # Determine how many bytes are needed to represent the integer.
    length = max(1, (value.bit_length() + 7) // 8)

    return value.to_bytes(length, byteorder="big")

def encode_value(value: int) -> bytes:
    """
    Encode an integer with its length.
    The length prefix prevents different sequences of values from
    accidentally producing the same byte representation.
    """

    value_bytes = int_to_bytes(value)

    # Store the number of bytes using a fixed 4-byte prefix
    length_prefix = len(value_bytes).to_bytes(4, byteorder="big")

    return length_prefix + value_bytes


def create_challenge(values: list[int], q: int, domain: str) -> int:
    """
    Create a Fiat-Shamir challenge.
    The challenge is calculated as: e = H(domain || values) mod q, where:
    - H = SHA-256
    - domain = label describing the type of proof
    - values = public transcript values
    - q = subgroup order
    The result becomes a scalar in the range: 0 <= e < q
    """

    hasher = hashlib.sha256()

    # Domain separation identifies what type of proof this hash belongs to.
    # This prevents the same transcript from being reused in a different type of proof.
    domain_bytes = domain.encode("utf-8")
    hasher.update(len(domain_bytes).to_bytes(4, byteorder="big"))
    hasher.update(domain_bytes)

    # Add each public transcript value to the hash.
    for value in values:
        hasher.update(encode_value(value))

    # Convert the SHA-256 digest into an integer.
    digest = hasher.digest()

    challenge = int.from_bytes(digest, byteorder="big")

    # Reduce the result modulo q so it is a valid scalar for the subgroup.
    return challenge % q

if __name__ == "__main__":

    # Small q used only to demonstrate the function.
    # The actual protocol will use q generated in group.py.
    test_q = 1019

    values = [
        12345,
        67890,
        11111
    ]

    challenge = create_challenge(
        values,
        test_q,
        domain="SCHNORR_COMMITMENT_PROOF"
    )

    print("Challenge:")
    print(challenge)

    print("\nChallenge is in Z_q:")
    print(0 <= challenge < test_q)

    # The same transcript should always produce
    # the same challenge.
    same_challenge = create_challenge(
        values,
        test_q,
        domain="SCHNORR_COMMITMENT_PROOF"
    )

    print("\nSame transcript gives same challenge:")
    print(challenge == same_challenge)

    # Changing any transcript value should normally
    # produce a different challenge.
    modified_challenge = create_challenge(
        [12345, 67890, 11112],
        test_q,
        domain="SCHNORR_COMMITMENT_PROOF"
    )

    print("\nModified transcript changes challenge:")
    print(challenge != modified_challenge)