from zkp.group import (GroupParameters, generate_group_parameters, random_scalar)

def commit(message: int, randomness: int, params: GroupParameters) -> int:
    """
    Create a Pedersen commitment: C = g^m * h^r mod p, where:
    - m = secret message
    - r = random blinding value
    - g, h = public group generators
    - p = prime modulus
    The commitment hides the message while still binding the prover
    to the value that was originally committed.
    :param message: m
    :param randomness: r
    :param params: g, h, p
    :return: Pedersen commitment
    """

    # The message and randomness are treated as values modulo q.
    # Keeping them in this range makes them valid subgroup scalars.
    if not 0 <= message < params.q:
        raise ValueError("Message must satisfy 0 <= message < q.")

    if not 0 <= randomness < params.q:
        raise ValueError("Randomness must satisfy 0 <= randomness < q.")

    # Calculate the two parts of the commitment: g^m mod p and h^r mod p
    message_part = pow(params.g, message, params.p)
    randomness_part = pow(params.h, randomness, params.p)

    # Combine both parts: C = g^m * h^r mod p
    commitment = (message_part * randomness_part) % params.p

    return commitment


def create_commitment(message: int, params: GroupParameters) -> tuple[int, int]:
    """
    Create a Pedersen commitment using fresh random blinding.
    :returns:
    - commitment = public value C
    - randomness = private opening value r
    """

    # Generate fresh cryptographically secure randomness.
    randomness = random_scalar(params.q)

    # Commit to the secret message using that randomness.
    commitment = commit(message, randomness, params)

    return commitment, randomness


def verify_opening(commitment: int, message: int, randomness: int, params: GroupParameters) -> bool:
    """
    Check whether a message and randomness correctly open an existing Pedersen commitment.
    The verifier recomputes g^m * h^r mod p and checks whether it equals the original commitment.
    """

    expected_commitment = commit(message, randomness, params)
    return commitment == expected_commitment


if __name__ == '__main__':
    # Generate temporary group parameters for testing.
    # These are development parameters only.
    params = generate_group_parameters(bits = 512)

    # Example secret value.
    # Later this could represent a DOB encoded as the number of days since a fixed epoch.
    secret_message = 12345

    # Create the commitment
    commitment, randomness = create_commitment(secret_message, params)

    print("\nSecret message:")
    print(secret_message)

    print("\nRandomness:")
    print(randomness)

    print("\nPedersen commitment:")
    print(commitment)

    # Check that the correct secret opens the commitment.
    valid = verify_opening(commitment, secret_message, randomness, params)

    print("\nCorrect opening:", valid)

    # Check that changing the secret causes verification to fail.
    invalid = verify_opening(
        commitment,
        secret_message + 1,
        randomness,
        params
    )

    print("Modified message accepted:", invalid)
