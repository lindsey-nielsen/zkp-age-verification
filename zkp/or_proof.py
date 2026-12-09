from dataclasses import dataclass

from zkp.group import GroupParameters, generate_group_parameters, mod_inverse, random_scalar, is_group_element, is_scalar
from zkp.pedersen import commit, create_commitment
from zkp.fiat_shamir import create_challenge


@dataclass
class BitProof:
    """
    Zero-knowledge OR proof that a Pedersen commitment hides a valid bit, either 0 or 1
    """
    t0: int
    t1: int

    e0: int
    e1: int

    z0: int
    z1: int


def generate_bit_proof(bit_commitment: int, bit: int, randomness: int, n_V: int,
                       sid: int, params: GroupParameters, proof_context: int = 0) -> BitProof:
    """
    Generate a ZKP that the committed value is either 0 or 1
    """

    # Step 1: Validate the private bit
    if bit not in (0, 1):
        raise ValueError(f"Invalid bit: {bit}. Must be 0 or 1.")

    # Confirm that bit and randomness actually open the commitment being proven
    expected_commitment = commit(bit, randomness, params)
    if expected_commitment != bit_commitment:
        raise ValueError("Bit and randomness do not match the commitment.")

    # Step 2: Create the two possible statements
    # - A bit commitment is: B = g^bit * h^r
    # - If bit = 0: B = h^r
    # - If bit = 1: B / g = h^r
    # - Therefore, Y0 = B, Y1 = B / g
    y0 = bit_commitment
    g_inverse = mod_inverse(params.g, params.p)
    y1 = (bit_commitment * g_inverse) % params.p

    # Step 3: Build the OR proof
    if bit == 0:
        k0 = random_scalar(params.q)
        t0 = pow(params.h, k0, params.p)

        e1 = random_scalar(params.q)
        z1 = random_scalar(params.q)

        t1 = (pow(params.h, z1, params.p) * mod_inverse(pow(y1, e1, params.p), params.p)) % params.p

        # Step 4: Generate the Fiat-Shamir challenge
        challenge = create_challenge([params.p, params.q, params.g, params.h, bit_commitment,
                                  t0, t1, n_V, sid, proof_context], params.q, domain="BIT_OR_PROOF")

        # The two branch challenge must satisfy: e0 + e1 = challenge mod q
        e0 = (challenge - e1) % params.q

        # Generate the real response: z0 = k0 + e0*r mod q
        z0 = (k0 + e0 * randomness) % params.q

    else:
        # This time the real statement is: y1 = h^r
        k1 = random_scalar(params.q)
        t1 = pow(params.h, k1, params.p)

        # Simulate the bit = 0 branch
        e0 = random_scalar(params.q)
        z0 = random_scalar(params.q)
        t0 = (pow(params.h, z0, params.p) * mod_inverse(pow(y0, e0, params.p),
                params.p)) % params.p

        # Generate the global Fiat-Shamir challenge
        challenge = create_challenge([params.p, params.q, params.g, params.h, bit_commitment,
                        t0, t1, n_V, sid, proof_context], params.q, domain="BIT_OR_PROOF")

        # Complete the challenge split: e0 + e1 = challenge mod q
        e1 = (challenge - e0) % params.q

        # Generate the real response
        z1 = (k1 + e1 * randomness) % params.q

    return BitProof(t0=t0, t1=t1, e0=e0, e1=e1, z0=z0, z1=z1)


def verify_bit_proof(bit_commitment: int, proof: BitProof, n_V: int, sid: int,
                     params: GroupParameters, proof_context: int = 0) -> bool:
    """
    Verify that the hidden committed value is either 0 or 1 without
    learning which value it is.
    """

    # Check the submitted bit commitment and both temporary commitments.
    commitments = (bit_commitment, proof.t0, proof.t1)
    if not all(is_group_element(value, params) for value in commitments):
        return False

    # Each branch has a challenge and a response in the range 0 through q - 1.
    scalars = (proof.e0, proof.e1, proof.z0, proof.z1)
    if not all(is_scalar(value, params) for value in scalars):
        return False

    # Step 1: Recreate both possible statements
    y0 = bit_commitment
    g_inverse = mod_inverse(params.g, params.p)
    y1 = (bit_commitment * g_inverse) % params.p

    # Step 2: Recreate the Fiat-Shamir challenge
    challenge = create_challenge([params.p, params.q, params.g, params.h, bit_commitment,
                                  proof.t0, proof.t1, n_V, sid, proof_context],
                                 params.q, domain="BIT_OR_PROOF")

    # Step 3: Check that the two branch challenges combine into the correct
    # Fiat-Shamir challenge
    if (proof.e0 + proof.e1) % params.q != challenge:
        return False

    # Step 4: Verify the bit = 0 branch: h^z0 = t0 * y0^e0 mod p
    left0 = pow(params.h, proof.z0, params.p)
    right0 = (proof.t0 * pow(y0, proof.e0, params.p)) % params.p

    if left0 != right0:
        return False

    # Step 5: Verify the bit = 1 branch: h^z1 = t1 * y1^e1 mod p
    left1 = pow(params.h, proof.z1, params.p)
    right1 = (proof.t1 * pow(y1, proof.e1, params.p)) % params.p

    if left1 != right1:
        return False

    return True


if __name__ == '__main__':
    params = generate_group_parameters(bits=512)
    n_V = 111111111
    sid = 222222222

    # Test: hidden bit = 0
    commitment0, randomness0 = create_commitment(0, params)
    proof0 = generate_bit_proof(commitment0, 0, randomness0, n_V, sid, params, proof_context=0)

    valid0 = verify_bit_proof(commitment0, proof0, n_V, sid, params, proof_context=0)

    print("\nHidden bit 0 proof accepted:")
    print(valid0)

    # Test: hidden bit = 1
    commitment1, randomness1 = create_commitment(1, params)
    proof1 = generate_bit_proof(commitment1,1, randomness1, n_V, sid, params, proof_context=1)
    valid1 = verify_bit_proof(commitment1, proof1, n_V, sid, params, proof_context=1)

    print("\nHidden bit 1 proof accepted:")
    print(valid1)

    # Test: same proof under a different session
    wrong_session = verify_bit_proof(commitment1, proof1, n_V, sid + 1, params, proof_context=1)
    print("\nProof accepted with wrong session:")
    print(wrong_session)
