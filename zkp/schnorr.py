from dataclasses import dataclass

from zkp.group import (GroupParameters, generate_group_parameters, random_scalar, is_group_element, is_scalar)
from zkp.pedersen import create_commitment
from zkp.fiat_shamir import create_challenge

@dataclass
class SchnorrProof:
    """
    Zero-knowledge proof that the prover knows the message and randomness used
    inside a Pedersen commitment.
    - T = temporary commitment
    - z_m = response to the hidden message
    - z_r = response for the hidden randomness
    """
    T: int
    z_m: int
    z_r: int


def generate_commitment_proof(commitment: int, message: int, randomness: int, n_V: int, sid: int, params: GroupParameters) -> SchnorrProof:
    """
    Generate a Schnorr-style proof of knowledge for: C = g^m * h^r mod p
    The proof demonstrates knowledge of m and r without revealing either value
    :return: Schnorr-style proof of knowledge
    """

    # STEP 1: Generate temporary random values
    a = random_scalar(params.q)
    b = random_scalar(params.q)

    # STEP 2: Create temporary commitment
    # Calculate T = g^a * h^b mod p
    # T commits to the temporary random values rather than the actual private msg and randomness
    T = (pow(params.g, a, params.p) * pow(params.h, b, params.p)) % params.p

    # STEP 3: Generate Fiat-Shamir challenge
    challenge = create_challenge(
        [params.p, params.q, params.g, params.h, commitment, T, n_V, sid],
        params.q, domain="PEDERSEN_KNOWLEDGE_PROOF"
    )

    # STEP 4: Create proof responses
    # Calculate: z_m = a + e*m mod q and z_r = b + e*r mod q, where e is the Fiat-Shamir challenge
    # Allows for the verifier to check that the prover knows m and r without learning either value
    z_m = (a + challenge * message) % params.q
    z_r = (b + challenge * randomness) % params.q

    # STEP 5: Return the proof
    return SchnorrProof(T=T, z_m=z_m, z_r=z_r)


def verify_commitment_proof(commitment: int, proof: SchnorrProof, n_V: int, sid: int, params: GroupParameters) -> bool:
    """
    Verify the Schnorr-style proof without learning the hidden message or commitment randomness.
    """

    # Validate the submitted commitment and the prover's temporary commitment.
    if not is_group_element(commitment, params):
        return False
    if not is_group_element(proof.T, params):
        return False

    # Validate both responses before using them as exponents.
    if not is_scalar(proof.z_m, params) or not is_scalar(proof.z_r, params):
        return False

    # STEP 1: Recreate the challenge
    challenge = create_challenge(
        [params.p, params.q, params.g, params.h, commitment, proof.T, n_V, sid],
        params.q, domain="PEDERSEN_KNOWLEDGE_PROOF"
    )

    # STEP 2: Calculate the left side g^z_m * h^z_r mod p
    left = (pow(params.g, proof.z_m, params.p) * pow(params.h, proof.z_r, params.p)) % params.p

    # STEP 3: Calculate the right side T * C^e mod p
    right = (proof.T * pow(commitment, challenge, params.p)) % params.p

    # STEP 4: Verify the proof
    return left == right


if __name__ == '__main__':

    # Generate temporary development parameters
    params = generate_group_parameters(bits=512)
    secret_message = 12345

    # Create a Pedersen commitment to the secret
    commitment, randomness = create_commitment(secret_message, params)

    # Example session values
    n_V = 987654321
    sid = 123456789

    # Generate ZKP
    proof = generate_commitment_proof(commitment, secret_message, randomness, n_V, sid, params)

    print("\nPedersen commitment:")
    print(commitment)

    print("\nSchnorr proof:")
    print(proof)

    # Verify using only public info and the proof
    valid = verify_commitment_proof(commitment, proof, n_V, sid, params)
    print("\nValid proof accepted:")
    print(valid)

    # Verifying proof under different session
    wrong_session = verify_commitment_proof(commitment, proof, n_V, sid + 1, params)
    print("\nWrong session rejected:")
    print(wrong_session)



