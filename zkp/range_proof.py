from dataclasses import dataclass
from datetime import date

from age_verification.issuer import Issuer, date_to_days
from zkp.fiat_shamir import create_challenge
from zkp.group import GroupParameters, generate_group_parameters, mod_inverse, random_scalar, is_group_element, is_scalar
from zkp.or_proof import BitProof, generate_bit_proof, verify_bit_proof
from zkp.pedersen import create_commitment

DEFAULT_RANGE_BITS = 16


@dataclass
class RangeLinkProof:
    """
    Proof that the committed bits represent the same DOB difference as the original DOB commitment
    """
    t: int
    z: int


@dataclass
class RangeProof:
    """
    ZKP that a hidden DOB is on or before a public cutoff date
    """
    bit_commitments: list[int]
    bit_proofs: list[BitProof]
    link_proof: RangeLinkProof


def generate_range_proof(dob_commitment: int, dob_days: int, dob_randomness: int, cutoff_days: int, n_V: int,
                         sid: int, params: GroupParameters, range_bits: int = DEFAULT_RANGE_BITS) -> RangeProof:
    """
    Proof that DOB <= cutoff without revealing the DOB
    """

    # Step 1: Make sure the selected range is smaller than q
    if (1 << range_bits) >= params.q:
        raise ValueError("Range must be smaller than q.")

    # Step 2: Calculate the private difference
    difference = cutoff_days - dob_days
    if difference < 0:
        raise ValueError("DOB does not satisfy the age cutoff.")
    if difference >= (1 << range_bits):
        raise ValueError("Difference does not fit in the selected range.")

    # Step 3: Convert the difference into binary bits
    bits = [(difference >> i) & 1 for i in range(range_bits)]

    # Step 4: Commit to every hidden bit and prove that each committed value is either 0 or 1
    bit_commitments = []
    bit_proofs = []
    bit_randomness = []

    for i, bit in enumerate(bits):
        commitment, randomness = create_commitment(bit, params)
        proof = generate_bit_proof(commitment, bit, randomness, n_V, sid, params, proof_context=i)

        bit_commitments.append(commitment)
        bit_proofs.append(proof)
        bit_randomness.append(randomness)

    # Step 5: Create the public commitment to cutoff - DOB
    # Since C_DOB = g^DOB * h^r, then C_diff = g^cutoff / C_DOB = g^(cutoff - DOB) * h^(-r)
    cutoff_component = pow(params.g, cutoff_days, params.p)
    difference_commitment = (cutoff_component * mod_inverse(dob_commitment, params.p)) % params.p

    # Step 6: Combine the bit commitments using their binary weights
    weighted_commitment = 1
    for i, commitment in enumerate(bit_commitments):
        weight = 1 << i
        weighted_commitment = (weighted_commitment * pow(commitment, weight, params.p) % params.p)

    # Step 7: Calculate the combined randomness used inside the weighted bit commitments
    weighted_randomness = 0
    for i, randomness in enumerate(bit_randomness):
        weight = 1 << i
        weighted_randomness = (weighted_randomness + weight * randomness) % params.q

    # Step 8: Compare the weighted bit commitment with the DOB difference commitment
    # Their hidden values cancel, leaving only h raised to a secret randomness value
    ratio = (weighted_commitment * mod_inverse(difference_commitment, params.p)) % params.p
    link_secret = (weighted_randomness + dob_randomness) % params.q

    # Step 9: Prove knowledge of the randomness connected the two commitments
    k = random_scalar(params.q)
    t = pow(params.h, k, params.p)

    # Step 10: Create the session-bound Fiat-Shamir challenge
    challenge_values = [params.p, params.q, params.g, params.h, dob_commitment, cutoff_days, range_bits,
                        *bit_commitments, ratio, t, n_V, sid]
    challenge = create_challenge(challenge_values, params.q, domain="AGE_RANGE_LINK_PROOF")

    # Step 11: Generate the Schnorr-style response
    z = (k + challenge * link_secret) % params.q
    link_proof = RangeLinkProof(t=t, z=z)

    return RangeProof(bit_commitments=bit_commitments, bit_proofs=bit_proofs, link_proof=link_proof)


def verify_range_proof(dob_commitment: int, cutoff_days: int, proof: RangeProof, n_V: int, sid: int,
                       params: GroupParameters, range_bits: int = DEFAULT_RANGE_BITS) -> bool:
    """
    Verify that the hidden DOB satisfies DOB <= cutoff without revealing the DOB
    """

    # Validate the DOB commitment before using it in a modular inverse.
    if not is_group_element(dob_commitment, params):
        return False

    # Validate the link proof's temporary commitment and response.
    if not is_group_element(proof.link_proof.t, params):
        return False

    if not is_scalar(proof.link_proof.z, params):
        return False

    # Step 1: Check the expected range size
    if (1 << range_bits) >= params.q:
        return False

    if len(proof.bit_commitments) != range_bits:
        return False

    if len(proof.bit_proofs) != range_bits:
        return False

    # Step 2: Verify that every hidden value is a valid binary bit
    for i in range(range_bits):
        valid_bit = verify_bit_proof(proof.bit_commitments[i], proof.bit_proofs[i], n_V, sid,
                                     params, proof_context=i)
        if not valid_bit:
            return False

    # Step 3: Recreate the commitment to cutoff - DOB
    cutoff_component = pow(params.g, cutoff_days, params.p)
    difference_commitment = (cutoff_component * mod_inverse(dob_commitment, params.p)) % params.p

    # Step 4: Recreate the weighted combination of all bit commitments
    weighted_commitment = 1
    for i, commitment in enumerate(proof.bit_commitments):
        weight = 1 << i
        weighted_commitment = (weighted_commitment * pow(commitment, weight, params.p) % params.p)

    # Step 5: Recreate the ratio between the two commitments
    ratio = (weighted_commitment * mod_inverse(difference_commitment, params.p)) % params.p

    # Step 6: Recreate the Fiat-Shamir challenge
    challenge_values = [params.p, params.q, params.g, params.h, dob_commitment, cutoff_days, range_bits,
                        *proof.bit_commitments, ratio, proof.link_proof.t, n_V, sid]
    challenge = create_challenge(challenge_values, params.q, domain="AGE_RANGE_LINK_PROOF")

    # Step 7: Verify the linking equation: h^z = t * ratio^challenge mod p
    left = pow(params.h, proof.link_proof.z, params.p)
    right = (proof.link_proof.t * pow(ratio, challenge, params.p)) % params.p

    return left == right


if __name__ == '__main__':
    params = generate_group_parameters(bits=512)
    issuer = Issuer()

    identity = "issuer-subject-12345"
    dob = date(2001, 9, 20)
    credential, secrets = issuer.issue_credential(identity, dob, params)

    # Example: user must be born on or before
    # November 15, 2008
    cutoff = date(2008, 11, 15)
    cutoff_days = date_to_days(cutoff)

    n_V = 111111111
    sid = 222222222

    # Generate the age range proof
    proof = generate_range_proof(credential.dob_commitment, secrets.dob_days, secrets.dob_randomness,
        cutoff_days, n_V, sid, params)

    # Verify the valid proof
    valid = verify_range_proof(credential.dob_commitment, cutoff_days, proof, n_V, sid, params)
    print("\nValid age range proof accepted:")
    print(valid)

    # Test the same proof with the wrong session
    wrong_session = verify_range_proof(credential.dob_commitment, cutoff_days, proof, n_V, sid + 1, params)
    print("\nRange proof accepted with wrong session:")
    print(wrong_session)

    # Test the same proof with a different cutoff
    wrong_cutoff = verify_range_proof(credential.dob_commitment, cutoff_days + 1, proof, n_V, sid, params)
    print("\nRange proof accepted with different cutoff:")
    print(wrong_cutoff)