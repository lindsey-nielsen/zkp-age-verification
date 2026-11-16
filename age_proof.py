from dataclasses import dataclass
from datetime import date

from age_policy import calculate_age_cutoff

from credential_proof import CredentialProof, generate_credential_proof, verify_credential_proof
from issuer import AgeCredential, CredentialSecrets, Issuer, date_to_days
from zkp.group import GroupParameters,generate_group_parameters
from zkp.range_proof import RangeProof, generate_range_proof, verify_range_proof
from device_participation import Device


@dataclass
class AgeProof:
    """
    Combined proof that:
    - the credential is valid,
    - the prover knows the hidden identity and DOB,
    - the hidden DOB satisfies the age cutoff.
    """

    credential_proof: CredentialProof
    range_proof: RangeProof


def generate_age_proof(credential: AgeCredential, secrets: CredentialSecrets, cutoff_days: int,
    n_V: int, sid: int, params: GroupParameters) -> AgeProof:
    """
    Generate a complete privacy-preserving age proof.
    """

    # Step 1: Prove possession of the issuer-signed credential
    credential_proof = generate_credential_proof(credential, secrets, n_V, sid, params)

    # Step 2: Prove that the DOB inside the credential satisfies the public age cutoff
    range_proof = generate_range_proof(credential.dob_commitment, secrets.dob_days, secrets.dob_randomness,
        cutoff_days, n_V, sid, params)

    return AgeProof(credential_proof=credential_proof, range_proof=range_proof)


def verify_age_proof(proof: AgeProof, issuer_public_key, cutoff_days: int, n_V: int,
    sid: int, params: GroupParameters) -> bool:
    """
    Verify the complete age proof.
    """

    # Step 1: Verify the issuer-signed credential
    # and proofs of knowledge
    valid_credential = verify_credential_proof(proof.credential_proof, issuer_public_key, n_V, sid, params)
    if not valid_credential:
        return False

    # Step 2: Get the DOB commitment from the verified issuer-signed credential
    dob_commitment = (proof.credential_proof.credential.dob_commitment)

    # Step 3: Verify that this same DOB commitment satisfies the public cutoff
    valid_range = verify_range_proof(dob_commitment, cutoff_days, proof.range_proof, n_V, sid, params)
    if not valid_range:
        return False

    return True


if __name__ == "__main__":

    params = generate_group_parameters(bits=512)
    issuer = Issuer()

    # Example private credential information
    identity = "issuer-subject-12345"
    dob = date(2001, 9, 20)

    device = Device()
    device_public_key = device.public_key_bytes()

    credential, secrets = issuer.issue_credential(identity, dob, device_public_key, params)

    # Verifier policy
    minimum_age = 18

    cutoff = calculate_age_cutoff(minimum_age)
    cutoff_days = date_to_days(cutoff)

    # Example session values
    n_V = 111111111
    sid = 222222222

    print("\nMinimum age:")
    print(minimum_age)

    print("\nCurrent cutoff:")
    print(cutoff)

    # Generate the combined age proof
    proof = generate_age_proof(credential, secrets, cutoff_days, n_V, sid, params)

    # Verify the valid proof
    valid = verify_age_proof(proof, issuer.public_key, cutoff_days, n_V, sid, params)
    print("\nValid age proof accepted:")
    print(valid)

    # Test the proof with the wrong session
    wrong_session = verify_age_proof(proof, issuer.public_key, cutoff_days, n_V, sid + 1, params)
    print("\nAge proof accepted with wrong session:")
    print(wrong_session)

    # Test the proof with a different cutoff
    wrong_cutoff = verify_age_proof(proof, issuer.public_key, cutoff_days + 1, n_V, sid, params)
    print("\nAge proof accepted with different cutoff:")
    print(wrong_cutoff)