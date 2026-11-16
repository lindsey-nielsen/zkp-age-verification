from dataclasses import dataclass
from datetime import date

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from issuer import AgeCredential, CredentialSecrets, Issuer, verify_issuer_signature
from zkp.group import GroupParameters,generate_group_parameters
from zkp.schnorr import SchnorrProof, generate_commitment_proof, verify_commitment_proof
from device_participation import Device


@dataclass
class CredentialProof:
    """
    Proof that the prover knows the private identity and
    """
    credential: AgeCredential
    identity_proof: SchnorrProof
    dob_proof: SchnorrProof


def generate_credential_proof(credential: AgeCredential, secrets: CredentialSecrets,
                              n_V: int, sid: int, params: GroupParameters) -> CredentialProof:
    """
    Generate proofs of knowledge for both the hidden identity and hidden DOB
    """

    # Step 1: Prove knowledge of the identity commitment opening
    identity_proof = generate_commitment_proof(credential.identity_commitment, secrets.identity_scalar,
                                               secrets.identity_randomness, n_V, sid, params)

    # Step 2: Prove knowledge of the DOB commitment opening
    dob_proof = generate_commitment_proof(credential.dob_commitment, secrets.dob_days,
                                               secrets.dob_randomness, n_V, sid, params)

    # Step 3: Combine both proofs with the signed credential
    return CredentialProof(credential=credential, identity_proof=identity_proof, dob_proof=dob_proof)


def verify_credential_proof(proof: CredentialProof, issuer_public_key: Ed25519PublicKey,
    n_V: int, sid: int, params: GroupParameters) -> bool:
    """
    Verify the issuer signature and both proofs of knowledge
    """

    # Step 1: Verify issuer signature
    valid_signature = verify_issuer_signature(proof.credential, issuer_public_key)
    if not valid_signature:
        return False

    # Step 2: Verify knowledge of the identity opening
    valid_identity = verify_commitment_proof(proof.credential.identity_commitment, proof.identity_proof,
                                             n_V, sid, params)
    if not valid_identity:
        return False

    # Step 3: Verify knowledge of the DOB opening
    valid_dob = verify_commitment_proof(proof.credential.dob_commitment, proof.dob_proof,
                                             n_V, sid, params)
    if not valid_dob:
        return False

    return True


if __name__ == "__main__":

    params = generate_group_parameters(bits=512)
    issuer = Issuer()

    # Example private credential information
    identity = "issuer-subject-12345"
    dob = date(2001, 9, 20)

    # Example session values
    n_V = 987654321
    sid = 123456789

    device = Device()
    device_public_key = device.public_key_bytes()

    # Generate proofs and verify
    credential, secrets = issuer.issue_credential(identity, dob, device_public_key, params)
    proof = generate_credential_proof(credential, secrets, n_V, sid, params)
    valid = verify_credential_proof(proof, issuer.public_key, n_V, sid, params)

    print("\nValid credential proof accepted:")
    print(valid)

    # Try using the proof in a different session.
    wrong_session = verify_credential_proof(proof, issuer.public_key, n_V, sid + 1, params)

    print("\nCredential proof accepted with wrong session:")
    print(wrong_session)