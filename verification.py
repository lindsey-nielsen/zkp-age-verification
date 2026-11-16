from dataclasses import dataclass
from datetime import date

from age_policy import calculate_age_cutoff
from age_proof import AgeProof, generate_age_proof, verify_age_proof
from device_participation import Device, DeviceParticipationProof, verify_device_participation
from issuer import Issuer, date_to_days
from presence_attester import PresenceAttestation, PresenceAttester, verify_presence_attestation
from zkp.group import GroupParameters, generate_group_parameters
from zkp.region_equality import RegionEqualityProof, generate_region_equality_proof, verify_region_equality_proof


@dataclass
class VerificationProof:
    """
    Complete proof package for age and presence verification.
    """
    age_proof: AgeProof
    browser_attestation: PresenceAttestation
    device_attestation: PresenceAttestation
    region_proof: RegionEqualityProof
    device_proof: DeviceParticipationProof


def verify_complete_proof(proof: VerificationProof, issuer_public_key, attester_public_key,
                          cutoff_days: int, n_V: int, sid: int, params: GroupParameters) -> bool:
    """
    Verify the complete age, credential, presence, and device proof.
    """

    # Step 1: Verify the age credential and hidden DOB range
    if not verify_age_proof(proof.age_proof, issuer_public_key, cutoff_days, n_V, sid, params):
        return False

    # Step 2: Verify both Presence Attester signatures
    if not verify_presence_attestation(proof.browser_attestation, attester_public_key):
        return False

    if not verify_presence_attestation(proof.device_attestation, attester_public_key):
        return False

    # Step 3: Confirm both attestations belong to this session
    if proof.browser_attestation.n_V != n_V or proof.browser_attestation.sid != sid:
        return False

    if proof.device_attestation.n_V != n_V or proof.device_attestation.sid != sid:
        return False

    # Step 4: Confirm the correct attestation roles
    if proof.browser_attestation.role != "browser":
        return False

    if proof.device_attestation.role != "device":
        return False

    # Step 5: Get the device key bound to the issuer-signed credential
    credential_device_key = proof.age_proof.credential_proof.credential.device_public_key

    # The credential, device attestation, and participation proof must all use the same key
    if proof.device_attestation.device_public_key != credential_device_key:
        return False

    if proof.device_proof.device_public_key != credential_device_key:
        return False

    # Step 6: Verify that browser and device are in the same hidden region
    if not verify_region_equality_proof(
        proof.browser_attestation.region_commitment,
        proof.device_attestation.region_commitment,
        proof.region_proof,
        n_V,
        sid,
        params
    ):
        return False

    # Step 7: Verify active participation by the credential-bound device
    if not verify_device_participation(
        proof.device_proof,
        proof.device_attestation.region_commitment,
        n_V,
        sid
    ):
        return False

    return True


if __name__ == "__main__":
    params = generate_group_parameters(bits=512)

    issuer = Issuer()
    attester = PresenceAttester()
    device = Device()

    identity = "issuer-subject-12345"
    dob = date(2001, 9, 20)
    region = "region-boise-01"

    n_V = 111111111
    sid = 222222222

    # Step 1: Issue the device-bound age credential
    device_public_key = device.public_key_bytes()
    credential, secrets = issuer.issue_credential(identity, dob, device_public_key, params)

    # Step 2: Calculate today's age cutoff
    cutoff = calculate_age_cutoff(18)
    cutoff_days = date_to_days(cutoff)

    # Step 3: Generate the age proof
    age_proof = generate_age_proof(credential, secrets, cutoff_days, n_V, sid, params)

    # Step 4: Generate browser and device presence attestations
    browser_attestation, browser_secrets = attester.issue_attestation(region, "browser", n_V, sid, params)

    device_attestation, device_secrets = attester.issue_attestation(
        region, "device", n_V, sid, params, device_public_key=device_public_key
    )

    # Step 5: Prove both attestations contain the same hidden region
    region_proof = generate_region_equality_proof(
        browser_attestation.region_commitment, browser_secrets,
        device_attestation.region_commitment, device_secrets,
        n_V, sid, params
    )

    # Step 6: Prove active participation by the device
    device_proof = device.generate_participation_proof(
        device_attestation.region_commitment,
        n_V,
        sid
    )

    # Step 7: Combine everything
    proof = VerificationProof(
        age_proof=age_proof,
        browser_attestation=browser_attestation,
        device_attestation=device_attestation,
        region_proof=region_proof,
        device_proof=device_proof
    )

    valid = verify_complete_proof(
        proof,
        issuer.public_key,
        attester.public_key,
        cutoff_days,
        n_V,
        sid,
        params
    )

    print("\nComplete verification accepted:")
    print(valid)

    wrong_session = verify_complete_proof(
        proof,
        issuer.public_key,
        attester.public_key,
        cutoff_days,
        n_V,
        sid + 1,
        params
    )

    print("\nComplete verification accepted with wrong session:")
    print(wrong_session)