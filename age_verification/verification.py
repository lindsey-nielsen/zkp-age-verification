from dataclasses import dataclass
from secrets import randbits

from age_verification.age_proof import AgeProof, verify_age_proof
from age_verification.device_participation import DeviceParticipationProof, verify_device_participation
from age_verification.presence_attester import PresenceAttestation, verify_presence_attestation
from zkp.group import GroupParameters
from zkp.region_equality import RegionEqualityProof, verify_region_equality_proof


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


class VerificationSessions:
    """Track one-time challenges for the single-process demo."""

    def __init__(self, issuer_public_key, attester_public_key, params):
        self.issuer_public_key = issuer_public_key
        self.attester_public_key = attester_public_key
        self.params = params
        self._pending = {}

    def issue(self, cutoff_days: int) -> tuple[int, int]:
        n_V = randbits(256)
        sid = randbits(128)
        self._pending[(n_V, sid)] = cutoff_days
        return n_V, sid

    def verify(self, proof: VerificationProof, n_V: int, sid: int) -> bool:
        # Removing the challenge makes each issued session valid for one attempt.
        cutoff_days = self._pending.pop((n_V, sid), None)
        if cutoff_days is None:
            return False

        return verify_complete_proof(
            proof, self.issuer_public_key, self.attester_public_key,
            cutoff_days, n_V, sid, self.params
        )