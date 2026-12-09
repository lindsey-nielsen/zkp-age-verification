from dataclasses import dataclass

from age_verification.presence_attester import PresenceSecrets, PresenceAttester
from zkp.fiat_shamir import create_challenge
from zkp.group import GroupParameters, generate_group_parameters, mod_inverse, random_scalar, is_group_element, is_scalar
from zkp.pedersen import commit


@dataclass
class RegionEqualityProof:
    """
    ZKP that two Pedersen commitments hide the same region.
    """
    t: int
    z: int


def generate_region_equality_proof(browser_commitment: int, browser_secrets: PresenceSecrets,
                                   device_commitment: int, device_secrets: PresenceSecrets,
                                   n_V: int, sid: int, params: GroupParameters) -> RegionEqualityProof:
    """
    Prove that the browser and device commitments contain the same hidden region.
    """

    # Step 1: Confirm the secrets match their commitments
    expected_browser = commit(browser_secrets.region_scalar, browser_secrets.region_randomness, params)
    expected_device = commit(device_secrets.region_scalar, device_secrets.region_randomness, params)

    if expected_browser != browser_commitment:
        raise ValueError("Browser secrets do not match the commitment.")

    if expected_device != device_commitment:
        raise ValueError("Device secrets do not match the commitment.")

    # Step 2: Confirm both hidden regions are equal
    if browser_secrets.region_scalar != device_secrets.region_scalar:
        raise ValueError("Browser and device regions do not match.")

    # Step 3: Divide the commitments so the shared region cancels
    ratio = (browser_commitment * mod_inverse(device_commitment, params.p)) % params.p
    randomness_difference = (browser_secrets.region_randomness - device_secrets.region_randomness) % params.q

    # Step 4: Create the Schnorr commitment
    k = random_scalar(params.q)
    t = pow(params.h, k, params.p)

    # Step 5: Create the Fiat-Shamir challenge
    challenge = create_challenge(
        [params.p, params.q, params.g, params.h, browser_commitment, device_commitment,
         ratio, t, n_V, sid],
        params.q,
        domain="REGION_EQUALITY_PROOF"
    )

    # Step 6: Generate the response
    z = (k + challenge * randomness_difference) % params.q

    return RegionEqualityProof(t=t, z=z)


def verify_region_equality_proof(browser_commitment: int, device_commitment: int,
                                 proof: RegionEqualityProof, n_V: int, sid: int,
                                 params: GroupParameters) -> bool:
    """
    Verify that both commitments contain the same hidden region.
    """

    # Validate both region commitments and the proof's temporary commitment.
    commitments = (browser_commitment, device_commitment, proof.t)
    if not all(is_group_element(value, params) for value in commitments):
        return False

    # The proof response must be an integer from 0 through q - 1.
    if not is_scalar(proof.z, params):
        return False

    # Step 1: Recreate the commitment ratio
    ratio = (browser_commitment * mod_inverse(device_commitment, params.p)) % params.p

    # Step 2: Recreate the Fiat-Shamir challenge
    challenge = create_challenge(
        [params.p, params.q, params.g, params.h, browser_commitment, device_commitment,
         ratio, proof.t, n_V, sid],
        params.q,
        domain="REGION_EQUALITY_PROOF"
    )

    # Step 3: Verify h^z = t * ratio^challenge mod p
    left = pow(params.h, proof.z, params.p)
    right = (proof.t * pow(ratio, challenge, params.p)) % params.p

    return left == right


if __name__ == "__main__":
    params = generate_group_parameters(bits=512)
    attester = PresenceAttester()

    n_V = 111111111
    sid = 222222222
    region = "region-boise-01"
    device_public_key = b"example-device-public-key"

    browser_attestation, browser_secrets = attester.issue_attestation(
        region, "browser", n_V, sid, params
    )

    device_attestation, device_secrets = attester.issue_attestation(
        region, "device", n_V, sid, params, device_public_key=device_public_key
    )

    proof = generate_region_equality_proof(
        browser_attestation.region_commitment, browser_secrets,
        device_attestation.region_commitment, device_secrets,
        n_V, sid, params
    )

    valid = verify_region_equality_proof(
        browser_attestation.region_commitment, device_attestation.region_commitment,
        proof, n_V, sid, params
    )

    print("\nSame hidden region accepted:")
    print(valid)

    wrong_session = verify_region_equality_proof(
        browser_attestation.region_commitment, device_attestation.region_commitment,
        proof, n_V, sid + 1, params
    )

    print("\nRegion proof accepted with wrong session:")
    print(wrong_session)