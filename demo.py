from datetime import date

from age_verification.age_policy import calculate_age_cutoff
from age_verification.age_proof import generate_age_proof
from age_verification.device_participation import Device
from age_verification.issuer import Issuer, date_to_days
from age_verification.presence_attester import PresenceAttester
from age_verification.verification import VerificationSessions, VerificationProof
from zkp.group import generate_group_parameters
from zkp.region_equality import generate_region_equality_proof

if __name__ == "__main__":
    params = generate_group_parameters(bits=512)

    issuer = Issuer()
    attester = PresenceAttester()
    device = Device()

    # Fictional subject details supplied to the issuer for this demo
    identity = "issuer-subject-12345"
    dob = date(2002, 3, 20)

    # Simulate the browser and device being observed in the same region
    region = "region-boise-01"

    # Step 1: Issue the device-bound age credential
    device_public_key = device.public_key_bytes()
    credential, secrets = issuer.issue_credential(identity, dob, device_public_key, params)

    # Step 2: Calculate today's age cutoff and create random nonce and session id
    cutoff = calculate_age_cutoff(18)
    cutoff_days = date_to_days(cutoff)

    sessions = VerificationSessions(issuer.public_key, attester.public_key, params)
    n_V, sid = sessions.issue(cutoff_days)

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

    # Check whether this proof works in a different session.
    other_nonce, other_sid = sessions.issue(cutoff_days)
    wrong_session = sessions.verify(proof, other_nonce, other_sid)
    print("Different session accepted:", wrong_session)

    # Submit the proof to the session it was created for.
    valid = sessions.verify(proof, n_V, sid)
    print("Original proof accepted:", valid)

    # Submit the exact same proof to that session a second time.
    replay = sessions.verify(proof, n_V, sid)
    print("Repeated proof accepted:", replay)