import unittest
from dataclasses import replace

from zkp.group import GroupParameters
from zkp.pedersen import create_commitment
from zkp.schnorr import generate_commitment_proof, verify_commitment_proof
from zkp.or_proof import generate_bit_proof, verify_bit_proof
from zkp.range_proof import generate_range_proof, verify_range_proof
from age_verification.presence_attester import PresenceSecrets
from zkp.region_equality import generate_region_equality_proof, verify_region_equality_proof


class TestSchnorrVerification(unittest.TestCase):
    def setUp(self):
        # Small group for fast tests. Both generators have order 11 modulo 23.
        self.params = GroupParameters(p=23, q=11, g=2, h=4)
        self.nonce = 101
        self.sid = 202

        message = 3
        self.commitment, randomness = create_commitment(message, self.params)
        self.proof = generate_commitment_proof(
            self.commitment, message, randomness, self.nonce, self.sid, self.params
        )

    def verify(self, commitment, proof):
        return verify_commitment_proof(
            commitment, proof, self.nonce, self.sid, self.params
        )

    def test_valid_proof_is_accepted(self):
        self.assertTrue(self.verify(self.commitment, self.proof))

    def test_zero_commitment_is_rejected(self):
        self.assertFalse(self.verify(0, self.proof))

    def test_t_outside_subgroup_is_rejected(self):
        # 22 is in the integer range, but 22^11 mod 23 is 22, not 1.
        changed_proof = replace(self.proof, T=22)
        self.assertFalse(self.verify(self.commitment, changed_proof))

    def test_noncanonical_response_is_rejected(self):
        # Adding q preserves the group equation but puts z_m outside [0, q).
        changed_proof = replace(self.proof, z_m=self.proof.z_m + self.params.q)
        self.assertFalse(self.verify(self.commitment, changed_proof))


class TestBitProofVerification(unittest.TestCase):
    def setUp(self):
        self.params = GroupParameters(p=23, q=11, g=2, h=4)
        self.nonce = 101
        self.sid = 202

    def make_proof(self, bit):
        commitment, randomness = create_commitment(bit, self.params)
        proof = generate_bit_proof(
            commitment, bit, randomness, self.nonce, self.sid, self.params
        )
        return commitment, proof

    def verify(self, commitment, proof):
        return verify_bit_proof(
            commitment, proof, self.nonce, self.sid, self.params
        )

    def test_both_bit_values_are_accepted(self):
        for bit in (0, 1):
            with self.subTest(bit=bit):
                commitment, proof = self.make_proof(bit)
                self.assertTrue(self.verify(commitment, proof))

    def test_temporary_commitment_outside_subgroup_is_rejected(self):
        commitment, proof = self.make_proof(0)
        # 22 is outside the order-11 subgroup modulo 23.
        self.assertFalse(self.verify(commitment, replace(proof, t0=22)))

    def test_out_of_range_response_is_rejected(self):
        commitment, proof = self.make_proof(1)
        # Adding q preserves the equation but puts the response outside its range.
        changed_proof = replace(proof, z1=proof.z1 + self.params.q)
        self.assertFalse(self.verify(commitment, changed_proof))


class TestRangeProofVerification(unittest.TestCase):
    def test_link_response_must_be_in_range(self):
        params = GroupParameters(p=23, q=11, g=2, h=4)
        dob_days = 3
        cutoff_days = 5
        nonce = 101
        sid = 202

        # Three bits can represent the difference of 2, and 2^3 < q.
        commitment, randomness = create_commitment(dob_days, params)
        proof = generate_range_proof(
            commitment, dob_days, randomness, cutoff_days,
            nonce, sid, params, range_bits=3
        )

        def verify(candidate):
            return verify_range_proof(
                commitment, cutoff_days, candidate,
                nonce, sid, params, range_bits=3
            )

        self.assertTrue(verify(proof))

        # Change only the link response. All three bit proofs stay valid.
        changed_link = replace(proof.link_proof, z=proof.link_proof.z + params.q)
        self.assertFalse(verify(replace(proof, link_proof=changed_link)))


class TestRegionEqualityVerification(unittest.TestCase):
    def test_zero_device_commitment_is_rejected(self):
        params = GroupParameters(p=23, q=11, g=2, h=4)
        region = 3
        nonce = 101
        sid = 202

        # The browser and device independently commit to the same region.
        browser, browser_r = create_commitment(region, params)
        device, device_r = create_commitment(region, params)

        proof = generate_region_equality_proof(
            browser, PresenceSecrets(region_scalar=region, region_randomness=browser_r),
            device, PresenceSecrets(region_scalar=region, region_randomness=device_r),
            nonce, sid, params
        )

        # First confirm the original proof passes.
        self.assertTrue(
            verify_region_equality_proof(browser, device, proof, nonce, sid, params)
        )

        # Zero has no modular inverse. The verifier should reject it cleanly.
        self.assertFalse(
            verify_region_equality_proof(browser, 0, proof, nonce, sid, params)
        )