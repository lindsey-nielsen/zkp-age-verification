# Privacy-Preserving Age Verification

**Boise State University · CS 567 Applied Cryptography**

Can a website verify that someone is at least 18 without learning their identity or date of birth? This project, created for the CS 567 Applied Cryptography course at Boise State University, explores that question through a Python implementation of a zero-knowledge age-verification protocol.

The user proves that an issuer-signed birth date satisfies the website’s age cutoff. The website also checks that the credential-bound device participated in the session and that the browser and device have attestations for the same hidden region.

[Run the demo](#run-the-demo) · [Protocol overview](#protocol-overview) · [Project layout](#project-layout) · [Tests](#tests) · [Security scope](#security-scope)

## Research paper

**Design and Implementation of a Custom Zero-Knowledge Proof Protocol for Privacy-Preserving Age Verification**

Lindsey Nielsen and Jyh-haw Yeh  
Boise State University · Fall 2026

The accompanying research paper describes the proposed system architecture, mathematical foundations, implementation, and evaluation of the protocol. It also examines the tradeoffs between privacy, usability, and security, including the challenges of credential lending, relay resistance, and cross-site unlinkability.

[Read the full research paper (PDF)](docs/.Design_and_Implementation_of_a_Custom_Zero_Knowledge_Proof_Protocol_for_Privacy_Preserving_Age_Verification.pdf)

## Run the demo

From the repository root, run these commands in Windows PowerShell:

```powershell
py -m pip install -r requirements.txt
py demo.py
```

The demo uses a fictional identity, birth date, and region. It generates a proof and submits it three times:

| Submission | Expected result | What it demonstrates |
| --- | :---: | --- |
| Submit the proof to a different issued session | `False` | The proof is bound to the original verifier challenge. |
| Submit the proof to its original session | `True` | The credential, age proof, presence evidence, and device signature pass verification. |
| Submit the same proof to the original session again | `False` | The verifier has already consumed that challenge. |

## Protocol overview

1. **Credential issuance.** The issuer signs commitments to the user’s identity and date of birth together with the device’s public key. A commitment hides a value while allowing the user to prove facts about it later.
2. **Session creation.** The website chooses an age cutoff and issues a fresh nonce and session identifier. These values bind the presentation to this verification attempt.
3. **Age proof.** The user proves knowledge of the values and randomness behind both signed commitments. A 16-bit range proof shows that the cutoff minus the hidden birth date falls between 0 and 65,535 days. A difference of zero means someone who turns 18 on the verification date qualifies.
4. **Presence and device participation.** The presence attester signs separate region commitments for the browser and device. The user proves that both commitments hide the same region. The device signs its participation in the session.
5. **Verification.** The website consumes the challenge and checks the complete presentation against the age cutoff stored for that session.

<details>
<summary><strong>Explore the math behind credential possession</strong></summary>

The user proves knowledge of the openings of two issuer-signed commitments:
one for identity and one for birth date. A separate range proof establishes
age eligibility.

### 1. What the issuer commits to

![Issuer, user, and website roles, public group parameters, and the private values used to create the identity and birth-date commitments.](docs/diagrams/Mathematical-Foundation.png)

### 2. How the website verifies the proof

![Steps for creating a Schnorr-style proof of a commitment opening and the equation the website checks to verify it.](docs/diagrams/Mathematical-Foundation-(2).png)

See the implementation in [`zkp/pedersen.py`](zkp/pedersen.py) and
[`zkp/schnorr.py`](zkp/schnorr.py).

</details>

## Project layout

```text
zkp-age-verification/
├── age_verification/          # Credential issuance and verification protocol
│   ├── age_policy.py          # Calculate the birth-date cutoff
│   ├── age_proof.py           # Combine credential possession and age-range proofs
│   ├── credential_proof.py    # Prove knowledge of the signed commitment openings
│   ├── device_participation.py # Sign and verify device participation
│   ├── identity.py            # Encode and commit to an identity
│   ├── issuer.py              # Issue and verify signed credentials
│   ├── presence_attester.py   # Issue and verify signed region attestations
│   └── verification.py        # Manage one-time sessions and verify presentations
├── tests/
│   └── test_foundation.py     # Tests for the underlying proof verifiers
├── zkp/                       # Cryptographic primitives and proof constructions
│   ├── fiat_shamir.py         # Derive challenges from proof transcripts
│   ├── group.py               # Generate group parameters and validate elements
│   ├── or_proof.py            # Prove a committed bit is either 0 or 1
│   ├── pedersen.py            # Create commitments and verify openings
│   ├── range_proof.py         # Prove the hidden age difference is in range
│   ├── region_equality.py     # Prove two commitments hide the same region
│   └── schnorr.py             # Prove knowledge of a commitment opening
├── .gitignore
├── demo.py                    # Run the end-to-end example
├── README.md
└── requirements.txt
```

## Tests

```powershell
py -m unittest discover -s tests -v
```

The tests cover valid Schnorr and bit proofs, membership in the expected group, scalar response bounds, and malformed inputs to the range-link and region-equality verifiers.

## Security scope

| Property | What the prototype demonstrates |
| --- | --- |
| **Identity and birth-date privacy** | The website verifies the age condition while the underlying identity and birth date remain hidden in commitments. |
| **Cross-site linkability** | Repeated presentations expose the same credential commitments and device public key. Websites can use these values to link presentations. |
| **Replay rejection** | The verifier consumes each issued challenge once. The demo keeps pending sessions in memory. |
| **Device binding** | A copied credential alone is insufficient. The website also requires a signature from the bound device key. A cooperating holder can still participate remotely. |
| **Presence and relay resistance** | The equality proof checks that the two attested regions match. The demo supplies the region as an input, so physical proximity and resistance to live relay remain open problems. |

The prototype uses a 512-bit finite-field group for classroom experimentation. The current date encoding supports birth dates on or after January 1, 1970. Credential revocation and hardware-backed key storage are outside the implementation scope.
