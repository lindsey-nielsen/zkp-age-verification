from datetime import date
import uuid

from crypto_utils import generate_verifier_nonce, to_base64

#BN256 scalar field used by Circom/snarkjs
CIRCOM_FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617

def calculate_cutoff(required_age=18):
    """
    Calculate the latest DOB that satisfies the age requirement.

    Example:
        Date: 2026-10-13
        Required age: 18
        Cutoff: 20081013
    """

    today = date.today()

    try:
        cutoff_date = today.replace(year=today.year - required_age)
    except ValueError:
        # handles feb 29
        cutoff_date = today.replace(year=today.year - required_age, day=28)

    return int(cutoff_date.strftime("%Y%m%d"))

def create_verification_session(required_age=18):
    """
    Create a new verification session for Verifier V.

    The Verifier creates:

        n_V      = fresh 256-bit nonce
        sid      = unique session identifier
        cutoff   = DOB cutoff for the required age

    Circuit-friendly integer representations of n_V and sid
    are also created for use as public Circom inputs.
    """

    # RUNTIME SESSION VALUES ----------------------------------------------------------------

    n_V = generate_verifier_nonce()
    sid_uuid = uuid.uuid4()
    cutoff = calculate_cutoff(required_age)

    # CIRCUM REPRESENTATIONS ----------------------------------------------------------------

    n_V_circuit = (
        int.from_bytes(n_V, byteorder="big")
        % CIRCOM_FIELD_MODULUS
    )

    # a UUID is 128 bits, so it fits inside the Circom field
    sid_circuit = sid_uuid.int

    # SESSION -------------------------------------------------------------------------------

    session = {
        # Original runtime values
        "n_V": n_V,
        "sid": str(sid_uuid),

        # Public age threshold
        "cutoff": cutoff,

        # Values supplied to the Circom curcuit
        "n_V_circuit": n_V_circuit,
        "sid_circuit": sid_circuit,
    }

    return session


def display_verification_session(session: dict):
    """
    Display the public values created by the Verifier.
    """

    print("New Verification Session")
    print("------------------------")

    print("\nVerifier nonce n_V:")
    print(to_base64(session["n_V"]))

    print("\nSession identifier sid:")
    print(session["sid"])

    print("\nAge cutoff D_cutoff:")
    print(session["cutoff"])

    print("\nCircom nV:")
    print(session["n_V_circuit"])

    print("\nCircom sid:")
    print(session["sid_circuit"])


if __name__ == "__main__":
    session = create_verification_session()
    display_verification_session(session)