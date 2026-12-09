import secrets
from dataclasses import dataclass

@dataclass
class GroupParameters:
    """
    Public parameters for the finite group used by the ZKP.
    p = large prime modulus
    q = prime order of the subgroup
    g = first subgroup generator
    h = second subgroup generator
    """
    p: int
    q: int
    g: int
    h: int


def is_group_element(value: int, params: GroupParameters) -> bool:
    """Check whether value belongs to the subgroup used for commitments."""
    return (
        type(value) is int
        and 0 < value < params.p
        and pow(value, params.q, params.p) == 1
    )


def is_scalar(value: int, params: GroupParameters) -> bool:
    """Check whether value is an integer in the range 0 through q - 1."""
    return type(value) is int and 0 <= value < params.q


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """
    Test whether n is probably prime using the Miller-Rabin primality test.
    - A composite number should be rejected
    - A number that passes many rounds is extremely likely to be prime
    :param n: number to be tested
    :param rounds: number of rounds
    :return: True if n is probably prime, False otherwise
    """
    if n < 2:
        return False

    # Quickly handle small primes and eliminate obvious composites
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]

    for prime in small_primes:
        if n == prime:
            return True

        if n % prime == 0:
            return False

    # Factor powers of 2 out of n - 1
    # Miller-Rabin requires n - 1 to be written as: n - 1 = 2^s * d, where d is odd
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    # Perform several independent Miller-Rabin tests
    for _ in range(rounds):

        # Choose a random test base: 2 <= a <= n - 2
        a = secrets.randbelow(n - 3) + 2

        # Calculate x = a^d mod n where n - 1 = 2^s * d
        x = pow(a, d, n)

        # Check if x is 1 or -1 mod n, as this round does not show that n is composite
        if x == 1 or x == n - 1:
            continue

        # Repeatedly square x
        for _ in range(s - 1):
            x = pow(x, 2, n)

            # If x becomes -1 mod n, this round still behaves like a prime would
            if x == n - 1:
                break

        # Only runs if the for-loop finished without hitting break
        # If x never became n - 1, then this test base has proven that n is composite
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    """
    Generate a probable prime containing the requested number of bits.
    :param bits: number of bits
    :return: probable prime number
    """

    if bits < 3:
        raise ValueError("Prime size must be at least 3 bits")

    while True:
        candidate = secrets.randbits(bits)

        # Force the highest bit to 1 so the number actually has the requested bit length
        candidate |= 1 << (bits - 1)

        # Force the lowest bit to 1 so the candidate is odd
        candidate |= 1

        if is_probable_prime(candidate):
            return candidate


def generate_safe_prime(bits: int) -> tuple[int, int]:
    """
    Generate a safe prime p where: p = 2q + 1 and both p and q are prime
    q will become the order of the subgroup used by the ZKP
    :param bits: number of bits
    :return: safe prime number
    """

    if bits < 4:
        raise ValueError("Prime size must be at least 4 bits")

    while True:
        # q is one bit smaller than p
        q = generate_prime(bits - 1)

        p = (2 * q) + 1

        if is_probable_prime(p):
            return p, q

def generate_subgroup_generator(p: int, q: int) -> int:
    """
    Generate a random non-cred_identity element of the subgroup of order q.
    Because p = 2q + 1 is a safe prime, squaring a random element places it
    in the quadratic-residue subgroup of order 1.
    :param p: safe prime
    :param q: order of the subgroup
    :return: random element of the subgroup of order q
    """

    while True:
        x = secrets.randbelow(p - 3) + 2
        generator = pow(x, 2, p)
        if generator != 1:
            return generator


def generate_group_parameters(bits: int = 512) -> GroupParameters:
    """
    Generate all public parameters needed by the custom ZKP.
    :param bits: number of bits
    :returns:
        - p = safe prime
        - q = prime subgroup order
        - g = subgroup generator
        - h = independent subgroup generator
    """

    print(f"Generating a {bits}-bit safe prime...")
    p, q = generate_safe_prime(bits)
    print("Safe prime generated.")
    g = generate_subgroup_generator(p, q)

    # Generate h independently of g.
    # For Pedersen commitments, nobody should know x such that: h = g^x mod p.
    # Choosing h independently avoids intentionally creating such a known relationship.
    while True:
        h = generate_subgroup_generator(p, q)
        if h != g:
            break

    return GroupParameters(p=p, q=q, g=g, h=h)


def random_scalar(q: int) -> int:
    """
    Generate a random scalar: 1 <= x < q.
    Scalars will later be used for secret values and randomness
    in Pedersen commitments and Schnorr proofs.
    :param q: prime subgroup order
    :return: random scalar
    """
    return secrets.randbelow(q - 1) + 1


def mod_inverse(value: int, modulus: int) -> int:
    """
    Compute the modular multiplicative inverse: value^(-1) mod modulus
    This will later allow division of group elements without using ordinary division.
    :param value
    :param modulus
    :return: modular multiplicative inverse
    """
    return pow(value, -1, modulus)


if __name__ == "__main__":
    parameters = generate_group_parameters(bits=512)

    print("\nGroup Parameters")
    print("--------------------")

    print("\np:")
    print(parameters.p)

    print("\nq:")
    print(parameters.q)

    print("\ng:")
    print(parameters.g)

    print("\nh:")
    print(parameters.h)

    print("\nChecks")
    print("------")

    print("p is prime:", is_probable_prime(parameters.p))
    print("q is prime:", is_probable_prime(parameters.q))

    print(
        "p = 2q + 1:",
        parameters.p == (2 * parameters.q) + 1
    )

    print(
        "g is in subgroup:",
        pow(parameters.g, parameters.q, parameters.p) == 1
    )

    print(
        "h is in subgroup:",
        pow(parameters.h, parameters.q, parameters.p) == 1
    )