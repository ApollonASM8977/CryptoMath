# © 2026 Aboubacar Sidick Meite (ApollonIUGB77) — All Rights Reserved
"""
Prime Number Algorithms — generation and primality testing.

Functions:
  sieve_of_eratosthenes(n)    — all primes up to n, O(n log log n)
  is_prime_trial(n)           — deterministic trial division, O(√n)
  miller_rabin(n, rounds)     — probabilistic primality test, O(k log²n)
  solovay_strassen(n, rounds) — probabilistic (Euler criterion), O(k log²n)
  next_prime(n)               — next prime after n
  generate_prime(bits)        — cryptographic-strength probable prime
"""

from __future__ import annotations
import random
import math


# ── 1. Sieve of Eratosthenes ───────────────────────────────────────────────────

def sieve_of_eratosthenes(n: int) -> list[int]:
    """
    Return all prime numbers up to n (inclusive).
    Time: O(n log log n) | Space: O(n)

    >>> sieve_of_eratosthenes(30)
    [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    """
    if n < 2:
        return []
    is_p = bytearray([1]) * (n + 1)
    is_p[0] = is_p[1] = 0
    for i in range(2, int(n ** 0.5) + 1):
        if is_p[i]:
            is_p[i * i::i] = bytearray(len(is_p[i * i::i]))
    return [i for i, v in enumerate(is_p) if v]


# ── 2. Trial Division ──────────────────────────────────────────────────────────

def is_prime_trial(n: int) -> bool:
    """
    Deterministic primality test via trial division.
    Time: O(√n) | Only practical for n < ~10^12.

    >>> is_prime_trial(104729)
    True
    >>> is_prime_trial(104730)
    False
    """
    if n < 2:   return False
    if n == 2:  return True
    if n % 2 == 0: return False
    if n < 9:   return True
    if n % 3 == 0: return False
    r = int(n ** 0.5)
    f = 5
    while f <= r:
        if n % f == 0 or n % (f + 2) == 0:
            return False
        f += 6
    return True


# ── 3. Miller-Rabin ───────────────────────────────────────────────────────────

def miller_rabin(n: int, rounds: int = 20) -> bool:
    """
    Probabilistic primality test (Miller-Rabin).
    False positive probability: at most 4^(-rounds).
    With rounds=20, error < 10^(-12).
    Time: O(rounds · log²n)

    Algorithm:
      Write n-1 as 2^r · d (d odd).
      For each witness a:
        Compute x = a^d mod n.
        If x==1 or x==n-1 → probably prime, try next witness.
        Square x up to r-1 times; if x==n-1 at any point → probably prime.
        Otherwise → composite.

    >>> miller_rabin(2**61 - 1)   # Mersenne prime
    True
    >>> miller_rabin(561)          # Carmichael number (fools Fermat, not M-R)
    False
    """
    if n < 2:  return False
    if n == 2 or n == 3: return True
    if n % 2 == 0: return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False   # composite
    return True            # probably prime


# ── 4. Solovay-Strassen ───────────────────────────────────────────────────────

def _jacobi(a: int, n: int) -> int:
    """Compute Jacobi symbol (a/n)."""
    assert n > 0 and n % 2 == 1
    result = 1
    a = a % n
    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n
    return result if n == 1 else 0


def solovay_strassen(n: int, rounds: int = 20) -> bool:
    """
    Probabilistic primality test (Solovay-Strassen, 1977).
    Based on the Euler criterion: for prime p, a^((p-1)/2) ≡ (a/p) mod p.
    False positive probability: at most 2^(-rounds).
    Time: O(rounds · log²n)

    >>> solovay_strassen(982451653)   # prime
    True
    >>> solovay_strassen(1000000007)  # prime
    True
    """
    if n < 2:  return False
    if n == 2: return True
    if n % 2 == 0: return False

    for _ in range(rounds):
        a = random.randrange(2, n)
        j = _jacobi(a, n) % n
        if j == 0:
            return False
        if pow(a, (n - 1) // 2, n) != j:
            return False
    return True


# ── 5. Next Prime ─────────────────────────────────────────────────────────────

def next_prime(n: int) -> int:
    """Return the smallest prime strictly greater than n."""
    candidate = n + 1 if n % 2 == 0 else n + 2
    if candidate <= 2:
        return 2
    if candidate % 2 == 0:
        candidate += 1
    while not miller_rabin(candidate):
        candidate += 2
    return candidate


# ── 6. Cryptographic prime generation ─────────────────────────────────────────

def generate_prime(bits: int = 512) -> int:
    """
    Generate a random probable prime of the given bit length.
    Uses rejection sampling + Miller-Rabin (20 rounds).
    Suitable for RSA key generation.

    >>> p = generate_prime(512)
    >>> miller_rabin(p)
    True
    >>> p.bit_length() == 512
    True
    """
    if bits < 2:
        raise ValueError("bits must be >= 2")
    while True:
        # Random odd number with MSB and LSB set
        candidate = random.getrandbits(bits)
        candidate |= (1 << (bits - 1))   # set MSB
        candidate |= 1                    # set LSB (odd)
        if miller_rabin(candidate, rounds=20):
            return candidate


# ── CLI demo ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  PRIME ALGORITHMS DEMO")
    print("  © 2026 Aboubacar Sidick Meite (ApollonIUGB77)")
    print("=" * 60)

    print("\n[Sieve] Primes up to 100:")
    print(" ", sieve_of_eratosthenes(100))

    tests = [2, 17, 100, 104729, 561, 2**31 - 1]
    print("\n[Primality tests]")
    print(f"  {'n':<20} {'Trial':>8} {'Miller-Rabin':>14} {'Solovay-Str':>13}")
    print("  " + "-" * 57)
    for t in tests:
        td = is_prime_trial(t) if t < 10**12 else "skip"
        mr = miller_rabin(t)
        ss = solovay_strassen(t)
        print(f"  {t:<20} {str(td):>8} {str(mr):>14} {str(ss):>13}")

    print("\n[Next prime after 1000]:", next_prime(1000))

    print("\n[Generating 64-bit cryptographic prime]...")
    p = generate_prime(64)
    print(f"  {p}  ({p.bit_length()} bits, prime={miller_rabin(p)})")
