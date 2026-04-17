# © 2026 Aboubacar Sidick Meite (ApollonIUGB77) — All Rights Reserved
"""
Modular Arithmetic — number theory tools used in cryptography.

Functions:
  gcd(a, b)                  — Greatest Common Divisor (Euclidean)
  extended_gcd(a, b)         — Extended Euclidean → gcd, x, y such that ax+by=gcd
  mod_inverse(a, m)          — Modular inverse of a mod m (via extended GCD)
  mod_exp(base, exp, mod)    — Fast modular exponentiation (square-and-multiply)
  crt(remainders, moduli)    — Chinese Remainder Theorem
  euler_totient(n)           — φ(n) — count of coprimes < n
  is_primitive_root(g, p)    — Check if g is a primitive root mod prime p
  find_primitive_root(p)     — Find smallest primitive root mod prime p
  discrete_log(g, h, p)      — Baby-step Giant-step discrete log: g^x ≡ h (mod p)
"""

from __future__ import annotations
import math


# ── 1. GCD ────────────────────────────────────────────────────────────────────

def gcd(a: int, b: int) -> int:
    """
    Greatest Common Divisor via Euclidean algorithm.
    Time: O(log min(a,b))

    >>> gcd(48, 18)
    6
    >>> gcd(0, 5)
    5
    """
    while b:
        a, b = b, a % b
    return abs(a)


# ── 2. Extended GCD ───────────────────────────────────────────────────────────

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Extended Euclidean Algorithm.
    Returns (gcd, x, y) such that a*x + b*y = gcd(a, b).
    Time: O(log min(a,b))

    >>> extended_gcd(35, 15)
    (5, 1, -2)   # 35*1 + 15*(-2) = 5
    """
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


# ── 3. Modular Inverse ────────────────────────────────────────────────────────

def mod_inverse(a: int, m: int) -> int:
    """
    Compute modular inverse of a mod m.
    Returns x such that a*x ≡ 1 (mod m).
    Raises ValueError if gcd(a, m) ≠ 1 (no inverse exists).
    Time: O(log m)

    >>> mod_inverse(3, 7)
    5    # because 3*5 = 15 ≡ 1 (mod 7)
    >>> mod_inverse(31, 17860608)  # RSA-style
    """
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist: gcd({a}, {m}) = {g}")
    return x % m


# ── 4. Fast Modular Exponentiation ────────────────────────────────────────────

def mod_exp(base: int, exp: int, mod: int) -> int:
    """
    Compute base^exp mod m using square-and-multiply.
    Time: O(log exp) multiplications.
    Python's built-in pow(b, e, m) uses the same algorithm but is implemented in C —
    this version is for educational clarity.

    >>> mod_exp(2, 10, 1000)
    24   # 1024 mod 1000
    """
    if mod == 1:
        return 0
    result = 1
    base   = base % mod
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        exp  //= 2
        base  = (base * base) % mod
    return result


# ── 5. Chinese Remainder Theorem ──────────────────────────────────────────────

def crt(remainders: list[int], moduli: list[int]) -> int:
    """
    Chinese Remainder Theorem.
    Finds x such that x ≡ r_i (mod m_i) for all i.
    Requires pairwise coprime moduli.
    Time: O(n log M) where M = product of moduli.

    >>> crt([2, 3, 2], [3, 5, 7])
    23   # x ≡ 2 (mod 3), x ≡ 3 (mod 5), x ≡ 2 (mod 7)
    """
    if len(remainders) != len(moduli):
        raise ValueError("remainders and moduli must have the same length")

    M = 1
    for m in moduli:
        M *= m

    result = 0
    for r, m in zip(remainders, moduli):
        Mi  = M // m
        inv = mod_inverse(Mi, m)
        result = (result + r * Mi * inv) % M

    return result


# ── 6. Euler Totient ──────────────────────────────────────────────────────────

def euler_totient(n: int) -> int:
    """
    Euler's totient function φ(n) — count of integers in [1,n] coprime to n.
    Uses prime factorization: φ(n) = n * Π(1 - 1/p) for prime p | n.
    Time: O(√n)

    φ(p)   = p-1          for prime p
    φ(p*q) = (p-1)*(q-1)  for distinct primes p, q  ← used in RSA

    >>> euler_totient(12)
    4   # {1, 5, 7, 11}
    >>> euler_totient(7)
    6
    """
    result = n
    temp   = n
    p = 2
    while p * p <= temp:
        if temp % p == 0:
            while temp % p == 0:
                temp //= p
            result -= result // p
        p += 1
    if temp > 1:
        result -= result // temp
    return result


# ── 7. Primitive Root ─────────────────────────────────────────────────────────

def is_primitive_root(g: int, p: int) -> bool:
    """
    Check if g is a primitive root modulo prime p.
    g is a primitive root if the multiplicative order of g mod p equals p-1.
    Equivalently: g^((p-1)/q) ≢ 1 (mod p) for all prime factors q of (p-1).
    """
    if gcd(g, p) != 1:
        return False
    phi = p - 1
    # Factor phi
    factors = set()
    temp = phi
    d = 2
    while d * d <= temp:
        while temp % d == 0:
            factors.add(d)
            temp //= d
        d += 1
    if temp > 1:
        factors.add(temp)

    for q in factors:
        if pow(g, phi // q, p) == 1:
            return False
    return True


def find_primitive_root(p: int) -> int:
    """Return the smallest primitive root modulo prime p."""
    for g in range(2, p):
        if is_primitive_root(g, p):
            return g
    raise ValueError(f"No primitive root found for {p}")


# ── 8. Discrete Logarithm (Baby-step Giant-step) ──────────────────────────────

def discrete_log(g: int, h: int, p: int) -> int:
    """
    Baby-step Giant-step algorithm.
    Finds x such that g^x ≡ h (mod p).
    Time: O(√p) | Space: O(√p)

    Returns -1 if no solution found.

    >>> discrete_log(2, 22, 29)
    # 2^x ≡ 22 (mod 29)
    """
    m = math.isqrt(p) + 1

    # Baby steps: compute g^j mod p for j = 0..m-1
    table: dict[int, int] = {}
    gj = 1
    for j in range(m):
        table[gj] = j
        gj = (gj * g) % p

    # Giant steps: g^(-m)
    g_inv_m = pow(g, p - 1 - m, p)   # g^(-m) mod p using Fermat's little theorem

    gamma = h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = (gamma * g_inv_m) % p

    return -1   # no solution


# ── CLI demo ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  MODULAR ARITHMETIC DEMO")
    print("  © 2026 Aboubacar Sidick Meite (ApollonIUGB77)")
    print("=" * 60)

    print(f"\n  gcd(48, 18)             = {gcd(48, 18)}")
    g, x, y = extended_gcd(35, 15)
    print(f"  extended_gcd(35, 15)    = gcd={g}, x={x}, y={y}")
    print(f"  mod_inverse(3, 7)       = {mod_inverse(3, 7)}")
    print(f"  mod_exp(2, 10, 1000)    = {mod_exp(2, 10, 1000)}")
    print(f"  crt([2,3,2], [3,5,7])   = {crt([2,3,2],[3,5,7])}")
    print(f"  euler_totient(12)       = {euler_totient(12)}")

    p = 23
    g_root = find_primitive_root(p)
    print(f"\n  Primitive root of {p}     = {g_root}")

    x_dlog = discrete_log(g_root, 5, p)
    print(f"  discrete_log({g_root}, 5, {p}) = {x_dlog}  "
          f"(verify: {g_root}^{x_dlog} mod {p} = {pow(g_root, x_dlog, p)})")
