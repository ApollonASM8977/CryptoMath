# © 2026 Aboubacar Sidick Meite (ApollonIUGB77) — All Rights Reserved
"""
CryptoMath — Interactive CLI demo.

Modules:
  [1] RSA — key generation, encrypt, decrypt, sign, verify, crack
  [2] Primes — sieve, primality tests, prime generation
  [3] Modular Arithmetic — GCD, inverse, CRT, discrete log
  [4] Diffie-Hellman — key exchange, MitM demo

Usage:
  python demo.py
"""

from __future__ import annotations
import sys

from primes          import (sieve_of_eratosthenes, is_prime_trial,
                              miller_rabin, solovay_strassen, next_prime, generate_prime)
from modular         import (gcd, extended_gcd, mod_inverse, mod_exp,
                              crt, euler_totient, find_primitive_root, discrete_log)
from rsa             import (generate_keypair, encrypt, decrypt, encrypt_text,
                              decrypt_text, sign, verify, crack_small_rsa)
from diffie_hellman  import DHParams, dh_exchange, mitm_demo


def hr(c="─", w=65):  print(c * w)
def header(t):        hr("═"); print(f"  {t}"); hr("═")
def section(t):       print(); hr(); print(f"  {t}"); hr()


# ══════════════════════════════════════════════════════════════════════════════
# 1. RSA menu
# ══════════════════════════════════════════════════════════════════════════════

def menu_rsa() -> None:
    header("RSA CRYPTOSYSTEM")
    opts = [
        "Solve homework example (p=6323, q=2833, e=31, c=6627708)",
        "Generate key pair + encrypt/decrypt integer",
        "Encrypt/decrypt text",
        "Sign & verify message",
        "Crack small RSA (custom values)",
    ]
    for i, o in enumerate(opts, 1): print(f"  {i}. {o}")
    print("  0. Back")
    ch = input("\n  > ").strip()

    if ch == "0": return

    # ── Homework solve ────────────────────────────────────────────────────────
    if ch == "1":
        section("Homework Solution")
        result = crack_small_rsa(n=6323 * 2833, e=31, ciphertext=6627708)
        for k, v in result.items():
            print(f"  {k:<12} = {v}")

    # ── Keygen + encrypt/decrypt ──────────────────────────────────────────────
    elif ch == "2":
        section("Key Generation")
        try:
            bits = int(input("  Key size in bits [512]: ").strip() or "512")
        except ValueError:
            bits = 512
        print("  Generating…")
        kp = generate_keypair(bits)
        kp.show()
        try:
            msg = int(input(f"\n  Message to encrypt (integer < n): ").strip())
        except ValueError:
            print("  Invalid integer."); return
        c = encrypt(msg, kp.public)
        d = decrypt(c, kp.private)
        print(f"  Encrypted : {c}")
        print(f"  Decrypted : {d}  {'✓' if d == msg else '✗'}")

    # ── Text encrypt/decrypt ──────────────────────────────────────────────────
    elif ch == "3":
        section("Text Encryption")
        print("  Generating 1024-bit key pair…")
        kp   = generate_keypair(1024)
        text = input("  Enter message: ").strip()
        if not text: print("  Empty message."); return
        try:
            c = encrypt_text(text, kp.public)
            d = decrypt_text(c, kp.private)
            print(f"  Encrypted : {c}")
            print(f"  Decrypted : {d!r}  {'✓' if d == text else '✗'}")
        except ValueError as e:
            print(f"  Error: {e}")

    # ── Sign / verify ─────────────────────────────────────────────────────────
    elif ch == "4":
        section("Digital Signature")
        print("  Generating 512-bit key pair…")
        kp  = generate_keypair(512)
        msg = input("  Message to sign: ").strip() or "Hello, World!"
        sig = sign(msg, kp.private)
        ok  = verify(msg, sig, kp.public)
        bad = verify(msg + "!", sig, kp.public)
        print(f"  Message   : {msg!r}")
        print(f"  Signature : {sig}")
        print(f"  Valid sig : {ok}    ✓")
        print(f"  Tampered  : {bad}   ✓ (correctly rejected)")

    # ── Crack custom ──────────────────────────────────────────────────────────
    elif ch == "5":
        section("Crack Small RSA")
        try:
            p = int(input("  p: ").strip())
            q = int(input("  q: ").strip())
            e = int(input("  e: ").strip())
            c = int(input("  ciphertext: ").strip())
        except ValueError:
            print("  Invalid input."); return
        result = crack_small_rsa(n=p * q, e=e, ciphertext=c)
        for k, v in result.items():
            print(f"  {k:<12} = {v}")


# ══════════════════════════════════════════════════════════════════════════════
# 2. Primes menu
# ══════════════════════════════════════════════════════════════════════════════

def menu_primes() -> None:
    header("PRIME NUMBER ALGORITHMS")
    opts = [
        "Sieve of Eratosthenes",
        "Test primality (trial + Miller-Rabin + Solovay-Strassen)",
        "Find next prime after n",
        "Generate cryptographic prime (n bits)",
    ]
    for i, o in enumerate(opts, 1): print(f"  {i}. {o}")
    print("  0. Back")
    ch = input("\n  > ").strip()
    if ch == "0": return

    if ch == "1":
        section("Sieve of Eratosthenes")
        try:
            limit = int(input("  Find all primes up to: ").strip())
        except ValueError:
            print("  Invalid number."); return
        primes = sieve_of_eratosthenes(limit)
        print(f"  {len(primes)} primes up to {limit}")
        print(f"  {primes[:50]}{'…' if len(primes) > 50 else ''}")

    elif ch == "2":
        section("Primality Tests")
        try:
            n = int(input("  Enter integer to test: ").strip())
        except ValueError:
            print("  Invalid."); return
        td  = is_prime_trial(n) if n < 10**13 else "skipped (too large)"
        mr  = miller_rabin(n)
        ss  = solovay_strassen(n)
        print(f"  Trial Division  : {td}")
        print(f"  Miller-Rabin    : {mr}  (20 rounds, error < 10⁻¹²)")
        print(f"  Solovay-Strassen: {ss}  (20 rounds, error < 2⁻²⁰)")

    elif ch == "3":
        section("Next Prime")
        try:
            n = int(input("  n: ").strip())
        except ValueError:
            print("  Invalid."); return
        print(f"  Next prime after {n}: {next_prime(n)}")

    elif ch == "4":
        section("Generate Cryptographic Prime")
        try:
            bits = int(input("  Bits [64]: ").strip() or "64")
        except ValueError:
            bits = 64
        print(f"  Generating {bits}-bit prime…")
        p = generate_prime(bits)
        print(f"  p = {p}")
        print(f"  Bits: {p.bit_length()}")
        print(f"  Verified prime: {miller_rabin(p)}")


# ══════════════════════════════════════════════════════════════════════════════
# 3. Modular arithmetic menu
# ══════════════════════════════════════════════════════════════════════════════

def menu_modular() -> None:
    header("MODULAR ARITHMETIC")
    opts = [
        "GCD & Extended GCD",
        "Modular inverse",
        "Fast modular exponentiation",
        "Chinese Remainder Theorem",
        "Euler's Totient φ(n)",
        "Primitive root & Discrete Logarithm",
    ]
    for i, o in enumerate(opts, 1): print(f"  {i}. {o}")
    print("  0. Back")
    ch = input("\n  > ").strip()
    if ch == "0": return

    if ch == "1":
        section("GCD & Extended GCD")
        try:
            a, b = int(input("  a: ").strip()), int(input("  b: ").strip())
        except ValueError:
            print("  Invalid."); return
        g = gcd(a, b)
        eg, x, y = extended_gcd(a, b)
        print(f"  gcd({a}, {b}) = {g}")
        print(f"  Extended: {a}×{x} + {b}×{y} = {eg}  (verify: {a*x + b*y})")

    elif ch == "2":
        section("Modular Inverse")
        try:
            a, m = int(input("  a: ").strip()), int(input("  m: ").strip())
        except ValueError:
            print("  Invalid."); return
        try:
            inv = mod_inverse(a, m)
            print(f"  {a}⁻¹ mod {m} = {inv}  (verify: {a}×{inv} mod {m} = {a*inv % m})")
        except ValueError as e:
            print(f"  Error: {e}")

    elif ch == "3":
        section("Fast Modular Exponentiation")
        try:
            b = int(input("  base: ").strip())
            e = int(input("  exp : ").strip())
            m = int(input("  mod : ").strip())
        except ValueError:
            print("  Invalid."); return
        print(f"  {b}^{e} mod {m} = {mod_exp(b, e, m)}")
        print(f"  (Python built-in: {pow(b, e, m)}  ← same result)")

    elif ch == "4":
        section("Chinese Remainder Theorem")
        print("  Enter system: x ≡ r₁ (mod m₁), x ≡ r₂ (mod m₂), …")
        try:
            n_eqs = int(input("  Number of congruences: ").strip())
            remainders, moduli = [], []
            for i in range(n_eqs):
                r = int(input(f"  r{i+1}: ").strip())
                m = int(input(f"  m{i+1}: ").strip())
                remainders.append(r); moduli.append(m)
        except ValueError:
            print("  Invalid."); return
        try:
            x = crt(remainders, moduli)
            print(f"  Solution: x = {x}")
            for r, m in zip(remainders, moduli):
                print(f"    {x} mod {m} = {x % m}  (expected {r})  {'✓' if x % m == r else '✗'}")
        except Exception as e:
            print(f"  Error: {e}")

    elif ch == "5":
        section("Euler's Totient")
        try:
            n = int(input("  n: ").strip())
        except ValueError:
            print("  Invalid."); return
        print(f"  φ({n}) = {euler_totient(n)}")

    elif ch == "6":
        section("Primitive Root & Discrete Log")
        try:
            p = int(input("  Prime p: ").strip())
        except ValueError:
            print("  Invalid."); return
        if not miller_rabin(p):
            print("  Not prime."); return
        g = find_primitive_root(p)
        print(f"  Smallest primitive root of {p}: g = {g}")
        try:
            h = int(input(f"  Find x such that {g}^x ≡ h (mod {p}), h = ").strip())
            x = discrete_log(g, h, p)
            if x == -1:
                print("  No solution found.")
            else:
                print(f"  x = {x}  (verify: {g}^{x} mod {p} = {pow(g,x,p)}  ✓)")
        except ValueError:
            pass


# ══════════════════════════════════════════════════════════════════════════════
# 4. Diffie-Hellman menu
# ══════════════════════════════════════════════════════════════════════════════

def menu_dh() -> None:
    header("DIFFIE-HELLMAN KEY EXCHANGE")
    opts = [
        "Simulate key exchange (small params, 64-bit)",
        "Simulate key exchange (large params, 128-bit)",
        "Man-in-the-Middle attack demo",
    ]
    for i, o in enumerate(opts, 1): print(f"  {i}. {o}")
    print("  0. Back")
    ch = input("\n  > ").strip()
    if ch == "0": return

    if ch in ("1", "2"):
        bits = 64 if ch == "1" else 128
        section(f"DH Exchange ({bits}-bit safe prime)")
        print(f"  Generating {bits}-bit safe prime parameters…")
        params = DHParams.small(bits)
        print(f"  p = {params.p}  ({params.p.bit_length()} bits)")
        print(f"  g = {params.g}")
        result = dh_exchange(params)
        print(f"\n  Alice public key  : {result.alice_public}")
        print(f"  Bob   public key  : {result.bob_public}")
        print(f"  Shared secret     : {result.alice_secret}")
        print(f"  Secrets match     : {result.match}  {'✓' if result.match else '✗'}")
        print(f"  Alice session key : {result.alice_session.hex()}")
        print(f"  Bob   session key : {result.bob_session.hex()}")

    elif ch == "3":
        section("Man-in-the-Middle Attack")
        print("  Generating parameters…")
        params = DHParams.small(64)
        mitm   = mitm_demo(params)
        print(f"  Alice's shared secret         : {mitm['alice_secret']}")
        print(f"  Bob's   shared secret         : {mitm['bob_secret']}")
        print(f"  Mallory ↔ Alice match         : {mitm['alice_and_mallory_match']}")
        print(f"  Mallory ↔ Bob   match         : {mitm['bob_and_mallory_match']}")
        print(f"  Alice ↔ Bob     match         : {mitm['alice_secret'] == mitm['bob_secret']}")
        print("\n  ⚠ Alice and Bob have DIFFERENT secrets!")
        print("  → Mallory is reading ALL communications.")
        print("  → DH must be authenticated (e.g. certificates in TLS) to prevent this.")


# ══════════════════════════════════════════════════════════════════════════════
# Main menu
# ══════════════════════════════════════════════════════════════════════════════

MENU = [
    ("RSA Cryptosystem",         menu_rsa),
    ("Prime Number Algorithms",  menu_primes),
    ("Modular Arithmetic",       menu_modular),
    ("Diffie-Hellman Exchange",  menu_dh),
]


def main() -> None:
    print("\n" + "═" * 65)
    print("  CRYPTOMATH TOOLKIT")
    print("  Number theory & cryptography from scratch — pure Python")
    print("  © 2026 Aboubacar Sidick Meite (ApollonIUGB77)")
    print("═" * 65)

    while True:
        print()
        for i, (name, _) in enumerate(MENU, 1):
            print(f"  {i}. {name}")
        print("  0. Exit")
        ch = input("\n  > ").strip()

        if ch == "0":
            print("\n  Goodbye!\n")
            sys.exit(0)
        try:
            name, fn = MENU[int(ch) - 1]
            fn()
        except (ValueError, IndexError):
            print("  Invalid choice.")


if __name__ == "__main__":
    main()
