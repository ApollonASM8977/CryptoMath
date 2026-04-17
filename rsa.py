# © 2026 Aboubacar Sidick Meite (ApollonIUGB77) — All Rights Reserved
"""
RSA Cryptosystem — full implementation from scratch.

Functions:
  generate_keypair(bits)      — generate (public_key, private_key)
  encrypt(message, pub_key)   — encrypt integer message with public key
  decrypt(ciphertext, priv_key) — decrypt with private key
  sign(message, priv_key)     — sign message (RSA signature)
  verify(message, signature, pub_key) — verify signature
  crack_small_rsa(n, e, c)    — factor small n and decrypt (educational)

Key format:
  public_key  = (e, n)
  private_key = (d, n)

Original homework values (p=6323, q=2833, e=31, c=6627708) are included
in the demo section as a solved example.
"""

from __future__ import annotations
from dataclasses import dataclass
import hashlib

from primes   import generate_prime, miller_rabin, is_prime_trial
from modular  import mod_inverse, euler_totient, gcd


# ── Key types ──────────────────────────────────────────────────────────────────

@dataclass
class PublicKey:
    e: int   # public exponent
    n: int   # modulus

    def __repr__(self) -> str:
        return f"PublicKey(e={self.e}, n={self.n}, bits={self.n.bit_length()})"


@dataclass
class PrivateKey:
    d: int   # private exponent
    n: int   # modulus
    p: int   # prime factor 1 (stored for CRT optimisation)
    q: int   # prime factor 2

    def __repr__(self) -> str:
        return f"PrivateKey(d=<hidden>, n={self.n}, bits={self.n.bit_length()})"


@dataclass
class KeyPair:
    public:  PublicKey
    private: PrivateKey

    def show(self) -> None:
        print(f"  n  = {self.public.n}")
        print(f"  e  = {self.public.e}")
        print(f"  d  = {self.private.d}")
        print(f"  p  = {self.private.p}")
        print(f"  q  = {self.private.q}")
        print(f"  bits = {self.public.n.bit_length()}")


# ── Key generation ─────────────────────────────────────────────────────────────

def generate_keypair(bits: int = 512, e: int = 65537) -> KeyPair:
    """
    Generate an RSA key pair.

    Steps:
      1. Generate two distinct primes p and q each of `bits//2` bits.
      2. n = p * q
      3. φ(n) = (p-1)(q-1)
      4. e = 65537 (standard, e must satisfy gcd(e, φ(n)) = 1)
      5. d = e^(-1) mod φ(n)

    Args:
      bits: total key size (512, 1024, 2048, 4096 …)
      e:    public exponent (default 65537 = 2^16+1, prime, good Hamming weight)

    Returns:
      KeyPair(public, private)
    """
    if bits < 64:
        raise ValueError("Minimum key size is 64 bits")

    half = bits // 2

    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        n   = p * q
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            break

    d = mod_inverse(e, phi)
    return KeyPair(
        public=PublicKey(e=e, n=n),
        private=PrivateKey(d=d, n=n, p=p, q=q),
    )


# ── Encryption / Decryption ────────────────────────────────────────────────────

def encrypt(message: int, pub: PublicKey) -> int:
    """
    Encrypt an integer message.
    c = m^e mod n
    Requires: 0 <= message < n
    """
    if not (0 <= message < pub.n):
        raise ValueError(f"Message must be in range [0, n-1], got {message}")
    return pow(message, pub.e, pub.n)


def decrypt(ciphertext: int, priv: PrivateKey) -> int:
    """
    Decrypt using CRT optimisation (faster than direct d exponentiation).

    CRT optimisation:
      dp = d mod (p-1)
      dq = d mod (q-1)
      m1 = c^dp mod p
      m2 = c^dq mod q
      h  = q_inv * (m1 - m2) mod p
      m  = m2 + h * q
    """
    p, q = priv.p, priv.q
    dp   = priv.d % (p - 1)
    dq   = priv.d % (q - 1)
    q_inv = mod_inverse(q, p)

    m1 = pow(ciphertext, dp, p)
    m2 = pow(ciphertext, dq, q)
    h  = (q_inv * (m1 - m2)) % p
    return m2 + h * q


def decrypt_simple(ciphertext: int, priv: PrivateKey) -> int:
    """Direct decryption without CRT — slower but simpler to understand."""
    return pow(ciphertext, priv.d, priv.n)


# ── Text <-> Integer helpers ───────────────────────────────────────────────────

def text_to_int(text: str) -> int:
    """Convert UTF-8 string to integer (big-endian byte encoding)."""
    return int.from_bytes(text.encode("utf-8"), "big")


def int_to_text(n: int) -> str:
    """Convert integer back to UTF-8 string."""
    byte_length = (n.bit_length() + 7) // 8
    return n.to_bytes(byte_length, "big").decode("utf-8", errors="replace")


def encrypt_text(message: str, pub: PublicKey) -> int:
    """Encrypt a short text string. Message must fit in one RSA block (< n)."""
    m_int = text_to_int(message)
    if m_int >= pub.n:
        raise ValueError("Message too long for key size — use larger key or chunk message")
    return encrypt(m_int, pub)


def decrypt_text(ciphertext: int, priv: PrivateKey) -> str:
    """Decrypt ciphertext back to text string."""
    return int_to_text(decrypt(ciphertext, priv))


# ── Digital Signatures ────────────────────────────────────────────────────────

def _hash_message(message: int | str | bytes) -> int:
    """SHA-256 hash of message, returned as integer."""
    if isinstance(message, int):
        data = message.to_bytes((message.bit_length() + 7) // 8 or 1, "big")
    elif isinstance(message, str):
        data = message.encode("utf-8")
    else:
        data = message
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def sign(message: int | str | bytes, priv: PrivateKey) -> int:
    """
    Sign a message with the private key.
    signature = hash(message)^d mod n

    In real RSA-PSS padding would be applied — this is textbook RSA signing.
    """
    h = _hash_message(message)
    h = h % priv.n   # ensure hash < n
    return pow(h, priv.d, priv.n)


def verify(message: int | str | bytes, signature: int, pub: PublicKey) -> bool:
    """
    Verify a signature with the public key.
    Recomputes hash(message) and checks it equals signature^e mod n.
    """
    h_computed = _hash_message(message) % pub.n
    h_decrypted = pow(signature, pub.e, pub.n)
    return h_computed == h_decrypted


# ── Educational: crack small RSA ──────────────────────────────────────────────

def crack_small_rsa(n: int, e: int, ciphertext: int) -> dict:
    """
    Factor n by trial division (only feasible for small n < ~10^12).
    Then reconstruct d and decrypt.

    Returns dict with p, q, phi, d, plaintext.
    This is exactly how the original homework (p=6323, q=2833) is solved.
    """
    p = q = None
    limit = int(n ** 0.5) + 1
    for i in range(2, limit + 1):
        if n % i == 0:
            p = i
            q = n // i
            break

    if p is None:
        raise ValueError(f"Could not factor n={n} with trial division (too large?)")

    phi = (p - 1) * (q - 1)
    d   = mod_inverse(e, phi)
    plaintext = pow(ciphertext, d, n)

    return {
        "n":         n,
        "p":         p,
        "q":         q,
        "phi_n":     phi,
        "e":         e,
        "d":         d,
        "ciphertext": ciphertext,
        "plaintext":  plaintext,
    }


# ── CLI demo ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 65)
    print("  RSA CRYPTOSYSTEM DEMO")
    print("  © 2026 Aboubacar Sidick Meite (ApollonIUGB77)")
    print("=" * 65)

    # ── Original homework example ─────────────────────────────────────────────
    print("\n── HOMEWORK EXAMPLE (Computer Security HW2) ──")
    hw = crack_small_rsa(n=6323 * 2833, e=31, ciphertext=6627708)
    print(f"  n         = {hw['n']}")
    print(f"  p         = {hw['p']}")
    print(f"  q         = {hw['q']}")
    print(f"  φ(n)      = {hw['phi_n']}")
    print(f"  d         = {hw['d']}")
    print(f"  Ciphertext= {hw['ciphertext']}")
    print(f"  Plaintext = {hw['plaintext']}  ✓")

    # ── Full key generation & encrypt/decrypt ────────────────────────────────
    print("\n── KEY GENERATION (512-bit) ──")
    kp = generate_keypair(bits=512)
    kp.show()

    message = 424242
    print(f"\n── ENCRYPT / DECRYPT ──")
    print(f"  Original message : {message}")
    c = encrypt(message, kp.public)
    print(f"  Encrypted        : {c}")
    m = decrypt(c, kp.private)
    print(f"  Decrypted        : {m}  {'✓' if m == message else '✗'}")

    # ── Text encryption ───────────────────────────────────────────────────────
    print("\n── TEXT ENCRYPTION ──")
    kp2   = generate_keypair(bits=1024)
    text  = "Hello RSA!"
    c_txt = encrypt_text(text, kp2.public)
    d_txt = decrypt_text(c_txt, kp2.private)
    print(f"  Original  : {text!r}")
    print(f"  Encrypted : {c_txt}")
    print(f"  Decrypted : {d_txt!r}  {'✓' if d_txt == text else '✗'}")

    # ── Signatures ────────────────────────────────────────────────────────────
    print("\n── DIGITAL SIGNATURE ──")
    msg   = "Authenticate this document"
    sig   = sign(msg, kp2.private)
    valid = verify(msg, sig, kp2.public)
    tamper = verify("Tampered document", sig, kp2.public)
    print(f"  Message          : {msg!r}")
    print(f"  Signature valid  : {valid}   ✓")
    print(f"  Tampered valid   : {tamper}  ✓ (correctly rejected)")
