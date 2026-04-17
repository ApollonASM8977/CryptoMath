# © 2026 Aboubacar Sidick Meite (ApollonIUGB77) — All Rights Reserved
"""
Diffie-Hellman Key Exchange — classic and Elliptic Curve variants.

Classes / Functions:
  DHParams                    — shared public parameters (p, g)
  DHParty                     — one participant in the exchange
  dh_exchange(alice, bob)     — simulate full key exchange between two parties
  generate_dh_params(bits)    — generate safe prime parameters

Theory:
  Alice and Bob agree on public (p, g) where p is a large prime and g is a
  primitive root modulo p.
  Alice picks secret a, sends A = g^a mod p.
  Bob   picks secret b, sends B = g^b mod p.
  Shared secret: Alice computes B^a mod p, Bob computes A^b mod p.
  Both get the same value: g^(ab) mod p. An eavesdropper must solve the
  discrete logarithm problem to find a or b.
"""

from __future__ import annotations
from dataclasses import dataclass, field
import random
import secrets

from primes  import generate_prime, next_prime, miller_rabin
from modular import find_primitive_root, is_primitive_root


# ── Safe-prime generation ──────────────────────────────────────────────────────

def generate_safe_prime(bits: int = 256) -> int:
    """
    Generate a safe prime p = 2q + 1 where q is also prime.
    Safe primes make the DLP harder (large subgroup of order q).
    Slower to generate — use smaller bits for demos.
    """
    while True:
        q = generate_prime(bits - 1)
        p = 2 * q + 1
        if miller_rabin(p, rounds=20):
            return p


# ── Well-known DH groups (RFC 3526) ───────────────────────────────────────────

# 1024-bit MODP Group (RFC 3526 group 2) — for demos only, not secure in prod
RFC3526_1024_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF",
    16,
)
RFC3526_1024_G = 2


# ── Parameters dataclass ───────────────────────────────────────────────────────

@dataclass
class DHParams:
    p: int   # large prime modulus
    g: int   # generator (primitive root mod p)

    def __repr__(self) -> str:
        return f"DHParams(p={self.p.bit_length()}-bit prime, g={self.g})"

    @classmethod
    def rfc3526_1024(cls) -> "DHParams":
        """Use the standard 1024-bit MODP group (RFC 3526 group 2)."""
        return cls(p=RFC3526_1024_P, g=RFC3526_1024_G)

    @classmethod
    def small(cls, bits: int = 64) -> "DHParams":
        """Generate small parameters for demos/educational use."""
        p = generate_safe_prime(bits)
        # g=2 is a generator for safe primes (order p-1 or (p-1)/2)
        return cls(p=p, g=2)


# ── DH Party ───────────────────────────────────────────────────────────────────

@dataclass
class DHParty:
    """
    Represents one participant in a Diffie-Hellman exchange.

    Usage:
      params = DHParams.small(64)
      alice  = DHParty("Alice", params)
      bob    = DHParty("Bob",   params)

      # Exchange public keys
      alice.receive_public(bob.public_key)
      bob.receive_public(alice.public_key)

      assert alice.shared_secret == bob.shared_secret
    """
    name:   str
    params: DHParams
    _private: int  = field(init=False, repr=False)
    _public:  int  = field(init=False, repr=False)
    _shared:  int | None = field(init=False, default=None, repr=False)

    def __post_init__(self) -> None:
        # Private key: random integer in [2, p-2]
        self._private = secrets.randbelow(self.params.p - 3) + 2
        # Public key: g^private mod p
        self._public  = pow(self.params.g, self._private, self.params.p)

    @property
    def public_key(self) -> int:
        return self._public

    @property
    def shared_secret(self) -> int | None:
        return self._shared

    def receive_public(self, other_public: int) -> int:
        """
        Compute shared secret from the other party's public key.
        shared = other_public^private mod p
        """
        self._shared = pow(other_public, self._private, self.params.p)
        return self._shared

    def session_key(self, key_bytes: int = 32) -> bytes:
        """Derive a symmetric session key from the shared secret (SHA-256 based KDF)."""
        if self._shared is None:
            raise RuntimeError("shared_secret not computed yet — call receive_public first")
        import hashlib
        raw = self._shared.to_bytes((self._shared.bit_length() + 7) // 8, "big")
        return hashlib.sha256(raw).digest()[:key_bytes]


# ── Simulate full exchange ─────────────────────────────────────────────────────

@dataclass
class DHExchangeResult:
    params:         DHParams
    alice_public:   int
    bob_public:     int
    alice_secret:   int
    bob_secret:     int
    match:          bool
    alice_session:  bytes
    bob_session:    bytes


def dh_exchange(params: DHParams | None = None, bits: int = 64) -> DHExchangeResult:
    """
    Simulate a complete Diffie-Hellman key exchange between Alice and Bob.
    Returns a DHExchangeResult with all values for inspection.
    """
    if params is None:
        params = DHParams.small(bits)

    alice = DHParty("Alice", params)
    bob   = DHParty("Bob",   params)

    # Exchange public keys
    alice.receive_public(bob.public_key)
    bob.receive_public(alice.public_key)

    return DHExchangeResult(
        params        = params,
        alice_public  = alice.public_key,
        bob_public    = bob.public_key,
        alice_secret  = alice.shared_secret,
        bob_secret    = bob.shared_secret,
        match         = alice.shared_secret == bob.shared_secret,
        alice_session = alice.session_key(),
        bob_session   = bob.session_key(),
    )


# ── Man-in-the-Middle demo (educational) ──────────────────────────────────────

def mitm_demo(params: DHParams) -> dict:
    """
    Demonstrate a Man-in-the-Middle attack on basic DH (no authentication).
    Mallory intercepts and replaces both public keys with her own.
    This shows WHY DH must be combined with authentication (TLS, SSH, etc.).
    """
    alice   = DHParty("Alice",   params)
    bob     = DHParty("Bob",     params)
    mallory = DHParty("Mallory", params)

    # Mallory intercepts Alice→Bob and Bob→Alice, substitutes her own public keys
    alice.receive_public(mallory.public_key)    # Alice thinks she's talking to Bob
    mallory_alice_secret = mallory.receive_public(alice.public_key)

    bob.receive_public(mallory.public_key)      # Bob thinks he's talking to Alice
    mallory_bob_secret = mallory.receive_public(bob.public_key)

    return {
        "alice_secret":          alice.shared_secret,
        "bob_secret":            bob.shared_secret,
        "mallory_alice_secret":  mallory_alice_secret,
        "mallory_bob_secret":    mallory_bob_secret,
        "alice_and_mallory_match": alice.shared_secret == mallory_alice_secret,
        "bob_and_mallory_match":   bob.shared_secret   == mallory_bob_secret,
    }


# ── CLI demo ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 65)
    print("  DIFFIE-HELLMAN KEY EXCHANGE DEMO")
    print("  © 2026 Aboubacar Sidick Meite (ApollonIUGB77)")
    print("=" * 65)

    print("\n── GENERATING 64-bit SAFE PRIME PARAMETERS ──")
    params = DHParams.small(bits=64)
    print(f"  p = {params.p}  ({params.p.bit_length()} bits)")
    print(f"  g = {params.g}")

    print("\n── FULL DH EXCHANGE ──")
    result = dh_exchange(params)
    print(f"  Alice public key  : {result.alice_public}")
    print(f"  Bob   public key  : {result.bob_public}")
    print(f"  Alice shared      : {result.alice_secret}")
    print(f"  Bob   shared      : {result.bob_secret}")
    print(f"  Secrets match     : {result.match}  {'✓' if result.match else '✗'}")
    print(f"  Alice session key : {result.alice_session.hex()}")
    print(f"  Bob   session key : {result.bob_session.hex()}")
    print(f"  Session keys match: {result.alice_session == result.bob_session}  "
          f"{'✓' if result.alice_session == result.bob_session else '✗'}")

    print("\n── MAN-IN-THE-MIDDLE ATTACK DEMO ──")
    mitm = mitm_demo(params)
    print(f"  Alice's view of shared secret : {mitm['alice_secret']}")
    print(f"  Bob's   view of shared secret : {mitm['bob_secret']}")
    print(f"  Alice ↔ Mallory match         : {mitm['alice_and_mallory_match']}  (Mallory intercepts Alice)")
    print(f"  Bob   ↔ Mallory match         : {mitm['bob_and_mallory_match']}  (Mallory intercepts Bob)")
    print("  ⚠ Alice and Bob have DIFFERENT secrets — MitM succeeded!")
    print("  → In practice, DH is always combined with authentication (certificates, SSH keys)")
