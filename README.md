# CryptoMath

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-All%20Rights%20Reserved-red?style=flat-square)
![Pure Python](https://img.shields.io/badge/dependencies-none-brightgreen?style=flat-square)

> Number theory & cryptography algorithms implemented from scratch in pure Python.  
> Originally started as a Computer Security homework (RSA decryption), expanded into a complete cryptographic toolkit.

---

## Modules

| File | Description |
|------|-------------|
| `rsa.py` | Full RSA — key generation, encrypt, decrypt, sign, verify, crack |
| `primes.py` | Prime algorithms — Sieve, Trial Division, Miller-Rabin, Solovay-Strassen |
| `modular.py` | Modular arithmetic — GCD, Extended Euclidean, CRT, Discrete Logarithm |
| `diffie_hellman.py` | Diffie-Hellman key exchange with MitM attack demo |
| `demo.py` | Interactive CLI to explore all modules |

---

## Quick Start

```bash
python demo.py
```

No installation needed — pure Python 3.10+, zero dependencies.

---

## What's Inside

### RSA
```python
from rsa import generate_keypair, encrypt, decrypt, sign, verify

kp = generate_keypair(bits=1024)
c  = encrypt(42, kp.public)
m  = decrypt(c, kp.private)      # 42

sig   = sign("Hello", kp.private)
valid = verify("Hello", sig, kp.public)   # True
```

### Prime Algorithms
```python
from primes import sieve_of_eratosthenes, miller_rabin, generate_prime

sieve_of_eratosthenes(50)        # [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
miller_rabin(2**61 - 1)          # True  (Mersenne prime)
p = generate_prime(512)          # 512-bit cryptographic prime
```

### Modular Arithmetic
```python
from modular import mod_inverse, crt, discrete_log

mod_inverse(3, 7)                # 5  (3×5 ≡ 1 mod 7)
crt([2, 3, 2], [3, 5, 7])       # 23
discrete_log(2, 22, 29)         # x such that 2^x ≡ 22 (mod 29)
```

### Diffie-Hellman
```python
from diffie_hellman import DHParams, dh_exchange

result = dh_exchange(DHParams.small(bits=64))
result.match           # True — Alice and Bob derived the same secret
result.alice_session   # 32-byte AES key derived from shared secret
```

### Original Homework Example (HW2)
```python
from rsa import crack_small_rsa

# p=6323, q=2833, e=31, ciphertext=6627708
result = crack_small_rsa(n=6323*2833, e=31, ciphertext=6627708)
print(result["plaintext"])   # recovered plaintext
```

---

## Algorithms & Complexity

| Algorithm | Time Complexity | Notes |
|-----------|----------------|-------|
| Sieve of Eratosthenes | O(n log log n) | All primes ≤ n |
| Miller-Rabin | O(k log²n) | k rounds, error < 4⁻ᵏ |
| Solovay-Strassen | O(k log²n) | k rounds, error < 2⁻ᵏ |
| Extended GCD | O(log n) | Bézout coefficients |
| Modular Inverse | O(log n) | Via extended GCD |
| Fast Modular Exp | O(log e) | Square-and-multiply |
| Baby-step Giant-step | O(√p) | Discrete logarithm |
| RSA Key Generation | O(k · log²n) | k Miller-Rabin rounds |
| DH Exchange | O(log n) | Per party |

---

## Security Notes

> **Educational use only.**  
> This implementation is designed for learning and does not include padding schemes (OAEP, PSS), side-channel protections, or secure memory handling required for production cryptography.  
> For production use: `cryptography`, `PyCryptodome`, or hardware HSMs.

---

## Author

**Aboubacar Sidick Meite** — [@ApollonIUGB77](https://github.com/ApollonIUGB77)

---

© 2026 Aboubacar Sidick Meite (ApollonIUGB77) — All Rights Reserved
