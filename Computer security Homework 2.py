# Since RSA use big number , I will use sympy library because the mod_inverse(a, m)
# function directly calculates the modular inverse of a modulo m. This is crucial for finding the private key exponent d 
# Without sympy, I would have needed to manually implement the Extended Euclidean Algorithm to compute the modular inverse
# The mod_inverse() function from the sympy library is used to compute the modular inverse.
# This is necessary to find the private exponent d

from sympy import mod_inverse

def rsa_decrypt(p, q, e, ciphertext):
    # Step 1: we calculate N
    N = p * q

    # Step 2: we calculate phi(N)
    phi_N = (p - 1) * (q - 1)

    # Step 3: we calculate the private key exponent d
    d = mod_inverse(e, phi_N)

    # Step 4: Finally we can decrypt the ciphertext , to avoid overflow due to large number , we use some built-in and library because number can get very large and be hard to compute .
    # Here again I use the Python's pow() function 
    # because , when it come to three argument like base , exp and mod , it is highly optimized for computing results like C^d mod (N).
    plaintext = pow(ciphertext, d, N)
    return plaintext

# Now we enter the given values
p = 6323
q = 2833
e = 31
ciphertext = 6627708

# Decrypt the ciphertext
plaintext = rsa_decrypt(p, q, e, ciphertext)
print("Recovered plaintext:", plaintext)
