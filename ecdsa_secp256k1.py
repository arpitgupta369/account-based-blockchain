"""
ecdsa_secp256k1.py
==================

A compact, self-contained ECDSA implementation over the real secp256k1 curve
(the same curve Ethereum and Bitcoin use), written with nothing but Python
big-integer arithmetic and hashlib.

We use it to sign and verify account transactions, just like real Ethereum
externally-owned accounts (EOAs).

SECURITY NOTE
-------------
This is an EDUCATIONAL / reference implementation. It is NOT constant-time
(the double-and-add ladder and modular inverses leak timing), it has NOT been
audited, and it must NEVER be used to protect real funds. All secret material
(private keys, ECDSA nonce k) is drawn from `secrets`, which is a CSPRNG --
never from the `random` module, whose PRNG is predictable and unsafe for keys.
"""

import hashlib
import secrets

# --- secp256k1 domain parameters (y^2 = x^3 + 7 over F_p) --------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)
# Order of the base point G (a prime): number of points in the subgroup.
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# The point at infinity (identity element of the curve group) is represented
# by Python's None throughout this module.


def inverse_mod(k, m):
    """Modular inverse via Fermat's little theorem (m must be prime; both P
    and N above are prime, so this is valid for all our uses)."""
    return pow(k % m, m - 2, m)


def point_add(p1, p2):
    """Add two affine points on the curve (group law)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None  # P + (-P) = point at infinity
    if p1 == p2:
        # Point doubling: slope = (3x^2 + a) / (2y)
        m = (3 * x1 * x1 + A) * inverse_mod(2 * y1, P) % P
    else:
        # Chord slope = (y1 - y2) / (x1 - x2)
        m = (y1 - y2) * inverse_mod(x1 - x2, P) % P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k, point):
    """Compute k * point using double-and-add (NOT constant-time)."""
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


# --- key generation ---------------------------------------------------------

def gen_private_key():
    """Return a fresh private key in [1, N-1] using a CSPRNG."""
    return 1 + secrets.randbelow(N - 1)


def private_to_public(priv):
    """Public key = priv * G (an elliptic-curve point)."""
    return scalar_mult(priv, G)


def pubkey_bytes(pub):
    """Uncompressed 64-byte encoding: X (32 bytes) || Y (32 bytes)."""
    x, y = pub
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def address_of(pub):
    """Derive a 20-byte account address from a public key.

    Real Ethereum uses the LAST 20 bytes of Keccak-256(pubkey). Python's
    hashlib only ships the FIPS SHA3 variant (different padding from Keccak),
    so this reference implementation uses SHA-256 instead. The derivation
    shape -- hash the 64-byte public key, keep the low 20 bytes -- is
    identical; only the hash function differs.
    """
    digest = hashlib.sha256(pubkey_bytes(pub)).digest()
    return "0x" + digest[-20:].hex()


# --- ECDSA sign / verify ----------------------------------------------------

def _hash_to_int(message: bytes) -> int:
    """Hash a message and interpret the digest as a big integer mod N."""
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % N


def sign(priv, message: bytes):
    """ECDSA signature (r, s) over `message`.

    The per-signature nonce k is drawn from `secrets` (a CSPRNG). Reusing k --
    or drawing it from a weak PRNG -- leaks the private key, so we NEVER use
    the `random` module here.
    """
    z = _hash_to_int(message)
    while True:
        k = 1 + secrets.randbelow(N - 1)
        r_point = scalar_mult(k, G)
        r = r_point[0] % N
        if r == 0:
            continue
        s = (inverse_mod(k, N) * (z + r * priv)) % N
        if s == 0:
            continue
        return (r, s)


def verify(pub, message: bytes, sig) -> bool:
    """Verify an ECDSA signature (r, s) against a public key."""
    r, s = sig
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = _hash_to_int(message)
    w = inverse_mod(s, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    point = point_add(scalar_mult(u1, G), scalar_mult(u2, pub))
    if point is None:
        return False
    return (point[0] % N) == r
