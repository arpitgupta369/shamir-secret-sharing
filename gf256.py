"""Byte-wise Shamir secret sharing over the Rijndael field GF(2^8).

Each secret BYTE is shared independently. A byte s is the constant term of a
random degree (t-1) polynomial over GF(2^8) with reduction polynomial
x^8 + x^4 + x^3 + x + 1  (0x11B, the AES field). Share indices are distinct
nonzero bytes x in 1..n; share for index x holds f(x) for every secret byte.

This is the construction used by `ssss` and HashiCorp Vault: the shares are
the same length as the secret (no chunking, no pixel/element expansion) and
secrecy is information-theoretic per byte.

Randomness: coefficients are drawn with `secrets.randbelow` (CSPRNG), never
the `random` module.
"""

import secrets

# --- GF(2^8) arithmetic (Rijndael field, reduction poly 0x11B) --------------

def _gmul(a, b):
    """Carry-less multiply modulo 0x11B."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B          # reduce by x^8 = x^4 + x^3 + x + 1
        b >>= 1
    return p


# log / antilog tables with generator g = 3 (0x03 generates GF(2^8)*).
_EXP = [0] * 256
_LOG = [0] * 256

def _build_tables():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x = _gmul(x, 3)
    _EXP[255] = _EXP[0]        # convenience wrap

_build_tables()


def _ginv(a):
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^8)")
    return _EXP[(255 - _LOG[a]) % 255]


def _gdiv(a, b):
    if b == 0:
        raise ZeroDivisionError("division by zero in GF(2^8)")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _poly_eval(coeffs, x):
    acc = 0
    for c in reversed(coeffs):
        acc = _gmul(acc, x) ^ c
    return acc


# --- byte-wise sharing ------------------------------------------------------

def split_byte(secret_byte, t, n):
    """Return [(x, y)] for x = 1..n for one secret byte."""
    coeffs = [secret_byte] + [secrets.randbelow(256) for _ in range(t - 1)]
    return [(x, _poly_eval(coeffs, x)) for x in range(1, n + 1)]


def _interp0(points):
    """Lagrange interpolation at x=0 over GF(2^8). points: [(x, y)]."""
    secret = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            # In char-2 field, (0 - xj) == xj and (xi - xj) == xi ^ xj.
            num = _gmul(num, xj)
            den = _gmul(den, xi ^ xj)
        secret ^= _gmul(yi, _gdiv(num, den))
    return secret


def split_bytes(secret, t, n):
    """Split bytes. Returns {x: bytes-of-same-length}."""
    if not (2 <= t <= n <= 255):
        raise ValueError("require 2 <= t <= n <= 255")
    per_x = {x: bytearray() for x in range(1, n + 1)}
    for b in secret:
        for x, y in split_byte(b, t, n):
            per_x[x].append(y)
    return {x: bytes(buf) for x, buf in per_x.items()}


def combine_bytes(shares):
    """Reconstruct bytes from {x: share_bytes}."""
    xs = list(shares.keys())
    length = len(shares[xs[0]])
    out = bytearray()
    for pos in range(length):
        pts = [(x, shares[x][pos]) for x in xs]
        out.append(_interp0(pts))
    return bytes(out)


# --- serialization ----------------------------------------------------------

def serialize_share(x, share_bytes, t):
    return "GF256|t=%d|len=%d|x=%d|%s" % (
        t, len(share_bytes), x, share_bytes.hex())


def parse_share(line):
    tag, tpart, lpart, xpart, body = line.strip().split("|")
    if tag != "GF256":
        raise ValueError("not a GF256 share")
    t = int(tpart[2:])
    x = int(xpart[2:])
    return x, bytes.fromhex(body), t
