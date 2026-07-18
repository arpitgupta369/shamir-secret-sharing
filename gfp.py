"""Shamir (t, n) threshold secret sharing over a prime field GF(p).

Field
-----
p = 2**521 - 1  -- the 13th Mersenne prime (M521), 521 bits. This is a
well documented prime; it is also the order of the base field of NIST P-521.
Any 64-byte (512-bit) secret chunk is < 2**512 < p, so it embeds with room
to spare.

Scheme
------
A secret s in [0, p) is the constant term a0 of a random polynomial

    f(x) = a0 + a1*x + ... + a_{t-1}*x^{t-1}   (mod p)

of degree t-1. Share i is the point (i, f(i)) for i = 1..n. Any t points
determine f uniquely (Lagrange), so f(0) = s is recovered from any t shares.
Any t-1 points leave a0 uniformly distributed over GF(p): perfect
(information-theoretic) secrecy.

Randomness
----------
Coefficients a1..a_{t-1} are drawn with `secrets.randbelow`, a
cryptographically secure source. The `random` module is never used.
"""

import secrets

# 2**521 - 1  (Mersenne prime M521). 521 bits -> 66 bytes.
P = (1 << 521) - 1
PY_WIDTH = 66          # bytes needed to hold an element of GF(p)
CHUNK = 64             # secret is split into 64-byte (512-bit) field elements


def _eval_poly(coeffs, x, p):
    """Horner evaluation; coeffs[0] is the constant term (the secret)."""
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def split_int(secret_int, t, n, p=P):
    """Split a single field element into n shares with threshold t."""
    if not (0 <= secret_int < p):
        raise ValueError("secret integer must be in [0, p)")
    if not (2 <= t <= n):
        raise ValueError("require 2 <= t <= n")
    if n >= p:
        raise ValueError("n too large for field")
    # a0 = secret; a1..a_{t-1} are cryptographically random.
    coeffs = [secret_int] + [secrets.randbelow(p) for _ in range(t - 1)]
    # Evaluate at x = 1..n (never x = 0, which would reveal the secret).
    return [(x, _eval_poly(coeffs, x, p)) for x in range(1, n + 1)]


def _lagrange_at_zero(shares, p):
    """Interpolate f(0) from points (x_i, y_i) over GF(p)."""
    xs = [x for x, _ in shares]
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        num = 1
        den = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = (num * (-xj)) % p
            den = (den * (xi - xj)) % p
        term = yi * num % p * pow(den, -1, p) % p
        secret = (secret + term) % p
    return secret


def combine_int(shares, p=P):
    """Reconstruct the field element from >= t shares."""
    if len(shares) < 2:
        raise ValueError("need at least the threshold number of shares")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share indices")
    return _lagrange_at_zero(shares, p)


def _pad(secret):
    pad = (-len(secret)) % CHUNK
    return secret + b"\x00" * pad


def split_bytes(secret, t, n):
    """Split arbitrary bytes. Returns {x: [y0, y1, ...]} (one y per chunk)."""
    padded = _pad(secret)
    chunks = [padded[i:i + CHUNK] for i in range(0, len(padded), CHUNK)]
    per_x = {x: [] for x in range(1, n + 1)}
    for ch in chunks:
        s_int = int.from_bytes(ch, "big")
        for x, y in split_int(s_int, t, n):
            per_x[x].append(y)
    return per_x


def combine_bytes(shares, secret_len):
    """Reconstruct bytes from {x: [y0, y1, ...]}; truncate to secret_len."""
    xs = list(shares.keys())
    num_chunks = len(shares[xs[0]])
    out = bytearray()
    for c in range(num_chunks):
        pts = [(x, shares[x][c]) for x in xs]
        val = combine_int(pts)
        out += val.to_bytes(CHUNK, "big")
    return bytes(out[:secret_len])


# --- share serialization: one self-describing text line per share ----------

def serialize_share(x, ys, t, secret_len):
    body = "".join(y.to_bytes(PY_WIDTH, "big").hex() for y in ys)
    return "GFP|t=%d|len=%d|x=%d|%s" % (t, secret_len, x, body)


def parse_share(line):
    tag, tpart, lpart, xpart, body = line.strip().split("|")
    if tag != "GFP":
        raise ValueError("not a GFP share")
    t = int(tpart[2:])
    secret_len = int(lpart[4:])
    x = int(xpart[2:])
    step = PY_WIDTH * 2
    ys = [int(body[i:i + step], 16) for i in range(0, len(body), step)]
    return x, ys, t, secret_len
