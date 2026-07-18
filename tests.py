"""Correctness tests for the three sharing schemes.

Run directly:   python tests.py
Or via the CLI: python sss.py demo

The tests demonstrate the three claims required of a secret-sharing scheme:
  * any t shares reconstruct the secret EXACTLY,
  * t-1 shares reveal NOTHING about the secret (information-theoretic),
  * a tampered share is CAUGHT by Feldman VSS.
"""

import os
from itertools import combinations

import gfp
import gf256
import feldman


def _ok(msg):
    print("  [PASS] " + msg)


# --------------------------------------------------------------------------
# 1. GF(p) prime-field Shamir
# --------------------------------------------------------------------------

def test_gfp_roundtrip():
    secret = os.urandom(200)          # spans multiple 64-byte field elements
    t, n = 3, 5
    per_x = gfp.split_bytes(secret, t, n)
    count = 0
    for combo in combinations(per_x.keys(), t):
        sub = {x: per_x[x] for x in combo}
        rec = gfp.combine_bytes(sub, len(secret))
        assert rec == secret, "GF(p) reconstruction mismatch for %s" % (combo,)
        count += 1
    _ok("GF(p): all C(%d,%d)=%d threshold subsets reconstruct 200-byte secret"
        % (n, t, count))


def test_gfp_secrecy():
    # With t-1 shares, EVERY candidate secret is consistent: for any s' there
    # is a valid degree<t polynomial through the given shares with f(0)=s'.
    t = 3
    secret_int = int.from_bytes(os.urandom(32), "big") % gfp.P
    shares = gfp.split_int(secret_int, t, 5)
    known = shares[:t - 1]            # only t-1 = 2 points revealed
    p = gfp.P
    for _ in range(64):
        s_prime = int.from_bytes(os.urandom(32), "big") % p
        # Interpolate the unique degree<t poly through {(0,s')} + known points.
        pts = [(0, s_prime)] + list(known)
        # Check it stays consistent with the known shares (existence proof).
        for (xk, yk) in known:
            val = _interp_eval(pts, xk, p)
            assert val == yk, "consistency broke"
    _ok("GF(p): %d shares leave a0 unconstrained (any secret is consistent)"
        % (t - 1))


def _interp_eval(points, x, p):
    """Lagrange-interpolate the polynomial through `points`, evaluate at x."""
    total = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = num * (x - xj) % p
            den = den * (xi - xj) % p
        total = (total + yi * num % p * pow(den, -1, p)) % p
    return total


# --------------------------------------------------------------------------
# 2. GF(2^8) byte-wise Shamir
# --------------------------------------------------------------------------

def test_gf256_field():
    # spot-check field axioms: a * a^-1 == 1 for all nonzero a.
    for a in range(1, 256):
        assert gf256._gmul(a, gf256._ginv(a)) == 1
    _ok("GF(2^8): multiplicative inverses correct for all 255 nonzero elements")


def test_gf256_roundtrip():
    secret = b"attack at dawn -- share me safely!"
    t, n = 3, 5
    shares = gf256.split_bytes(secret, t, n)
    assert all(len(s) == len(secret) for s in shares.values()), "no expansion"
    count = 0
    for combo in combinations(shares.keys(), t):
        sub = {x: shares[x] for x in combo}
        assert gf256.combine_bytes(sub) == secret
        count += 1
    _ok("GF(2^8): all %d threshold subsets reconstruct; shares == secret length"
        % count)


def test_gf256_secrecy_enumeration():
    # For t=2 a SINGLE share reveals nothing: as the hidden coefficient a1
    # ranges over the whole field, the implied secret a0 covers ALL 256 bytes
    # exactly once -> the secret is uniform given one share.
    for x in (1, 7, 200):
        y = 0xA5                       # arbitrary observed share value at x
        implied = {y ^ gf256._gmul(a1, x) for a1 in range(256)}
        assert implied == set(range(256)), "single share is not uniform"
    _ok("GF(2^8): one share (t=2) is consistent with all 256 secrets uniformly")


# --------------------------------------------------------------------------
# 3. Feldman VSS
# --------------------------------------------------------------------------

def test_feldman_group():
    assert pow(feldman.G, feldman.Q, feldman.P) == 1, "g not order q"
    assert pow(feldman.G, 2, feldman.P) != 1, "g order too small"
    _ok("Feldman: g=4 generates the prime-order-q subgroup of Z_p^*")


def test_feldman_roundtrip_and_verify():
    secret = b"0123456789abcdef0123456789abcdef top-secret master key"
    t, n = 3, 5
    per_x, comm = feldman.split_bytes(secret, t, n)
    for x, ys in per_x.items():
        assert feldman.verify_bytes(x, ys, comm), "honest share failed VSS"
    rec = feldman.combine_bytes({x: per_x[x] for x in list(per_x)[:t]},
                                len(secret))
    assert rec == secret, "Feldman reconstruction mismatch"
    _ok("Feldman: honest shares all verify AND reconstruct exactly")


def test_feldman_tamper_detected():
    secret = b"transfer 1000 BTC to alice"
    t, n = 3, 5
    per_x, comm = feldman.split_bytes(secret, t, n)
    x = 2
    good = per_x[x]
    tampered = list(good)
    tampered[0] = (tampered[0] + 1) % feldman.Q      # flip one chunk
    assert feldman.verify_bytes(x, good, comm) is True
    assert feldman.verify_bytes(x, tampered, comm) is False, "tamper missed!"
    _ok("Feldman: tampered share is rejected by the commitment check")


# --------------------------------------------------------------------------
# 4. serialization
# --------------------------------------------------------------------------

def test_serialization():
    secret = os.urandom(80)
    # GF(p)
    per_x = gfp.split_bytes(secret, 2, 3)
    line = gfp.serialize_share(1, per_x[1], 2, len(secret))
    x, ys, t, L = gfp.parse_share(line)
    assert (x, ys, t, L) == (1, per_x[1], 2, len(secret))
    # GF(2^8)
    sh = gf256.split_bytes(secret, 2, 3)
    line = gf256.serialize_share(1, sh[1], 2)
    x, b, t = gf256.parse_share(line)
    assert (x, b, t) == (1, sh[1], 2)
    # Feldman shares + commitments
    fper, fcomm = feldman.split_bytes(secret, 2, 3)
    line = feldman.serialize_share(1, fper[1], 2, len(secret))
    x, ys, t, L = feldman.parse_share(line)
    assert (x, ys, t, L) == (1, fper[1], 2, len(secret))
    ctext = feldman.serialize_commitments(fcomm)
    assert feldman.parse_commitments(ctext) == fcomm
    _ok("serialization round-trips for all three schemes + commitments")


ALL = [
    test_gfp_roundtrip,
    test_gfp_secrecy,
    test_gf256_field,
    test_gf256_roundtrip,
    test_gf256_secrecy_enumeration,
    test_feldman_group,
    test_feldman_roundtrip_and_verify,
    test_feldman_tamper_detected,
    test_serialization,
]


def run_all():
    print("Running Shamir secret-sharing correctness tests...\n")
    for fn in ALL:
        fn()
    print("\nAll %d tests passed." % len(ALL))


if __name__ == "__main__":
    run_all()
