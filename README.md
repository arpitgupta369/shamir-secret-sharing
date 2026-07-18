# Shamir Secret Sharing (with Feldman VSS)

**Split a secret into `n` shares so that any `t` reconstruct it and any `t-1` learn nothing -- three field constructions plus verifiable sharing.**

## Background / why this project

Shamir's `(t, n)` threshold scheme is a cornerstone of **information-theoretic security**: a secret is encoded as the constant term of a random degree-`t-1` polynomial, so any `t` shareholders can interpolate it back while any `t-1` of them face a value that is *uniformly distributed* -- their shares carry **zero information**, no matter how much compute they have. This repository implements three complementary constructions -- a large prime field `GF(p)`, the byte-wise Rijndael field `GF(2^8)` (the split style used by `ssss` and HashiCorp Vault), and **Feldman Verifiable Secret Sharing**, which adds cryptographic commitments so a shareholder can detect a tampered or malicious share. It is inspired by the research areas of Prof. Rei Safavi-Naeini's Information Security Lab at the University of Calgary (secret sharing sits squarely in her work on information-theoretic security); it is an independent educational implementation and is not affiliated with or endorsed by her.

## How it works

**Polynomial sharing (GF(p)).** Pick a prime field `GF(p)`. To share a secret `s`, sample a random polynomial

```
f(x) = s + a_1*x + a_2*x^2 + ... + a_{t-1}*x^{t-1}   (mod p)
```

with `a_1 .. a_{t-1}` drawn from a CSPRNG. Share `i` is the point `(i, f(i))` for `i = 1..n`. Given any `t` points, Lagrange interpolation recovers `f`, and in particular `f(0) = s`:

```
s = f(0) = sum_i  y_i * prod_{j!=i} ( -x_j / (x_i - x_j) )   (mod p)
```

With only `t-1` points, for **every** candidate `s'` there is exactly one consistent polynomial -- so the secret is information-theoretically hidden. This repo uses `p = 2^521 - 1` (the Mersenne prime M521) and chunks byte secrets into 64-byte (512-bit) field elements.

**Byte-wise sharing (GF(2^8)).** The same construction is run **independently per byte** over the AES field `GF(2^8)` (reduction polynomial `x^8 + x^4 + x^3 + x + 1 = 0x11B`). Share indices are distinct nonzero bytes. The advantage: shares are exactly the same length as the secret (no chunking / no expansion).

**Feldman VSS.** Plain Shamir cannot detect a corrupted share. Feldman VSS works in a subgroup of `Z_p^*` of prime order `q` (here `p = 2q+1` is a documented 512-bit safe prime and `g = 4` is an order-`q` generator). The dealer publishes commitments to every coefficient:

```
C_j = g^{a_j} mod p     (j = 0 .. t-1)
```

A shareholder with `(i, y)` checks

```
g^y  ==  prod_{j=0}^{t-1}  C_j^{ (i^j) }   (mod p)
```

which holds **iff** `y = f(i)`. Any tampering breaks the equation, so a bad share is caught before it can poison reconstruction. (The commitments' hiding rests on discrete-log hardness -- a *computational* assumption -- while secrecy from `< t` shares remains information-theoretic.)

## Features

- Shamir `(t, n)` over **`GF(2^521 - 1)`** with arbitrary-length byte secrets (chunked into field elements).
- Byte-wise Shamir over **`GF(2^8)`** (Rijndael field) with no share expansion.
- **Feldman VSS**: coefficient commitments, per-share verification, tamper detection.
- Cryptographically secure randomness (`secrets.randbelow`) for all coefficients -- never the `random` module.
- Self-describing text share format and a `split` / `combine` / `verify` CLI.
- A `demo` / test-suite proving: any `t` shares reconstruct exactly, `t-1` reveal nothing (by field enumeration and by consistency argument), and VSS catches a tampered share.

## Tech stack

- **Python 3.8+**, standard library only (`secrets`, integer arithmetic, `pow` with modular inverse). No third-party dependencies.

## Installation

```bash
git clone https://github.com/arpitgupta369/shamir-secret-sharing.git
cd shamir-secret-sharing
python --version          # 3.8 or newer
# no dependencies to install
```

## Usage

Run the correctness suite:

```bash
python sss.py demo
```

```
Running Shamir secret-sharing correctness tests...

  [PASS] GF(p): all C(5,3)=10 threshold subsets reconstruct 200-byte secret
  [PASS] GF(p): 2 shares leave a0 unconstrained (any secret is consistent)
  [PASS] GF(2^8): multiplicative inverses correct for all 255 nonzero elements
  [PASS] GF(2^8): all 10 threshold subsets reconstruct; shares == secret length
  [PASS] GF(2^8): one share (t=2) is consistent with all 256 secrets uniformly
  [PASS] Feldman: g=4 generates the prime-order-q subgroup of Z_p^*
  [PASS] Feldman: honest shares all verify AND reconstruct exactly
  [PASS] Feldman: tampered share is rejected by the commitment check
  [PASS] serialization round-trips for all three schemes + commitments

All 9 tests passed.
```

Split a secret (3-of-5) and reconstruct from any 3 shares:

```bash
python sss.py split --scheme gfp --secret "Himalayan gold reserve key" -t 3 -n 5 > shares.txt
python sss.py combine --share "$(sed -n 1p shares.txt)" \
                      --share "$(sed -n 3p shares.txt)" \
                      --share "$(sed -n 5p shares.txt)"
```

```
hex : 48696d616c6179616e20676f6c642072657365727665206b6579
text: Himalayan gold reserve key
```

Verifiable sharing with tamper detection:

```bash
python sss.py split --scheme feldman --secret "master signing key" -t 3 -n 5 --out out
python sss.py verify --share-file out/share_2.txt --commitments out/commitments.txt
# -> VALID   -- share x=2 is consistent with the commitments

# flip one byte of the share, then re-verify:
python sss.py verify --share-file out/share_2.txt --commitments out/commitments.txt
# -> INVALID -- share x=2 is INCONSISTENT (tampered or corrupt)
```

The `gf256` scheme keeps shares the same length as the secret:

```bash
python sss.py split --scheme gf256 --secret "correct horse battery" -t 2 -n 4
```

## Project structure

```
shamir-secret-sharing/
|-- gfp.py         # Shamir over GF(2^521 - 1): int + byte-chunk API, serialization
|-- gf256.py       # byte-wise Shamir over Rijndael GF(2^8)
|-- feldman.py     # Feldman VSS: commitments, verify, tamper detection
|-- sss.py         # CLI: split / combine / verify / demo
|-- tests.py       # correctness suite (reconstruction, secrecy, tamper)
|-- README.md
|-- LICENSE
`-- .gitignore
```

## Security disclaimer

This is an **educational / research implementation** built to illustrate the mathematics of threshold secret sharing and verifiable secret sharing. It is **NOT constant-time and NOT side-channel hardened** (the modular and `GF(2^8)` arithmetic is data-dependent), it has **not been audited**, and it **must NOT be used to protect real secrets or in production**. Share transport, authentication, and dealer trust are out of scope. For real deployments use vetted, reviewed libraries such as **libsodium**, **PyCryptodome**, HashiCorp **Vault**'s sharing, or **liboqs**.

---

Built by **Arpit Gupta** — [GitHub](https://github.com/arpitgupta369) · [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
