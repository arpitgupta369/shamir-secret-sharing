"""Command-line interface for Shamir secret sharing.

Subcommands
-----------
  split    split a secret into n shares with threshold t
  combine  reconstruct a secret from >= t shares
  verify   check a Feldman share against its published commitments
  demo     run the full correctness test-suite

Schemes: gfp (GF(2**521-1)), gf256 (Rijndael GF(2^8)), feldman (VSS).

Educational implementation -- see README security disclaimer.
"""

import argparse
import os
import sys

import gfp
import gf256
import feldman
import tests


# --- helpers ---------------------------------------------------------------

def _load_secret(args):
    if args.secret is not None:
        return args.secret.encode("utf-8")
    if args.secret_hex is not None:
        return bytes.fromhex(args.secret_hex)
    if args.secret_file is not None:
        with open(args.secret_file, "rb") as fh:
            return fh.read()
    raise SystemExit("provide --secret, --secret-hex or --secret-file")


def _read_share_lines(args):
    lines = list(args.share or [])
    if args.in_file:
        with open(args.in_file, "r", encoding="ascii") as fh:
            lines += [ln.strip() for ln in fh if ln.strip()
                      and not ln.startswith("FVSS-COMMIT")]
    if not lines:
        raise SystemExit("provide shares with --share or --in")
    return lines


# --- split -----------------------------------------------------------------

def cmd_split(args):
    secret = _load_secret(args)
    t, n = args.t, args.n
    lines = []
    commit_text = None

    if args.scheme == "gfp":
        per_x = gfp.split_bytes(secret, t, n)
        lines = [gfp.serialize_share(x, per_x[x], t, len(secret))
                 for x in per_x]
    elif args.scheme == "gf256":
        sh = gf256.split_bytes(secret, t, n)
        lines = [gf256.serialize_share(x, sh[x], t) for x in sh]
    elif args.scheme == "feldman":
        per_x, comm = feldman.split_bytes(secret, t, n)
        lines = [feldman.serialize_share(x, per_x[x], t, len(secret))
                 for x in per_x]
        commit_text = feldman.serialize_commitments(comm)

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        for i, line in enumerate(lines, 1):
            path = os.path.join(args.out, "share_%d.txt" % i)
            with open(path, "w", encoding="ascii") as fh:
                fh.write(line + "\n")
        if commit_text is not None:
            with open(os.path.join(args.out, "commitments.txt"), "w",
                      encoding="ascii") as fh:
                fh.write(commit_text + "\n")
        print("wrote %d shares to %s (scheme=%s, t=%d, n=%d)"
              % (len(lines), args.out, args.scheme, t, n))
    else:
        for line in lines:
            print(line)
        if commit_text is not None:
            print(commit_text)


# --- combine ---------------------------------------------------------------

def cmd_combine(args):
    lines = _read_share_lines(args)
    tag = lines[0].split("|", 1)[0]

    if tag == "GFP":
        parsed = [gfp.parse_share(ln) for ln in lines]
        L = parsed[0][3]
        shares = {x: ys for x, ys, _, _ in parsed}
        secret = gfp.combine_bytes(shares, L)
    elif tag == "GF256":
        parsed = [gf256.parse_share(ln) for ln in lines]
        shares = {x: b for x, b, _ in parsed}
        secret = gf256.combine_bytes(shares)
    elif tag == "FVSS":
        parsed = [feldman.parse_share(ln) for ln in lines]
        L = parsed[0][3]
        shares = {x: ys for x, ys, _, _ in parsed}
        secret = feldman.combine_bytes(shares, L)
    else:
        raise SystemExit("unrecognized share format: %r" % tag)

    _emit_secret(secret)


def _emit_secret(secret):
    print("hex : " + secret.hex())
    try:
        text = secret.decode("utf-8")
        if text.isprintable():
            print("text: " + text)
    except UnicodeDecodeError:
        pass


# --- verify (Feldman VSS) --------------------------------------------------

def cmd_verify(args):
    with open(args.share_file, "r", encoding="ascii") as fh:
        line = fh.readline().strip()
    with open(args.commitments, "r", encoding="ascii") as fh:
        comm = feldman.parse_commitments(fh.read())
    x, ys, t, L = feldman.parse_share(line)
    if feldman.verify_bytes(x, ys, comm):
        print("VALID   -- share x=%d is consistent with the commitments" % x)
        return 0
    print("INVALID -- share x=%d is INCONSISTENT (tampered or corrupt)" % x)
    return 2


# --- argument parsing ------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="sss", description="Shamir threshold secret sharing (educational)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("split", help="split a secret into shares")
    sp.add_argument("--scheme", choices=["gfp", "gf256", "feldman"],
                    default="gfp")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--secret", help="secret as UTF-8 text")
    g.add_argument("--secret-hex", dest="secret_hex", help="secret as hex")
    g.add_argument("--secret-file", dest="secret_file", help="secret from file")
    sp.add_argument("-t", type=int, required=True, help="threshold")
    sp.add_argument("-n", type=int, required=True, help="number of shares")
    sp.add_argument("--out", help="write shares to this directory")
    sp.set_defaults(func=cmd_split)

    cp = sub.add_parser("combine", help="reconstruct a secret from shares")
    cp.add_argument("--share", action="append", help="a share line (repeatable)")
    cp.add_argument("--in", dest="in_file", help="file with one share per line")
    cp.set_defaults(func=cmd_combine)

    vp = sub.add_parser("verify", help="verify a Feldman share vs commitments")
    vp.add_argument("--share-file", dest="share_file", required=True)
    vp.add_argument("--commitments", required=True)
    vp.set_defaults(func=cmd_verify)

    dp = sub.add_parser("demo", help="run the correctness test-suite")
    dp.set_defaults(func=lambda a: tests.run_all())

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    rc = args.func(args)
    return 0 if rc is None else rc


if __name__ == "__main__":
    sys.exit(main())
