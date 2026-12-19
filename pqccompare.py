#!/usr/bin/env python3
"""pqccompare: compare classical and post-quantum algorithm sizes.

Sizes are in bytes and come from the published standards
(FIPS 203 ML-KEM, FIPS 204 ML-DSA, RFC 7748, RFC 8032, SEC 2).
Standard library only. No cryptographic operations are performed.
"""
import argparse
import sys

KEM = {
    "X25519":      {"pq": False, "public_key": 32,   "ciphertext": 32},
    "ECDH P-256":  {"pq": False, "public_key": 65,   "ciphertext": 65},
    "ML-KEM-512":  {"pq": True,  "public_key": 800,  "ciphertext": 768},
    "ML-KEM-768":  {"pq": True,  "public_key": 1184, "ciphertext": 1088},
    "ML-KEM-1024": {"pq": True,  "public_key": 1568, "ciphertext": 1568},
}

SIG = {
    "Ed25519":     {"pq": False, "public_key": 32,   "signature": 64},
    "ECDSA P-256": {"pq": False, "public_key": 64,   "signature": 64},
    "RSA-2048":    {"pq": False, "public_key": 256,  "signature": 256},
    "RSA-3072":    {"pq": False, "public_key": 384,  "signature": 384},
    "ML-DSA-44":   {"pq": True,  "public_key": 1312, "signature": 2420},
    "ML-DSA-65":   {"pq": True,  "public_key": 1952, "signature": 3309},
    "ML-DSA-87":   {"pq": True,  "public_key": 2592, "signature": 4627},
}


def kem_exchange_bytes(name):
    """Bytes sent on the wire in one key exchange (key share + reply)."""
    a = KEM[name]
    return a["public_key"] + a["ciphertext"]


def sig_chain_bytes(name, certs=2):
    """Bytes for `certs` signed certificates plus one handshake signature.

    Each certificate carries one public key and one signature.
    """
    a = SIG[name]
    return certs * (a["public_key"] + a["signature"]) + a["signature"]


def ratio(value, base):
    return value / base


def table(rows, headers):
    widths = [max(len(str(r[i])) for r in [headers] + rows) for i in range(len(headers))]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    out = [line, "  ".join("-" * w for w in widths)]
    for r in rows:
        out.append("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)))
    return "\n".join(out)


def report(certs=2):
    base_k = kem_exchange_bytes("X25519")
    krows = []
    for n, a in KEM.items():
        t = kem_exchange_bytes(n)
        krows.append([n, "yes" if a["pq"] else "no", a["public_key"],
                      a["ciphertext"], t, "x%.0f" % ratio(t, base_k)])
    base_s = sig_chain_bytes("Ed25519", certs)
    srows = []
    for n, a in SIG.items():
        t = sig_chain_bytes(n, certs)
        srows.append([n, "yes" if a["pq"] else "no", a["public_key"],
                      a["signature"], t, "x%.0f" % ratio(t, base_s)])
    out = ["Key exchange (bytes)",
           table(krows, ["algorithm", "post-quantum", "public key", "ciphertext",
                         "total", "vs X25519"]),
           "",
           "Signatures, chain of %d certificates + 1 handshake signature (bytes)" % certs,
           table(srows, ["algorithm", "post-quantum", "public key", "signature",
                         "total", "vs Ed25519"])]
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(description="Compare classical and post-quantum sizes")
    p.add_argument("--certs", type=int, default=2,
                   help="certificates in the chain (default 2)")
    args = p.parse_args(argv)
    if args.certs < 1:
        print("error: --certs must be at least 1", file=sys.stderr)
        return 2
    print(report(args.certs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
