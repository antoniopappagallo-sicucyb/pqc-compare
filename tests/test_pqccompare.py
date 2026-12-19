import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pqccompare as p


def test_kem_total():
    assert p.kem_exchange_bytes("ML-KEM-768") == 1184 + 1088
    assert p.kem_exchange_bytes("X25519") == 64


def test_sig_chain():
    assert p.sig_chain_bytes("Ed25519", 2) == 2 * 96 + 64
    assert p.sig_chain_bytes("ML-DSA-65", 2) == 2 * (1952 + 3309) + 3309


def test_pq_is_bigger():
    assert p.kem_exchange_bytes("ML-KEM-768") > p.kem_exchange_bytes("X25519")
    assert p.sig_chain_bytes("ML-DSA-44") > p.sig_chain_bytes("RSA-3072")


def test_report_and_cli(capsys):
    assert p.main(["--certs", "3"]) == 0
    out = capsys.readouterr().out
    assert "ML-KEM-768" in out and "ML-DSA-65" in out
    assert p.main(["--certs", "0"]) == 2
