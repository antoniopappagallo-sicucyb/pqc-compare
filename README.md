# pqc-compare

A small tool that shows how much bigger post-quantum cryptography is
compared with the classical algorithms used today.

It prints two tables:

- **Key exchange**: X25519 and ECDH P-256 against ML-KEM-512/768/1024.
- **Signatures**: Ed25519, ECDSA P-256 and RSA against ML-DSA-44/65/87,
  for a chain of certificates plus one handshake signature.

Sizes are in bytes and come from the standards: FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA), RFC 7748, RFC 8032 and SEC 2. The tool does not run any
cryptography. It is a quick way to see the cost of moving a protocol,
especially a constrained device, to post-quantum algorithms.

## Use

```
python3 pqccompare.py
python3 pqccompare.py --certs 3
```

Python 3.8 or newer. No dependencies.

## Tests

```
python3 -m pytest
```

## Why it matters

Larger keys and signatures mean larger handshakes. On small embedded
devices this affects memory, bandwidth and the time to connect. The
numbers help decide what to plan for.

## Limits

Only sizes are compared. Speed, memory use and security levels are not
measured. Real protocols add their own headers.

## License

MIT.
