# Testing and verification

## Continuous integration

Every change runs all of this in CI, on Linux and Windows:

- **Unit and end-to-end tests** of every command, including the sales demos.
- **NIST test vectors:** ML-DSA-87, SLH-DSA-SHA2-128s and ML-KEM-1024 against NIST's official ACVP cases (`internal/acvp`), including the cases built to fail.
- **Independent proof check:** `tools/independent_verify.py` re-checks proofs from the standards with different code: asn1crypto for RFC 4998, and the OpenSSL 3.5+ command line for the RFC 3161 timestamp and both post-quantum signatures. It must accept genuine and renewed proofs and reject a changed file, a forged signature and the wrong key.
- **Fuzzing:** proof files, locked files, key files, HSM key addresses and the personal-data rules get random, mangled input. A crash, a mangled proof that verifies, a tampered locked file that opens to different content, or a personal number shown unmasked fails the build.
- **Crash test:** `qvault seal` is killed at different moments, including the instant it takes the chain lock; no leftover proof may verify for the wrong content, and the next seal must work without manual clean-up.
- **Scale test:** sealing, verifying, locking and unlocking 10,000 files, with time budgets; a large slowdown fails the build. Run bigger with `QVAULT_SCALE_FILES=1000000 go test ./cmd/qvault -run Scale -v -timeout 6h`.
- **Security scans:** govulncheck (known vulnerabilities in code we actually call) and CodeQL.

## Not done yet

An external cryptographic audit and a penetration test by an independent firm. Both are planned before any production release.

## Exhaustive checks

Besides unit, edge-case and end-to-end tests, two promises are checked **exhaustively on the real code** (bounded verification: every case in a class, for small sizes):

| Promise | What is checked | Result |
|---|---|---|
| A locked file opens to the original or not at all | Every truncation, every drop/reorder/repeat of chunks, every single-bit flip, for files of 1 to 4 chunks | 44,592 attacked files, none opened to anything else |
| A signed locked file opens only to the original, with a valid author signature | Every truncation and every drop/reorder/repeat of chunks, with the content/signature boundary at every position relative to a chunk boundary | 78,371 attacked files, none opened to anything else |
| The chain and its public-log anchors can't be rewritten, even with the sealing key | Every sequence of up to 4 seals from genuine, thief-built and forked chains | 7,380 chains, no counterexample |

Each checker is also run against a deliberately broken implementation and must find the planted bug, so a pass means something. Assumptions: the underlying primitives (AES-GCM, HPKE/ML-KEM, ML-DSA, SLH-DSA, SHA-384, the TSA and the public log) are secure.

```bash
go test ./...                                   # all tests; includes the Lock check (~10 s)
QVAULT_VERIFY=1 go test -run Verif ./internal/seal/ ./internal/lock/   # exhaustive chain and signed-file checks (~10 min)
```

## Performance

Measured by the scale test on GitHub-hosted CI runners (4 CPUs, December 2026), 10,000 files of 20 KB each, against a local timestamp service:

| Step | Linux | Windows |
|---|---|---|
| Seal 10,000 files | 1.0 s | 10.3 s |
| Verify one proof | 10 ms | 20 ms |
| Lock 10,000 files | 9.0 s | 1 min 48 s |
| Unlock 10,000 files | 6.5 s | 1 min 18 s |

Peak memory on Linux stayed under 60 MB for every step. Windows is slower because every new file is synced to disk and scanned by the antivirus; the cryptography is a small part of the time. Run it on your own hardware, at any size:

```bash
QVAULT_SCALE_FILES=1000000 go test ./cmd/qvault -run Scale -v -timeout 6h
```

---

[Back to the README](../README.md)
