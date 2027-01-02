# Q-Vault

**Quantum-safe proof and secrecy for documents that must stay trusted for decades.**

[![CI](https://github.com/manas-vamsi/Q-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/manas-vamsi/Q-vault/actions/workflows/ci.yml)
[![CodeQL](https://github.com/manas-vamsi/Q-vault/actions/workflows/codeql.yml/badge.svg)](https://github.com/manas-vamsi/Q-vault/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/manas-vamsi/Q-vault)](https://github.com/manas-vamsi/Q-vault/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/manas-vamsi/Q-vault)](go.mod)

Q-Vault gives every document a small proof file that shows, years later, that the document existed on a given date and that not one byte has changed since. It also encrypts and shares files so that only the intended people can read them. Both use the post-quantum algorithms standardised by NIST, so the proof and the secrecy hold even after quantum computers break RSA and ECDSA.

Your documents never leave your machines. Proofs follow open standards, and anyone can check one offline, without an account and without us.

> **Status:** early development (v0.1). Formats may still change. An external cryptographic audit has not been done yet; see [Security](#security).

## Contents

- [Why](#why)
- [What it does](#what-it-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Features](#features)
- [Design principles](#design-principles)
- [Testing and performance](#testing-and-performance)
- [Security](#security)
- [Roadmap](#roadmap)
- [Standards](#standards)
- [Glossary](#glossary)
- [License](#license)

## Why

Most digitally signed documents rely on **RSA or ECDSA**. That creates three problems:

1. **Signatures stop being provable over time.** Certificates expire within a few years, and Certifying Authorities can be distrusted or shut down. After that, it is hard to show that a signature was valid on the day it was made.
2. **Trust now, forge later.** A large quantum computer running Shor's algorithm could forge RSA and ECDSA signatures, so old signatures could no longer tell real documents from fakes.
3. **Harvest now, decrypt later.** Files shared today using RSA or elliptic-curve key exchange can be recorded now and decrypted once quantum computers exist.

Contracts, land records, employee records and regulated records often have to stay provable, and private, for **30 to 100 years**.

## What it does

| Module | Purpose | Cryptography |
|---|---|---|
| **Seal** | **Proof.** The document existed at time T, its signature was valid at T, and it is unchanged. | SHA-384, Merkle trees, hybrid **SLH-DSA (FIPS 205) + ML-DSA-87 (FIPS 204)** signatures, RFC 3161 timestamps, RFC 4998 Evidence Records |
| **Lock** | **Secrecy.** Only authorised people can read the document, now and after quantum computers. | **AES-256-GCM** per file, file key wrapped per person with **HPKE (RFC 9180)** over hybrid **ML-KEM-1024 (FIPS 203) + P-384** |

### How Seal works

```
Signed documents (PDF/PAdES, XML, any file)
 1. VALIDATE  check the existing signature and certificate chain now, and keep that evidence
 2. HASH      compute a SHA-384 fingerprint of each document (the document never leaves your system)
 3. MERKLE    combine many fingerprints into a single root
 4. SEAL      sign the root with SLH-DSA + ML-DSA (hybrid), with a trusted timestamp
 5. EVIDENCE  write a small proof file for each document (RFC 4998 Evidence Record)
 6. RENEW     add a fresh timestamp every few years, or when an algorithm weakens
 7. VERIFY    check a proof offline with the open-source verifier, no account needed
```

One post-quantum signature covers a whole batch, so large post-quantum signatures add almost nothing per document.

## Install

Ready-made programs are on the [Releases page](https://github.com/manas-vamsi/Q-vault/releases).

| System | File |
|---|---|
| Windows (most PCs) | `qvault_<version>_windows_amd64.zip` |
| Windows on ARM | `qvault_<version>_windows_arm64.zip` |
| macOS, Apple chip (M1 and later) | `qvault_<version>_darwin_arm64.tar.gz` |
| macOS, Intel chip | `qvault_<version>_darwin_amd64.tar.gz` |
| Linux | `qvault_<version>_linux_amd64.tar.gz` (or `_arm64`) |
| Any browser, offline | `qvault-verifier.html`: checks proofs without installing anything |

Unpack the file and run `qvault version`. Checking PDF signatures and reading PDFs also needs Python with pyHanko and pypdf (see [Build from source](#build-from-source)); everything else needs nothing extra.

**Check your download.** Every file is listed with its SHA-256 fingerprint in `SHA256SUMS`, and GitHub records signed proof of which code built it:

```bash
sha256sum -c SHA256SUMS --ignore-missing              # Windows PowerShell: Get-FileHash <file>
gh attestation verify <file> -R manas-vamsi/Q-vault   # proves GitHub built it from this repository
```

The programs are not yet signed with an Apple or Microsoft certificate, so the first run shows a warning. On Windows choose *More info → Run anyway*; on macOS run `xattr -d com.apple.quarantine qvault` once.

### Docker

The image includes Python and pyHanko, so PDF checks work with nothing else installed. It runs as a non-root user and only sees the folder you mount at `/work`.

```bash
docker run --rm -it -v "$PWD:/work" ghcr.io/manas-vamsi/qvault:latest seal -tsa http://timestamp.digicert.com documents
docker run --rm -v "$PWD:/work" ghcr.io/manas-vamsi/qvault:latest verify deed.pdf qvault-proofs/deed.pdf.<batch>.ers
```

`-it` lets you type the key's passphrase.

### Build from source

Needs Go 1.27 or later. PDF signature checks and PDF reading need Python with the packages in `requirements.txt`, installed in a virtual environment (the helper runs Python in isolated mode, so `pip --user` installs are not seen).

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt   # Windows: .venv/Scripts/pip
export QVAULT_PYTHON=.venv/bin/python                                 # Windows: .venv/Scripts/python
go build -o qvault ./cmd/qvault
```

## Quick start

**Prove a folder of documents:**

```bash
qvault keygen                                      # qvault.key (secret, passphrase-protected) and qvault.pub
qvault seal -tsa http://timestamp.digicert.com ./documents
qvault verify ./documents/deed.pdf qvault-proofs/deed.pdf.<batch>.ers
```

**Keep the record of batches honest:**

```bash
qvault publish                                     # fix the chain head in the public Rekor log (only a hash is sent)
qvault verify-chain                                # check that no past batch was removed or rewritten
qvault renew -tsa http://timestamp.digicert.com qvault-proofs   # every few years, before the date verify shows
```

**Keep files secret, and share them:**

```bash
qvault lock-keygen -dir keys                       # lock.key (secret) and lock.pub (share it)
qvault lock -to keys/lock.pub ./hr-records         # writes qvault-locked/...qvlock
qvault share -key keys/lock.key -to auditor.pub qvault-locked/payroll/ravi.txt.qvlock
qvault unlock -key keys/lock.key qvault-locked
```

Notes:

- `-tsa` takes a trusted date from any RFC 3161 Time-Stamp Authority. Only a hash is sent. `verify` checks the timestamp against the system trust store, or against `-tsa-roots <folder>`.
- `-trust <folder>` names the root certificates you accept for PDF signatures (for example the CCA India roots). Without it, PDF signatures are still checked for integrity but reported as not trusted. `-no-pdf-check` skips PDF checks.
- `qvault` with no arguments lists every command and option.

## Features

### Seal: proof that lasts

- **Standard proofs.** Each proof is an RFC 4998 Evidence Record (`.ers`). Any ERS tool can check the path from document to timestamp; Q-Vault also checks its post-quantum seal.
- **Existing signatures are checked first.** A PDF's signature, certificate chain and trust are checked at sealing time, and the result is bound into the seal. A document whose certificate later expires stays provable.
- **A chain of batches.** Every batch links to the one before it, and chain heads can be published to a public append-only log (Sigstore Rekor) with receipts that verify offline. A removed or rewritten batch shows.
- **Renewal.** `qvault renew` adds a fresh timestamp over the newest one, and `verify` shows the date to renew by.
- **Key IDs.** `keygen`, `verify` and the browser verifier show a key ID that covers both halves of the hybrid key, for checking by phone or in person that a public key really belongs to its owner.

### Lock: secrecy and sharing

- Each file has its own key. A locked file opens to the original or not at all.
- Share a file with one more person without re-encrypting it; remove access with `qvault revoke`, which re-encrypts for exactly the people you keep.
- Optional author signatures (`lock -sign`, `unlock -author`) prove who locked a file.
- Signed receipts: the receiver seals what they opened with their own key, proving what they received and when.

Details and safety rules: [docs/lock.md](docs/lock.md).

### Find sensitive files

`qvault scan -lock-to hr-lock.pub ./hr-files` reads each file on your machine (text, HTML/XML, Word `.docx`, and PDFs) and decides what to lock.

- Personal data (Aadhaar with its checksum, PAN, UAN, bank account, IFSC, passport, mobile, email) is found by exact rules and only ever printed masked.
- The document type (offer letter, payslip, KYC, medical record and others) comes from a small model built into the program. Nothing is sent anywhere.
- A file is locked if it holds a strong identifier, is a sensitive type, or cannot be read or classified with confidence. The model knows English templates only and can be wrong; unclear files are locked, never skipped.

### Activity log

With `QVAULT_AUDIT_DIR` set, every run records who ran it, on which machine, from where, what it did and whether it worked, including each file opened and the key that opened it.

- Tamper-evident: lines are hash-chained, and sealed checkpoints catch deleted or shortened log files.
- No log, no access: if the log cannot be written, files are not opened.
- `qvault audit alerts` reports repeated failures, mass unlocking, access outside working hours, documents that fail verification and log tampering.
- Plain JSON lines that Splunk, Sentinel, Wazuh and similar tools read directly. The log stays on your machines.

Details and limits: [docs/activity-log.md](docs/activity-log.md).

### Dashboard and API

A small web page and HTTP API that run on your own server, next to your files. They read the records `qvault` already writes and run the `qvault` program for every check; they hold no cryptography and no database.

```bash
pip install -r dashboard/requirements.txt
export QVAULT_HOME=/srv/qvault            # the folder with qvault.pub, qvault.chain and qvault-proofs
export QVAULT_AUDIT_DIR=/srv/qvault-log   # optional: shows the activity log and alerts
python dashboard/app.py                   # http://127.0.0.1:8787, prints an access token
```

- The page shows how much is sealed, each batch, alerts and the activity log, and checks a document you pick against its proof.
- Every API call needs the access token (`Authorization: Bearer ...`). Set your own with `QVAULT_API_TOKEN` (32 characters or more).
- It listens on this machine only. To reach it from other machines, put your own HTTPS reverse proxy in front.
- The page loads nothing from the internet.

| Call | What it does |
|---|---|
| `GET /api/summary` | Documents sealed, batches, last seal time |
| `GET /api/batches` | The register of batches, newest first |
| `GET /api/proofs?name=offer.pdf` | Proof files held for a sealed file |
| `PUT /api/verify?name=offer.pdf` | Send the file's bytes as the body; answers whether it matches its proof |
| `GET /api/events` | Activity log, newest first (`user`, `action`, `result`, `limit`) |
| `GET /api/alerts` | Suspicious patterns in the last 24 hours, from `qvault audit alerts` |
| `POST /api/check/register`, `POST /api/check/log` | Full check of the chain, or of the activity log |
| `POST /api/seal` | Seal a folder. Off unless `QVAULT_SEAL_FOLDERS` (a JSON list of named folders, e.g. `{"hr": "/srv/hr"}`) and `QVAULT_TSA_URL` are set; callers can pick only from that list |

Limits: one shared access token and no user accounts or roles yet; the activity log records the account the dashboard runs as, not the person using the page; not yet in the Docker image.

### Key storage: key file, cloud KMS or HSM

Private keys are passphrase-protected files by default (Argon2id + AES-256-GCM). For production, the sealing key's halves can live in **AWS KMS**, **Google Cloud KMS** or an on-premise **PKCS#11 3.2 HSM**, and Lock keys in AWS KMS. Keys never leave the key store, every signature it returns is verified before use, and the halves can be split across providers so that no single one can produce a seal.

Setup, permissions and what has been tested: [docs/key-storage.md](docs/key-storage.md).

### Browser verifier

`qvault-verifier.html` is a single page (Go compiled to WebAssembly) that checks a document, its `.ers` proof and the sealer's `qvault.pub` offline in any modern browser. Nothing is uploaded. It trusts DigiCert's timestamp root by default; other roots can be added on the page. Build it with `go run ./cmd/mkverifier`.

### Demos

Both run from the repository root with the `.venv` Python and a built `qvault`, and write to a new folder.

| Demo | Shows |
|---|---|
| `python demo/forged_deed_demo.py` | A sale deed signed with RSA-2048 and sealed, then a second deed forged with the same RSA key (RSA broken in the future). A standard PDF signature check accepts both; `qvault verify` accepts only the genuine one. |
| `python demo/hr_records_demo.py --pause` | An employee folder is scanned, the sensitive files are locked for HR, and everything is sealed. An edited offer letter fails verification while the original passes, and only HR's key opens the locked files. |

## Design principles

- **Documents never leave your infrastructure.** Only hashes, and for Lock only wrapped keys, are ever processed outside it.
- **Open standards only:** NIST FIPS 203/204/205, IETF RFC 4998, RFC 3161 and RFC 9180, ETSI PAdES. No blockchain and no proprietary formats. Anyone can verify a proof without us.
- **Hybrid cryptography.** Two independent algorithms protect every seal and every wrapped key. Security holds as long as either one holds.
- **Crypto agility.** Evidence can be renewed under new algorithms as standards change.
- **No home-made cryptography.** Only vetted libraries: the Go standard library (`crypto/mldsa`, `crypto/mlkem`, `crypto/hpke`, SHA-384, AES-GCM, X.509) and [Cloudflare CIRCL](https://github.com/cloudflare/circl) for SLH-DSA. PDF signatures are validated with [pyHanko](https://github.com/MatthiasValvekens/pyHanko).

## Testing and performance

Every change runs the following on Linux and Windows:

| Check | What it shows |
|---|---|
| NIST test vectors | ML-DSA-87, SLH-DSA and ML-KEM-1024 match NIST's official ACVP cases, including the cases built to fail |
| Independent proof check | Proofs are re-checked with different software (asn1crypto and the OpenSSL command line): genuine ones pass; a changed file, a forged signature and the wrong key fail |
| Fuzzing | Mangled proofs, locked files, keys and inputs never crash the program, never verify, and never open to different content |
| Exhaustive checks | Every truncation, reordering and bit flip of small locked files, and every chain of up to 4 seals: over 130,000 attacked cases, no counterexample |
| Crash test | `seal` is killed at different moments: no wrong proof verifies, and the next run works without clean-up |
| Scale test | 10,000 files sealed, verified, locked and unlocked within time budgets |
| Security scans | govulncheck and CodeQL |

Speed on a 4-CPU CI machine, 10,000 files of 20 KB:

| Step | Linux | Windows |
|---|---|---|
| Seal 10,000 files | 1.0 s | 10.3 s |
| Verify one proof | 10 ms | 20 ms |
| Lock 10,000 files | 9.0 s | 1 min 48 s |
| Unlock 10,000 files | 6.5 s | 1 min 18 s |

Method, assumptions and how to run these yourself: [docs/testing.md](docs/testing.md).

## Security

- Report a vulnerability privately: see [SECURITY.md](SECURITY.md).
- **Not yet done:** an external cryptographic audit and an independent penetration test. Both are planned before any production release.
- **Not yet tested** against real AWS and Google Cloud accounts or a hardware HSM (tests use emulated services and SoftHSM).
- **Known limits:**
  - Someone who steals both the sealing key and the local chain files can rebuild the chain, but only with today's dates. Proofs already handed out, and the public-log receipts, expose it. Keep copies of the receipts off the machine.
  - Revoking access cannot take back copies that were already opened or saved.
  - Someone with full control of a machine can stop the activity log before acting. Frequent sealed checkpoints and an off-machine copy shrink that window.
- Q-Vault limits the damage of a breach (stolen files are unreadable, changes are provable). It does not replace access control, patching or backups.

## Roadmap

Done:

- [x] Seal: Merkle batching, hybrid SLH-DSA + ML-DSA-87 signatures, RFC 3161 timestamps, RFC 4998 proofs
- [x] PDF signature check before sealing, bound into the seal
- [x] Seal chain, public-log anchoring (Sigstore Rekor) and timestamp renewal
- [x] Lock: encryption, sharing, revocation, author signatures, signed receipts
- [x] Passphrase-protected keys; sealing keys in AWS KMS, Google Cloud KMS and PKCS#11 3.2 HSMs; Lock keys in AWS KMS
- [x] Local document scan for personal data and sensitive document types
- [x] Offline browser verifier
- [x] Tamper-evident activity log with sealed checkpoints and alerts
- [x] Local dashboard and HTTP API (first version)

Next:

- [ ] External cryptographic audit and penetration test
- [ ] Tests against real AWS and Google Cloud accounts and a hardware HSM
- [ ] Online revocation checks (OCSP/CRL) and full long-term validation of PDF signatures
- [ ] Hash-tree renewal (RFC 4998 section 5.3) and scheduled renewal reminders
- [ ] Connectors (Google Drive, Microsoft 365, Zoho and others)
- [ ] Dashboard user accounts and roles

## Standards

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): SLH-DSA
- [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998): Evidence Record Syntax (ERS)
- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161): Time-Stamp Protocol
- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180): Hybrid Public Key Encryption (HPKE)
- ETSI EN 319 142: PAdES

## Glossary

- **PQC:** post-quantum cryptography, algorithms designed to resist quantum computers.
- **ML-KEM, ML-DSA, SLH-DSA:** NIST's post-quantum standards for key exchange, lattice-based signatures and hash-based signatures.
- **Hybrid:** two independent algorithms used together, so one failing does not break the protection.
- **Merkle tree:** a tree of hashes where one root fingerprint commits to many documents.
- **Evidence Record (RFC 4998):** a standard proof that data existed at a point in time and has not changed.
- **Time-Stamp Authority (TSA):** an independent service that signs a hash together with the current time.
- **PAdES:** the PDF advanced electronic signature format.

## License

No license has been chosen yet. Until one is published, all rights are reserved. Please open an issue if you would like to use or contribute to the project.
