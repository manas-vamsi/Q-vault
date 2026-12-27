# Q-Vault

**Quantum-safe proof and secrecy for documents that must stay trusted for decades.**

Q-Vault seals signed documents (contracts, land records, court orders, compliance records) with post-quantum cryptography. You can then prove, years later, that a document existed, that its signature was valid when sealed, and that not one byte has changed. This holds even after quantum computers break RSA and ECDSA.

> **Status:** early development. APIs and formats may still change.

---

## Why

Most digitally signed documents today rely on **RSA or ECDSA**. That creates three problems:

1. **Signatures stop being provable over time.** Certificates expire, and Certifying Authorities can be distrusted or shut down. After that, it is hard to show that a signature was valid on the day it was made.
2. **Trust now, forge later.** A large quantum computer running Shor's algorithm could forge RSA/ECDSA signatures, so old signatures could no longer tell real documents from fakes.
3. **Harvest now, decrypt later.** Files shared today using RSA/ECC key exchange can be recorded now and decrypted once quantum computers exist.

Land records, contracts and regulated records often have to stay provable for **30 to 100 years**.

---

## What it does

| Module | Purpose | Cryptography |
|---|---|---|
| 🔏 **Seal** | **Proof:** the document existed at time T, its signature was valid at T, and it is unchanged | SHA-384, Merkle trees, **SLH-DSA (FIPS 205) + ML-DSA (FIPS 204)**, RFC 4998 Evidence Records |
| 🔐 **Lock** | **Secrecy:** only authorised people can read the document, now and after quantum | **AES-256-GCM** per file (chunked, tamper-evident), file key wrapped per person with **HPKE (RFC 9180) + hybrid ML-KEM-1024 (FIPS 203) + P-384** |

### How Seal works

```
Signed documents (PDF/PAdES, XML, any file)
 1. VALIDATE  verify the existing signature, certificate chain and revocation now, and keep that evidence
 2. HASH      compute a SHA-384 fingerprint of each document (the document never leaves your system)
 3. MERKLE    combine many fingerprints into a single root
 4. SEAL      sign the root with SLH-DSA + ML-DSA (hybrid), plus a timestamp
 5. EVIDENCE  write a small proof file for each document (RFC 4998 Evidence Record)
 6. RENEW     re-seal periodically, or when an algorithm weakens
 7. VERIFY    check a proof offline with the open-source verifier, no account needed
```

One post-quantum signature covers a whole batch. So large PQC signatures add almost nothing per document.

---

## Design principles

- **Documents never leave your infrastructure.** Only hashes, and later only wrapped keys, are processed outside it.
- **Open standards only:** NIST FIPS 203/204/205, IETF RFC 4998, RFC 3161, ETSI PAdES. No blockchain, no proprietary formats. Anyone can verify a proof without us.
- **Hybrid cryptography:** classical and post-quantum algorithms together. Security holds as long as either one holds.
- **Crypto agility:** algorithms and parameter sets are configuration, not hard-coded. Evidence can be renewed under new algorithms.
- **No home-made cryptography.** We use only vetted libraries, with an external audit planned before any production release.

---

## Tech stack

| Layer | Technology |
|---|---|
| Core engine, CLI, agent, verifier | **Go** (1.24+) |
| Cryptography | Go standard library (`crypto/mldsa`, `crypto/hpke` with ML-KEM, SHA-384, AES-GCM, X.509) + [Cloudflare CIRCL](https://github.com/cloudflare/circl) (SLH-DSA) |
| PDF signature validation | **Python + [pyHanko](https://github.com/MatthiasValvekens/pyHanko)**, as an internal helper |
| Browser verifier | Go compiled to WebAssembly, one offline HTML page |
| Dashboard *(planned)* | TypeScript + React |
| Storage and packaging | PostgreSQL, Docker |

---

## Download

Ready-made programs are on the [Releases page](https://github.com/manas-vamsi/Q-vault/releases): pick the file for your system.

| System | File |
|---|---|
| Windows (most PCs) | `qvault_<version>_windows_amd64.zip` |
| Windows on ARM | `qvault_<version>_windows_arm64.zip` |
| Mac with Apple chip (M1 and later) | `qvault_<version>_darwin_arm64.tar.gz` |
| Mac with Intel chip | `qvault_<version>_darwin_amd64.tar.gz` |
| Linux | `qvault_<version>_linux_amd64.tar.gz` (or `_arm64`) |
| Any browser, offline | `qvault-verifier.html`: checks proofs without installing anything |

Unpack it and run `qvault version` to check it works. Sealing PDFs also needs Python with pyHanko (see Quick start); everything else needs nothing extra.

**Check your download before you trust it.** Every file is listed with its SHA-256 fingerprint in `SHA256SUMS`, and GitHub records signed proof of which code built it:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # Windows PowerShell: Get-FileHash <file>
gh attestation verify <file> -R manas-vamsi/Q-vault   # proves GitHub built it from this repository
```

**Or use Docker** (includes Python and pyHanko, so PDF checks work with nothing else installed):

```bash
docker run --rm -it -v "$PWD:/work" ghcr.io/manas-vamsi/qvault:latest seal -tsa http://timestamp.digicert.com documents
docker run --rm -v "$PWD:/work" ghcr.io/manas-vamsi/qvault:latest verify deed.pdf qvault-proofs/deed.pdf.<batch>.ers
```

`-it` lets you type the key's passphrase. The image runs as a non-root user and only sees the folder you mount at `/work`.

The programs are not yet signed with an Apple or Microsoft certificate, so the first run shows a warning. On Windows choose *More info → Run anyway*; on macOS run `xattr -d com.apple.quarantine qvault` once.

## Quick start

To build from source instead: Go 1.26+ and, for PDF signature checks and reading PDFs in `scan`, Python with pyHanko and pypdf (`requirements.txt`).

```bash
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt   # Linux/macOS: .venv/bin/pip
export QVAULT_PYTHON=.venv/Scripts/python                                 # Linux/macOS: .venv/bin/python

go build -o qvault ./cmd/qvault
./qvault keygen                                  # writes qvault.key (secret, passphrase-protected) and qvault.pub
./qvault seal -trust trusted-roots/ -tsa http://timestamp.digicert.com ./documents   # check PDFs, timestamp, seal
./qvault verify ./documents/deed.pdf qvault-proofs/deed.pdf.<batch>.ers
./qvault publish                                 # fix the chain head in the public Rekor log (only a hash is sent)
./qvault verify-chain                            # check that no past batch was removed or rewritten
./qvault renew -tsa http://timestamp.digicert.com qvault-proofs   # every few years, before the date verify shows
```

`-tsa` adds a trusted date from an RFC 3161 Time-Stamp Authority (only a hash is sent). `verify` checks it against the system trust store, or `-tsa-roots <folder>`.

The PDF helper runs Python in isolated mode (`-I`), so install pyHanko in a virtual environment as shown, not with `pip --user`.

**Sealing key in AWS KMS (optional):**

The ML-DSA-87 half of the sealing key can live in AWS KMS, where it is generated and used inside FIPS 140-3 Level 3 hardware and can't be exported. You create the KMS key, so its policy, region and CloudTrail audit log stay under your control:

```bash
aws kms create-key --key-spec ML_DSA_87 --key-usage SIGN_VERIFY --region ap-south-1
./qvault keygen -aws-kms <key ID, ARN or alias>   # needs kms:GetPublicKey once
./qvault seal -tsa http://timestamp.digicert.com ./documents   # needs kms:Sign only
```

- Q-Vault sends AWS only a 64-byte value (the FIPS 204 "external mu"), never documents or their hashes. One batch costs one key check and one signature.
- Every signature AWS returns is verified against the public key pinned in `qvault.key` before it is used, so a swapped key or an altered reply can't produce a seal.
- AWS KMS has no SLH-DSA key type yet, so the SLH-DSA half stays in the passphrase-protected `qvault.key` (or in Google Cloud KMS, below). A seal needs both halves: neither AWS access alone nor the key file alone can forge one.
- `qvault.pub` and proofs are unchanged, and verifying never contacts AWS.
- Lock author signatures (`lock -sign`) use only the ML-DSA-87 half, so anyone allowed `kms:Sign` on the key can sign files as the author. Grant `kms:Sign` narrowly and alert on it in CloudTrail.
- Keep `qvault.key` passphrase-protected even with KMS: it holds the SLH-DSA half and the pinned KMS key (unless that half is in Google Cloud KMS too, below).
- Credentials come from the standard AWS chain (environment, SSO or shared profiles, instance or container role).

**Sealing key in Google Cloud KMS (optional):**

The same works with Google Cloud KMS, using a key version with algorithm `PQ_SIGN_ML_DSA_87_EXTERNAL_MU`:

```bash
gcloud kms keys create sealing --keyring qvault --location asia-south1 \
  --purpose asymmetric-signing --default-algorithm pq-sign-ml-dsa-87-external-mu --protection-level software
./qvault keygen -gcp-kms projects/P/locations/asia-south1/keyRings/qvault/cryptoKeys/sealing/cryptoKeyVersions/1
./qvault seal -tsa http://timestamp.digicert.com ./documents
```

- Give the full key version name: the key file is pinned to that exact version. `roles/cloudkms.signerVerifier` covers both the one-time public-key fetch and signing.
- Google offers post-quantum keys at the SOFTWARE protection level only (no HSM yet). The key still never leaves Google, and IAM and Cloud Audit Logs control and record every use.
- Requests and replies carry CRC32C checksums, which are checked; every signature is also verified against the pinned public key, as with AWS. Lock author signatures need only the ML-DSA-87 half here too, so grant signing access narrowly.
- Credentials come from Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login`, or the attached service account). `QVAULT_GCP_KMS_ENDPOINT` sets a different https endpoint, such as Private Service Connect.

**Both halves in Google Cloud KMS (optional):** the SLH-DSA half can live in Cloud KMS too, as a key version with algorithm `PQ_SIGN_SLH_DSA_SHA2_128S` (pure SLH-DSA, not the `HASH_` variant). Then `qvault.key` holds no secret at all, only the two key names and their pinned public keys, so it needs no passphrase:

```bash
gcloud kms keys create sealing-slh --keyring qvault --location asia-south1 \
  --purpose asymmetric-signing --default-algorithm pq-sign-slh-dsa-sha2-128s --protection-level software
./qvault keygen -gcp-kms .../cryptoKeys/sealing/cryptoKeyVersions/1 \
                -gcp-kms-slhdsa .../cryptoKeys/sealing-slh/cryptoKeyVersions/1
```

- The ML-DSA-87 half can be in AWS instead: `-aws-kms KEY -gcp-kms-slhdsa VERSION`.
- Q-Vault sends Google only the short seal statement (batch number, tree root, time, timestamp hash), never documents.
- Anyone with signing access to both keys can make seals, so treat that access like the key itself. Keeping the halves with two providers (AWS + Google) means one provider alone can't.
- Not yet tested against the real Google Cloud KMS: the code follows Google's documentation, and every signature is verified before use, so a difference shows up as a clear error at `keygen`, never as a bad seal.

**Sealing key in your own HSM (PKCS#11 3.2, optional):** `-pkcs11 URI` keeps the ML-DSA-87 half in an on-premise HSM, and `-pkcs11-slhdsa URI` the SLH-DSA half. The keys must already exist on the token (made with the HSM's own tools). Q-Vault uses the PKCS#11 3.2 mechanisms `CKM_ML_DSA` (with a signing context) and `CKM_SLH_DSA`, so the HSM signs the whole short statement.

```bash
export QVAULT_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so   # your HSM vendor's PKCS#11 library
./qvault keygen -pkcs11 "pkcs11:token=qvault;object=seal-mldsa"                 -pkcs11-slhdsa "pkcs11:token=qvault;object=seal-slh"
```

- Keys are named by RFC 7512 URIs with `token`, `object` and/or `id` only. The library path comes only from `QVAULT_PKCS11_MODULE`, never from a key file, so a tampered key file can't make qvault load other code; `module-path` and `pin-value` in a URI are refused.
- qvault asks for the token PIN (or reads `QVAULT_PKCS11_PIN` in scripts) and never stores it. The halves can be mixed: ML-DSA-87 in AWS, Google or an HSM; SLH-DSA in Google, an HSM or the key file.
- Every signature is checked against the pinned public key, and `keygen` proves the HSM honours the signing context before writing anything.
- Needs an HSM whose PKCS#11 library supports ML-DSA and SLH-DSA (PKCS#11 3.2). Tested end to end (keygen, seal, verify) on Linux against SoftHSMv2's development version (main, December 2026) built with OpenSSL 3.5; its signatures are checked by independent ML-DSA and SLH-DSA code. Not yet tested with a hardware HSM or a Windows HSM library. `go test ./internal/pkcs11` runs the same checks against your HSM: see `TestRealModule` for the settings.

**Seal format v5:** seals made from December 2026 use format `qvault-seal/v5`. Its SLH-DSA signature has an empty FIPS 205 context, because Cloud KMS takes none; the format name is still the first line of the signed statement, so the signature can't be reused for anything else. ML-DSA-87 keeps the context `qvault-seal/v5`. Proofs in the older `qvault-seal/v4` format still verify, and old and new seals can share one chain.

**Lock (secrecy):**

```bash
./qvault lock-keygen -dir keys                      # lock.key (secret) + lock.pub (share it)
./qvault lock -to keys/lock.pub -sign qvault.key ./hr-records   # writes qvault-locked/...qvlock, signed as author
./qvault share -key keys/lock.key -to auditor.pub qvault-locked/payroll/ravi.txt.qvlock
./qvault unlock -key keys/lock.key -author hr-qvault.pub qvault-locked   # opens and checks who locked them
./qvault revoke -key keys/lock.key -keep keys/lock.pub qvault-locked/payroll/ravi.txt.qvlock   # everyone else loses access
```

- **Author signatures** (`-sign`, ML-DSA-87 with your sealing key) sit inside the encryption: recipients can check who locked a file (`unlock -author`), outsiders can't even see who signed, and a recipient who holds the file key still can't forge content under the author's name. Without `-sign`, Lock gives secrecy, not authorship: anyone with your `lock.pub` can make a file you can open.
- **Revoke** re-encrypts under a brand-new key for exactly the `-keep` list (never trusting the list stored in the file). It can't take back copies already opened or saved. Safety rules: with `-sign`, each original must be validly signed by that key, because the person losing access could have swapped in their own content (override: `-trust-content`); a signed file is never silently made unsigned (`-drop-signature`); removing your own access needs `-force`; files that fail are listed and left unchanged.
- **Lock key in AWS KMS (optional):** `lock-keygen -aws-kms-mlkem KEY -aws-kms-p384 KEY` uses two existing AWS KMS keys, an `ML_KEM_1024` key (usage `ENCAPSULATE_DECAPSULATE`) and an `ECC_NIST_P384` key (usage `KEY_AGREEMENT`), as the two halves of the hybrid Lock key. They never leave AWS's FIPS 140-3 Level 3 hardware. `lock.key` then holds no secret, only the two key ARNs and their public keys; `lock.pub` and locked files are exactly as before. Opening a file needs `kms:Decapsulate` and `kms:DeriveSharedSecret`; `lock-keygen` also needs `kms:GetPublicKey` once, and proves AWS can open a test file before writing anything. AWS returns each half's shared secret to qvault over TLS (that is how these KMS operations work), so the machine running `unlock` must be trusted. Not yet tested against the real AWS.
- A public key only proves who signed if it really is that person's. Each person makes their own keys (never make keys for someone else) and reads out their key ID by phone or in person: `keygen`, `lock-keygen`, `lock -sign`, `unlock -author`, `verify` and the browser verifier all show it. A sealing key's ID covers both halves, so a `qvault.pub` with either half swapped shows a different ID.

**Signed receipts (proof the other side received a file):** the receiver seals what they opened with their own sealing key and sends back the proofs:

```bash
./qvault unlock -key lock.key -author hr-qvault.pub -out opened qvault-locked
./qvault seal -tsa http://timestamp.digicert.com -out receipts opened   # signed with the receiver's own qvault.key
```

The sender checks each receipt against its own original with the receiver's `qvault.pub` (`qvault verify -pub ravi-qvault.pub offer.txt receipts/offer.txt.*.ers`) and compares the "Sealed by key" ID with the one the receiver gave them. VALID proves the receiver's key held exactly that content at the timestamped time. It does not prove they read or agreed to it; that is e-signing. Only hashes leave the receiver.

**Browser verifier:** `go run ./cmd/mkverifier` builds `dist/qvault-verifier.html`, a single page that checks a document, its `.ers` proof and the sealer's `qvault.pub` offline in any modern browser. It trusts DigiCert's timestamp root by default; other timestamp roots can be added on the page.

`-trust` points to a folder of root certificates (for example CCA India roots). Without it, PDF signatures are still checked for integrity but reported as not trusted. Use `-no-pdf-check` to skip PDF checks.

**Forged-deed demo:** `python demo/forged_deed_demo.py` (from the repo root, with the `.venv` Python and a built `qvault.exe`/`qvault`) signs a fictional sale deed with RSA-2048, seals it, then forges a second deed with the same RSA key, simulating RSA broken in the future. A standard PDF signature check accepts both deeds; `qvault verify` accepts only the genuine one. Output goes to a new `qvault-demo-<time>` folder. It uses DigiCert's timestamp service by default (`--tsa` to change). `go test ./cmd/qvault -run ForgedDeed` runs it against a local test timestamp service.

**Find sensitive files (`qvault scan`):** `qvault scan -lock-to hr-lock.pub ./hr-files` reads each file on this machine (text, HTML/XML, Word `.docx`, and PDFs via pypdf) and decides what to lock. Personal data (Aadhaar with its checksum, PAN, UAN, bank account, IFSC, passport, mobile, email) is found by exact rules and only ever printed masked. The document type (offer letter, payslip, KYC, medical record, and others) comes from a small model built into the program (Naive Bayes, `internal/intake/model.json`; retrain with `go run ./internal/intake/train`). A file is locked if it holds a strong identifier, is a sensitive type, or cannot be read or classified with confidence. Nothing is sent anywhere. `-json` gives machine-readable output. The model knows English templates only and can be wrong; unclear files are locked, never skipped.

**HR records demo:** `python demo/hr_records_demo.py` (add `--pause` to present it step by step) builds a fictional employee folder, scans and locks the sensitive files for HR, seals everything, shows an edited offer letter failing verification while the original passes, and shows that only HR's key opens the locked files. `go test ./cmd/qvault -run HRDemo` runs it in tests.

---

## Verification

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

---

## Activity log (who did what, from where)

Set `QVAULT_AUDIT_DIR` to a folder (machine-wide) and every `qvault` run records who ran it, on which machine, from which address (including SSH or remote-desktop origin), what it did and whether it worked. Each opened file is recorded with the key that opened it.

- **Tamper-evident:** each line carries the hash of the line before it, so an edited, removed or added line shows.
- **Sealed:** `qvault audit checkpoint -tsa URL` seals how far every log file has got, with the same quantum-safe seal as documents. A log file deleted or cut short afterwards shows in `qvault audit verify`, and no later checkpoint can cover it up: a new checkpoint is refused while an earlier one proves damage. Checkpoint seals are linked in `qvault-audit.chain` next to the key, so a removed checkpoint shows too. Run it on a schedule and keep a copy of the log folder and that chain off the machine.
- **No log, no access:** if the log can't be written, `unlock`, `share`, `revoke` and `protect-key` refuse to run.
- **Alerts:** `qvault audit alerts` reports repeated failures (passphrase guessing, a key without access), mass unlocking, access outside working hours, documents that fail verification and log tampering. It exits 1 when there are alerts, and `-json` feeds a monitoring system. A flood of attempts gives one alert, not thousands.
- **Your SIEM:** the log is plain JSON lines, one file per run, which Splunk, Sentinel, Wazuh and similar agents read directly.

Passwords typed into arguments (a `user:password@` URL, a PKCS#11 `pin-value`) are masked before they are logged. On a machine shared by several accounts, give them a common group with write access to the log folder.

The log holds names and network addresses, which are personal data: it stays on your machines (Q-Vault never receives it), and you decide how long to keep it.

Limit: someone with full control of the machine can stop logging before acting, or delete everything written since the last checkpoint. Frequent checkpoints and an off-machine copy shrink that window.

## How it is tested

Every change runs all of this in CI, on Linux and Windows:

- **Unit and end-to-end tests** of every command, including the sales demos.
- **NIST test vectors:** ML-DSA-87, SLH-DSA-SHA2-128s and ML-KEM-1024 against NIST's official ACVP cases (`internal/acvp`), including the cases built to fail.
- **Independent proof check:** `tools/independent_verify.py` re-checks proofs from the standards with different code: asn1crypto for RFC 4998, and the OpenSSL 3.5+ command line for the RFC 3161 timestamp and both post-quantum signatures. It must accept genuine and renewed proofs and reject a changed file, a forged signature and the wrong key.
- **Fuzzing:** proof files, locked files, key files, HSM key addresses and the personal-data rules get random, mangled input. A crash, a mangled proof that verifies, a tampered locked file that opens to different content, or a personal number shown unmasked fails the build.
- **Crash test:** `qvault seal` is killed at different moments; no leftover proof may verify for the wrong content, and the chain must recover.
- **Scale test:** sealing, verifying, locking and unlocking 2,000 files, with time budgets and a results table. Run bigger with `QVAULT_SCALE_FILES=1000000 go test ./cmd/qvault -run Scale -v -timeout 6h`.
- **Security scans:** govulncheck (known vulnerabilities in code we actually call) and CodeQL.

Not done yet: an external cryptographic audit and a penetration test by an independent firm.

## Roadmap

- [x] **MVP:** `qvault keygen`, `qvault seal <folder>` and `qvault verify <file> <proof>`, with Merkle batching and hybrid SLH-DSA + ML-DSA root signatures
- [x] PDF signature check before sealing (pyHanko), with the result bound into the seal
- [ ] Online revocation checks (OCSP/CRL) and full long-term validation
- [x] Proofs are RFC 4998 Evidence Records (`.ers`, DER): any ERS tool can check document -> timestamp; Q-Vault also checks its post-quantum seal attribute
- [x] Evidence renewal (RFC 4998 timestamp renewal): `qvault renew` adds a fresh timestamp over the newest one, in batches, chained and sealed; `verify` checks each timestamp was valid when renewed and shows the renew-by date
- [ ] Hash-tree renewal (RFC 4998 section 5.3), needed only if SHA-384 weakens; scheduled renewal reminders
- [x] Trusted timestamps (RFC 3161) from any public TSA, bound under the PQC seal
- [x] Seal chain: every batch links to the previous one (`qvault verify-chain`)
- [x] Publish chain heads to a public append-only log (Sigstore Rekor) with offline-verifiable receipts (`qvault publish`)
- [x] **Lock:** quantum-safe encryption of files and folders, and sharing without re-encryption (`qvault lock`, `unlock`, `share`)
- [x] Lock: remove access (`qvault revoke`, re-encryption) and author signatures (`lock -sign`, `unlock -author`)
- [x] Passphrase-protected private keys (Argon2id + AES-256-GCM): `keygen` and `lock-keygen` protect new keys; `protect-key` protects existing ones; scripts can use `QVAULT_PASSPHRASE`
- [x] Sealing key in AWS KMS (`keygen -aws-kms`): ML-DSA-87 half in FIPS 140-3 Level 3 hardware via the FIPS 204 external-mu interface; provider-neutral, so other key stores plug in the same way
- [x] Sealing key in Google Cloud KMS (`keygen -gcp-kms`): ML-DSA-87 external-mu key version, REST API with CRC32C checks
- [x] SLH-DSA half in Google Cloud KMS too (`keygen -gcp-kms-slhdsa`), with seal format v5
- [x] Lock keys in AWS KMS (`lock-keygen -aws-kms-mlkem -aws-kms-p384`): ML-KEM-1024 + P-384
- [x] On-premise HSMs (PKCS#11 3.2): `keygen -pkcs11` / `-pkcs11-slhdsa`, no cgo
- [ ] Test every KMS option against the real AWS and Google Cloud, and PKCS#11 against a hardware HSM
- [x] Local document scan (`qvault scan`): personal-data rules plus a built-in document-type model; locks what is sensitive
- [ ] Sealed, tamper-proof access logs
- [ ] Connectors (Google Drive, Microsoft 365, Zoho, and others)
- [x] Offline browser verifier: one self-contained HTML page (Go compiled to WebAssembly), nothing uploaded
- [ ] Web dashboard
- [ ] External cryptographic audit

---

## Standards referenced

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): SLH-DSA
- [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998): Evidence Record Syntax (ERS)
- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161): Time-Stamp Protocol
- ETSI EN 319 142: PAdES

---

## Glossary

- **PQC:** post-quantum cryptography, algorithms designed to resist quantum computers.
- **ML-KEM / ML-DSA / SLH-DSA:** NIST's post-quantum standards for key exchange, lattice signatures and hash-based signatures.
- **Merkle tree:** a tree of hashes where one root fingerprint commits to many documents.
- **Evidence Record (RFC 4998):** a standard proof that data existed at a point in time and has not changed.
- **PAdES:** the PDF advanced electronic signature format.

---

## License

To be decided.
