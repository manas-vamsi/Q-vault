# Key storage: cloud KMS and HSM

By default, `qvault keygen` writes a passphrase-protected key file (Argon2id + AES-256-GCM). For production, either half of the hybrid sealing key can instead live in a key service or hardware module, where it is generated, used and audited without ever being exported.

| Option | ML-DSA-87 half | SLH-DSA half | Tested against |
|---|---|---|---|
| Key file (default) | yes | yes | Full test suite |
| AWS KMS | yes (FIPS 140-3 Level 3) | not offered by AWS | Emulated service; not yet a real AWS account |
| Google Cloud KMS | yes (software level) | yes (software level) | Emulated service; not yet a real Google Cloud project |
| PKCS#11 3.2 HSM | yes | yes | SoftHSMv2 on Linux; not yet a hardware HSM |

The halves can be mixed, for example ML-DSA-87 in AWS and SLH-DSA in Google, so that no single provider can produce a seal. Whatever the option, every signature a key store returns is verified against the public key pinned in `qvault.key` before it is used, `qvault.pub` and proofs are unchanged, and verifying never contacts a key store.

## AWS KMS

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

## Google Cloud KMS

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

### Both halves in Google Cloud KMS

The SLH-DSA half can live in Cloud KMS too, as a key version with algorithm `PQ_SIGN_SLH_DSA_SHA2_128S` (pure SLH-DSA, not the `HASH_` variant). Then `qvault.key` holds no secret at all, only the two key names and their pinned public keys, so it needs no passphrase:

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

## On-premise HSM (PKCS#11 3.2)

`-pkcs11 URI` keeps the ML-DSA-87 half in an on-premise HSM, and `-pkcs11-slhdsa URI` the SLH-DSA half. The keys must already exist on the token (made with the HSM's own tools). Q-Vault uses the PKCS#11 3.2 mechanisms `CKM_ML_DSA` (with a signing context) and `CKM_SLH_DSA`, so the HSM signs the whole short statement.

```bash
export QVAULT_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so   # your HSM vendor's PKCS#11 library
./qvault keygen -pkcs11 "pkcs11:token=qvault;object=seal-mldsa" -pkcs11-slhdsa "pkcs11:token=qvault;object=seal-slh"
```

- Keys are named by RFC 7512 URIs with `token`, `object` and/or `id` only. The library path comes only from `QVAULT_PKCS11_MODULE`, never from a key file, so a tampered key file can't make qvault load other code; `module-path` and `pin-value` in a URI are refused.
- qvault asks for the token PIN (or reads `QVAULT_PKCS11_PIN` in scripts) and never stores it. The halves can be mixed: ML-DSA-87 in AWS, Google or an HSM; SLH-DSA in Google, an HSM or the key file.
- Every signature is checked against the pinned public key, and `keygen` proves the HSM honours the signing context before writing anything.
- Needs an HSM whose PKCS#11 library supports ML-DSA and SLH-DSA (PKCS#11 3.2). Tested end to end (keygen, seal, verify) on Linux against SoftHSMv2's development version (main, December 2026) built with OpenSSL 3.5; its signatures are checked by independent ML-DSA and SLH-DSA code. Not yet tested with a hardware HSM or a Windows HSM library. `go test ./internal/pkcs11` runs the same checks against your HSM: see `TestRealModule` for the settings.

## Seal format v5

Seals made from December 2026 use format `qvault-seal/v5`. Its SLH-DSA signature has an empty FIPS 205 context, because Cloud KMS takes none; the format name is still the first line of the signed statement, so the signature can't be reused for anything else. ML-DSA-87 keeps the context `qvault-seal/v5`. Proofs in the older `qvault-seal/v4` format still verify, and old and new seals can share one chain.

---

[Back to the README](../README.md)
