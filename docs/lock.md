# Lock: quantum-safe encryption and sharing

Lock encrypts each file with its own AES-256-GCM key (chunked, so a file is tamper-evident and opens to the original or not at all). That file key is wrapped for each recipient with HPKE (RFC 9180) using hybrid ML-KEM-1024 (FIPS 203) + P-384, so recorded ciphertext stays unreadable even to a future quantum computer. Sharing wraps the file key for one more person without re-encrypting the file.

## Commands

```bash
./qvault lock-keygen -dir keys                      # lock.key (secret) + lock.pub (share it)
./qvault lock -to keys/lock.pub -sign qvault.key ./hr-records   # writes qvault-locked/...qvlock, signed as author
./qvault share -key keys/lock.key -to auditor.pub qvault-locked/payroll/ravi.txt.qvlock
./qvault unlock -key keys/lock.key -author hr-qvault.pub qvault-locked   # opens and checks who locked them
./qvault revoke -key keys/lock.key -keep keys/lock.pub qvault-locked/payroll/ravi.txt.qvlock   # everyone else loses access
```

## Details

- **Author signatures** (`-sign`, ML-DSA-87 with your sealing key) sit inside the encryption: recipients can check who locked a file (`unlock -author`), outsiders can't even see who signed, and a recipient who holds the file key still can't forge content under the author's name. Without `-sign`, Lock gives secrecy, not authorship: anyone with your `lock.pub` can make a file you can open.
- **Revoke** re-encrypts under a brand-new key for exactly the `-keep` list (never trusting the list stored in the file). It can't take back copies already opened or saved. Safety rules: with `-sign`, each original must be validly signed by that key, because the person losing access could have swapped in their own content (override: `-trust-content`); a signed file is never silently made unsigned (`-drop-signature`); removing your own access needs `-force`; files that fail are listed and left unchanged.
- **Lock key in AWS KMS (optional):** `lock-keygen -aws-kms-mlkem KEY -aws-kms-p384 KEY` uses two existing AWS KMS keys, an `ML_KEM_1024` key (usage `ENCAPSULATE_DECAPSULATE`) and an `ECC_NIST_P384` key (usage `KEY_AGREEMENT`), as the two halves of the hybrid Lock key. They never leave AWS's FIPS 140-3 Level 3 hardware. `lock.key` then holds no secret, only the two key ARNs and their public keys; `lock.pub` and locked files are exactly as before. Opening a file needs `kms:Decapsulate` and `kms:DeriveSharedSecret`; `lock-keygen` also needs `kms:GetPublicKey` once, and proves AWS can open a test file before writing anything. AWS returns each half's shared secret to qvault over TLS (that is how these KMS operations work), so the machine running `unlock` must be trusted. Not yet tested against the real AWS.
- A public key only proves who signed if it really is that person's. Each person makes their own keys (never make keys for someone else) and reads out their key ID by phone or in person: `keygen`, `lock-keygen`, `lock -sign`, `unlock -author`, `verify` and the browser verifier all show it. A sealing key's ID covers both halves, so a `qvault.pub` with either half swapped shows a different ID.

## Signed receipts

Proof that the other side received a file: the receiver seals what they opened with their own sealing key and sends back the proofs:

```bash
./qvault unlock -key lock.key -author hr-qvault.pub -out opened qvault-locked
./qvault seal -tsa http://timestamp.digicert.com -out receipts opened   # signed with the receiver's own qvault.key
```

The sender checks each receipt against its own original with the receiver's `qvault.pub` (`qvault verify -pub ravi-qvault.pub offer.txt receipts/offer.txt.*.ers`) and compares the "Sealed by key" ID with the one the receiver gave them. VALID proves the receiver's key held exactly that content at the timestamped time. It does not prove they read or agreed to it; that is e-signing. Only hashes leave the receiver.

---

[Back to the README](../README.md)
