# Security policy

Q-Vault protects documents that must stay provable and secret for decades, so
we take every report seriously.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it
privately through GitHub instead: on this repository, open the **Security**
tab and choose **Report a vulnerability**. Only the maintainers can see the
report.

Helpful details: what you found, the file or command involved, steps to
reproduce, and what an attacker could do with it.

We aim to acknowledge a report within 3 working days and to keep you updated
until it is fixed. We are happy to credit you in the fix unless you prefer
otherwise.

## Scope

In scope: the `qvault` command, the browser verifier, the proof (`.ers`),
chain and locked-file (`.qvlock`) formats, key files, and the KMS connectors.

Q-Vault has not yet had an external cryptographic audit. It relies on vetted
libraries (Go's standard library and Cloudflare CIRCL) and never implements
its own cryptographic primitives.
