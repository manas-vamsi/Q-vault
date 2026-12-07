"""Q-Vault demo: a genuine signed sale deed next to a forged one.

The story:
  2026   A (fictional) sub-registrar signs a sale deed with RSA-2048, the way
         deeds are signed today. Q-Vault seals the archive with quantum-safe
         signatures and a trusted timestamp.
  Later  RSA falls (a quantum computer, or a stolen key). We simulate that by
         letting the forger use the registrar's private key. The forger signs
         a deed with a new buyer and a lower price.
  Today  A standard PDF signature check accepts BOTH deeds. Q-Vault's 2026
         seal shows which one is real.

Run from the repository root (needs internet for the DigiCert timestamp):
    .venv/Scripts/python demo/forged_deed_demo.py        (Windows)
    .venv/bin/python demo/forged_deed_demo.py            (Linux/macOS)

Everything is written to a new qvault-demo-<time> folder. All names, places
and keys are fictional and made for this demo only. The script checks every
outcome and exits with an error if the demo does not show what it claims.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko_certvalidator.registry import SimpleCertificateStore

REPO = Path(__file__).resolve().parent.parent
VALIDATOR = REPO / "internal" / "pdfcheck" / "validate.py"
DEED = "sale-deed-plot42.pdf"
DEMO_PASSPHRASE = "demo passphrase, not for real keys"

GENUINE = [
    "SALE DEED - DEMO DOCUMENT, ALL NAMES FICTIONAL",
    "Seller: Anil Sharma",
    "Buyer: Ravi Kumar",
    "Property: Plot 42, Survey No. 118, Demo Village, Demo District",
    "Sale price: Rs 45,00,000",
    "Registered: 2026, Sub-Registrar Office, Demo District",
]
FORGED = [line.replace("Ravi Kumar", "Suresh Verma").replace("45,00,000", "4,50,000") for line in GENUINE]


def step(title: str) -> None:
    print("\n" + "=" * 72 + "\n" + title + "\n" + "=" * 72)


def deed_pdf(lines: list[str]) -> bytes:
    """A one-page PDF with the given lines (ASCII, no parentheses)."""
    text = b"BT /F1 13 Tf 72 740 Td 18 TL " + b" ".join(b"(" + line.encode("ascii") + b") '" for line in lines) + b" ET"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(text) + text + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = BytesIO(), []
    out.write(b"%PDF-1.7\n")
    for i, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref))
    return out.getvalue()


def cert(subject: str, issuer: str, key, signer_key, is_ca: bool) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3 * 365))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not is_ca, content_commitment=not is_ca, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=is_ca, crl_sign=is_ca,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(signer_key, hashes.SHA256())
    )


def registrar(out: Path) -> signers.SimpleSigner:
    """A fictional registry CA and sub-registrar, both RSA-2048 like today's deeds."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = cert("Demo Land Registry Root CA (fictional)", "Demo Land Registry Root CA (fictional)", ca_key, ca_key, True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = cert("Sub-Registrar, Demo District (fictional)", "Demo Land Registry Root CA (fictional)", key, ca_key, False)
    der = serialization.Encoding.DER
    (out / "registry").mkdir()
    (out / "registry" / "root.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    return signers.SimpleSigner(
        signing_cert=asn1_x509.Certificate.load(leaf.public_bytes(der)),
        signing_key=asn1_keys.PrivateKeyInfo.load(
            key.private_bytes(der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        ),
        cert_registry=SimpleCertificateStore.from_certs(
            [asn1_x509.Certificate.load(leaf.public_bytes(der)), asn1_x509.Certificate.load(ca.public_bytes(der))]
        ),
    )


def sign(signer: signers.SimpleSigner, lines: list[str], path: Path) -> None:
    w = IncrementalPdfFileWriter(BytesIO(deed_pdf(lines)))
    meta = signers.PdfSignatureMetadata(field_name="RegistrarSignature")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(signers.sign_pdf(w, meta, signer=signer).getvalue())


def todays_check(trust_root: Path, files: list[Path]) -> dict:
    """The standard PDF signature check (pyHanko), as any PDF validator does it."""
    req = json.dumps({"files": [str(f) for f in files], "trust": [str(trust_root)]})
    res = subprocess.run([sys.executable, "-I", str(VALIDATOR)], input=req, capture_output=True, text=True, check=True)
    return json.loads(res.stdout)


def qvault(binary: str, cwd: Path, *args: str) -> tuple[int, str]:
    env = dict(os.environ, QVAULT_PASSPHRASE=DEMO_PASSPHRASE, QVAULT_PYTHON=sys.executable)
    res = subprocess.run([binary, *args], cwd=cwd, env=env, capture_output=True, text=True)
    return res.returncode, (res.stdout + res.stderr).strip()


def expect(ok: bool, what: str) -> None:
    if not ok:
        sys.exit("DEMO FAILED: " + what)


def find_qvault(given: str | None) -> str:
    for c in [given, str(REPO / ("qvault.exe" if os.name == "nt" else "qvault")), shutil.which("qvault")]:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    sys.exit("qvault binary not found: build it with  go build -o qvault.exe ./cmd/qvault  or pass --qvault")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--qvault", help="path to the qvault binary (default: the one in the repo root)")
    ap.add_argument("--tsa", default="http://timestamp.digicert.com", help="RFC 3161 timestamp service")
    ap.add_argument("--tsa-roots", default="", help="folder of timestamp root certificates (default: system store)")
    ap.add_argument("--out", help="output folder (default: a new qvault-demo-<time> folder)")
    args = ap.parse_args()
    bin_ = find_qvault(args.qvault)
    out = Path(args.out or "qvault-demo-" + datetime.now().strftime("%Y%m%d-%H%M%S")).resolve()
    out.mkdir(parents=True, exist_ok=False)
    tsa_roots = ["-tsa-roots", str(Path(args.tsa_roots).resolve())] if args.tsa_roots else []

    step("1. 2026: the sub-registrar signs the sale deed (RSA-2048, like today)")
    signer = registrar(out)
    genuine = out / "archive" / DEED
    sign(signer, GENUINE, genuine)
    for line in GENUINE[1:5]:
        print("   " + line)
    print("   Signed by: Sub-Registrar, Demo District (fictional), RSA-2048")

    step("2. 2026: Q-Vault seals the archive (quantum-safe, only a fingerprint leaves)")
    (out / "keys").mkdir()
    code, msg = qvault(bin_, out, "keygen", "-dir", "keys")
    expect(code == 0, "keygen: " + msg)
    code, msg = qvault(bin_, out, "seal", "-key", str(Path("keys", "qvault.key")), "-trust", "registry",
                       "-tsa", args.tsa, *tsa_roots, "-out", "proofs", "archive")
    expect(code == 0, "seal: " + msg)
    print("   " + msg.replace("\n", "\n   "))
    proofs = sorted((out / "proofs").glob(DEED + ".*.ers"))
    expect(len(proofs) == 1, "expected one proof file")
    proof = proofs[0]

    step("3. Years later: RSA is broken. The forger now holds the registrar's key")
    forged = out / "forged" / DEED
    sign(signer, FORGED, forged)  # simulation: a quantum computer recovered this RSA key
    print("   The forger signs a new deed with the SAME registrar key:")
    for g, f in zip(GENUINE, FORGED):
        if g != f:
            print(f"   {g:45} ->  {f}")

    step("4. Today's check: a standard PDF signature validator")
    res = todays_check(out / "registry" / "root.pem", [genuine, forged])
    for label, path in (("Genuine deed", genuine), ("Forged deed ", forged)):
        sig = res[str(path)]["signatures"][0]
        good = sig["intact"] and sig["valid"] and sig["trusted"]
        print(f"   {label}: signature {'VALID and TRUSTED' if good else 'NOT valid'} (signer: {sig['signer']})")
        expect(good, f"today's check should accept the {label.strip().lower()}")
    print("   -> Both look genuine. Today's tools cannot tell them apart.")

    step("5. Q-Vault check: compare each deed with the 2026 seal")
    verify = ["verify", "-pub", str(Path("keys", "qvault.pub")), "-chain", str(Path("keys", "qvault.chain")), *tsa_roots]
    code, msg = qvault(bin_, out, *verify, str(genuine), str(proof))
    expect(code == 0 and "VALID" in msg, "genuine deed should verify: " + msg)
    print("   Genuine deed:\n     " + msg.replace("\n", "\n     "))
    code, msg = qvault(bin_, out, *verify, str(forged), str(proof))
    expect(code != 0 and "INVALID" in msg, "forged deed should fail: " + msg)
    print("   Forged deed:\n     " + msg.replace("\n", "\n     "))

    step("Result")
    print("   The forged deed carries a perfect RSA signature, but it does not match")
    print("   the quantum-safe seal made in 2026. Q-Vault shows which deed is real.")
    print("   A forger can't make a matching seal: that needs Q-Vault's ML-DSA + SLH-DSA")
    print("   keys AND a trusted timestamp from 2026.")
    print(f"\n   Files: {out}")
    print("   Try it in the browser too: open dist/qvault-verifier.html and drop in a deed,")
    print(f"   {proof.relative_to(out)} and keys/qvault.pub.")


if __name__ == "__main__":
    main()
