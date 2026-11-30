"""Test fixture: writes ca.pem, signed.pdf and tampered.pdf into argv[1].

A throwaway CA issues a signing certificate, which signs a one-page PDF with
pyHanko. tampered.pdf is signed.pdf with one byte of page text changed.
"""

import sys
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko_certvalidator.registry import SimpleCertificateStore

TEXT = b"Q-Vault test deed"


def minimal_pdf() -> bytes:
    stream = b"BT /F1 12 Tf 72 720 Td (" + TEXT + b") Tj ET"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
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
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not is_ca, content_commitment=not is_ca, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=is_ca, crl_sign=is_ca,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    )
    return b.sign(signer_key, hashes.SHA256())


def main(out_dir: Path) -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = cert("Q-Vault Test CA", "Q-Vault Test CA", ca_key, ca_key, True)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = cert("Test Registrar", "Q-Vault Test CA", leaf_key, ca_key, False)

    der = serialization.Encoding.DER
    a_ca = asn1_x509.Certificate.load(ca.public_bytes(der))
    a_leaf = asn1_x509.Certificate.load(leaf.public_bytes(der))
    a_key = asn1_keys.PrivateKeyInfo.load(
        leaf_key.private_bytes(der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    signer = signers.SimpleSigner(
        signing_cert=a_leaf, signing_key=a_key,
        cert_registry=SimpleCertificateStore.from_certs([a_leaf, a_ca]),
    )
    w = IncrementalPdfFileWriter(BytesIO(minimal_pdf()))
    signed = signers.sign_pdf(w, signers.PdfSignatureMetadata(field_name="Sig1"), signer=signer).getvalue()

    w2 = IncrementalPdfFileWriter(BytesIO(signed))
    twice = signers.sign_pdf(w2, signers.PdfSignatureMetadata(field_name="Sig2"), signer=signer).getvalue()

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (out_dir / "signed.pdf").write_bytes(signed)
    (out_dir / "tampered.pdf").write_bytes(signed.replace(TEXT, b"Q-Vault test deeD", 1))
    (out_dir / "unsigned.pdf").write_bytes(minimal_pdf())
    (out_dir / "twice.pdf").write_bytes(twice)
    (out_dir / "fake.pdf").write_bytes(b"this is not really a PDF")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
