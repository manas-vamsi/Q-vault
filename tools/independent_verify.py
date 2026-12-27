"""Independent check of a Q-Vault proof, written from the standards, not from
Q-Vault's Go code.

  python tools/independent_verify.py FILE PROOF.ers QVAULT.pub TSA-ROOTS.pem

It uses a different language, a different ASN.1 parser (asn1crypto) and a
different crypto implementation (the OpenSSL 3.5+ command line) for every
check:

  1. RFC 4998: the file's SHA-384 hash is in the first list of the reduced
     hash tree, and the tree hashes up to the root. Each renewal covers the
     hash of the timestamp before it.
  2. RFC 3161: the timestamp's imprint is that root (SHA-384), and
     `openssl ts -verify` accepts the token against the given roots.
  3. Q-Vault seal: the signed statement is rebuilt from the seal attribute
     and both signatures (ML-DSA-87 with the seal context, SLH-DSA) are
     verified by `openssl pkeyutl`.

Not checked here (Q-Vault's verifier does): the seal chain, Rekor anchors,
and that each old timestamp was still valid when it was renewed.
Exit code 0 and "VALID" when every check passes, 1 and "INVALID: why" if not.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

from asn1crypto import algos, cms, core, tsp

SHA384_OID = "2.16.840.1.101.3.4.2.2"
SEAL_ATTR_OID = "2.25.112949393375094175248656587334124752697"
MLDSA87_OID = "2.16.840.1.101.3.4.3.19"
# FIPS 205 / RFC 9909 object identifiers, keyed by the names Q-Vault writes.
SLH_OIDS = {
    "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128f": "2.16.840.1.101.3.4.3.21",
    "SLH-DSA-SHA2-192s": "2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192f": "2.16.840.1.101.3.4.3.23",
    "SLH-DSA-SHA2-256s": "2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256f": "2.16.840.1.101.3.4.3.25",
    "SLH-DSA-SHAKE-128s": "2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128f": "2.16.840.1.101.3.4.3.27",
    "SLH-DSA-SHAKE-192s": "2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192f": "2.16.840.1.101.3.4.3.29",
    "SLH-DSA-SHAKE-256s": "2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256f": "2.16.840.1.101.3.4.3.31",
}
OPENSSL = os.environ.get("QVAULT_OPENSSL", "openssl")


# RFC 4998 section 4 (IMPLICIT tags, as in the RFC's ASN.1 module).
class PartialHashtree(core.SequenceOf):
    _child_spec = core.OctetString


class ReducedHashtree(core.SequenceOf):
    _child_spec = PartialHashtree


class Attribute(core.Sequence):
    _fields = [("type", core.ObjectIdentifier), ("values", core.SetOf, {"spec": core.Any})]


class Attributes(core.SetOf):
    _child_spec = Attribute


class ArchiveTimeStamp(core.Sequence):
    _fields = [
        ("digest_algorithm", algos.DigestAlgorithm, {"implicit": 0, "optional": True}),
        ("attributes", Attributes, {"implicit": 1, "optional": True}),
        ("reduced_hashtree", ReducedHashtree, {"implicit": 2, "optional": True}),
        ("time_stamp", cms.ContentInfo),
    ]


class ArchiveTimeStampChain(core.SequenceOf):
    _child_spec = ArchiveTimeStamp


class ArchiveTimeStampSequence(core.SequenceOf):
    _child_spec = ArchiveTimeStampChain


class DigestAlgorithms(core.SequenceOf):
    _child_spec = algos.DigestAlgorithm


class CryptoInfos(core.SequenceOf):
    _child_spec = Attribute


class EncryptionInfo(core.Sequence):
    _fields = [("type", core.ObjectIdentifier), ("value", core.Any)]


class EvidenceRecord(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("digest_algorithms", DigestAlgorithms),
        ("crypto_infos", CryptoInfos, {"implicit": 0, "optional": True}),
        ("encryption_info", EncryptionInfo, {"implicit": 1, "optional": True}),
        ("archive_time_stamp_sequence", ArchiveTimeStampSequence),
    ]


class Invalid(Exception):
    pass


def sha384(b: bytes) -> bytes:
    return hashlib.sha384(b).digest()


def tree_root(h: bytes, rht: list[list[bytes]]) -> bytes:
    """RFC 4998 4.3: h must be in the first list; hash sorted concatenations upward."""
    if not rht:
        return h
    if h not in rht[0]:
        raise Invalid("hash is not in the first list of the reduced hash tree")
    cur = sha384(b"".join(sorted(rht[0])))
    for lst in rht[1:]:
        cur = sha384(b"".join(sorted(lst + [cur])))
    return cur


def raw_meta(payload: bytes) -> bytes:
    """The exact bytes of the payload's "meta" object (its hash is a tree leaf)."""
    text = payload.decode("utf-8")
    key = text.find('"meta":')
    if key < 0:
        raise Invalid("seal attribute has no meta")
    start = key + len('"meta":')
    _, end = json.JSONDecoder().raw_decode(text, start)
    return text[start:end].encode("utf-8")


def openssl(*args: str) -> None:
    # An empty config: the machine's own openssl.cnf may be missing or odd.
    env = dict(os.environ, OPENSSL_CONF=os.devnull if os.name != "nt" else "NUL")
    res = subprocess.run([OPENSSL, *args], capture_output=True, text=True, env=env)
    if res.returncode != 0:
        raise Invalid(f"openssl {args[0]} failed: {(res.stdout + res.stderr).strip()[-300:]}")


def spki_pem(oid: str, raw: bytes) -> bytes:
    """SubjectPublicKeyInfo for a raw ML-DSA / SLH-DSA public key (no parameters)."""
    alg = core.Sequence(contents=core.ObjectIdentifier(oid).dump())
    spki = core.Sequence(contents=alg.dump() + core.OctetBitString(raw).dump()).dump()
    b64 = base64.encodebytes(spki).decode().replace("\n", "")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n").encode()


def verify_sig(tmp: str, name: str, oid: str, pub: bytes, msg: bytes, sig: bytes, context: str) -> None:
    pk, m, s = (os.path.join(tmp, name + x) for x in (".pem", ".msg", ".sig"))
    for path, data in ((pk, spki_pem(oid, pub)), (m, msg), (s, sig)):
        with open(path, "wb") as f:
            f.write(data)
    args = ["pkeyutl", "-verify", "-pubin", "-inkey", pk, "-in", m, "-sigfile", s]
    if context:
        args += ["-pkeyopt", "hexcontext-string:" + context.encode().hex()]
    try:
        openssl(*args)
    except Invalid as e:
        raise Invalid(f"{name} signature rejected by OpenSSL ({e})") from None


def check_timestamp(tmp: str, token: bytes, root: bytes, roots_pem: str, i: int) -> None:
    signed = cms.ContentInfo.load(token)["content"]
    tst = signed["encap_content_info"]["content"].parsed
    imprint = tst["message_imprint"]
    if imprint["hash_algorithm"]["algorithm"].dotted != SHA384_OID:
        raise Invalid(f"timestamp {i} is not over a SHA-384 hash")
    if imprint["hashed_message"].native != root:
        raise Invalid(f"timestamp {i} is not over the hash tree root")
    tok = os.path.join(tmp, f"ts{i}.der")
    with open(tok, "wb") as f:
        f.write(token)
    try:
        openssl("ts", "-verify", "-token_in", "-in", tok, "-digest", root.hex(), "-CAfile", roots_pem)
    except Invalid as e:
        raise Invalid(f"timestamp {i} rejected by OpenSSL ({e})") from None


def statement(seal: dict, token: bytes) -> tuple[bytes, str]:
    version = seal.get("format") or "qvault-seal/v4"
    prev = base64.b64decode(seal["prev"]).hex() if seal.get("prev") else "none"
    root = base64.b64decode(seal["root"]).hex()
    tok = hashlib.sha384(token).hexdigest()
    text = f"{version}\n{seal['seq']}\n{prev}\n{root}\n{seal['leaves']}\n{seal['sealed_at']}\n{tok}\n"
    return text.encode(), version


def verify(doc: bytes, proof: bytes, pub: dict, roots_pem: str) -> int:
    er = EvidenceRecord.load(proof)
    if er["version"].native != 1:
        raise Invalid("evidence record version is not 1")
    chains = er["archive_time_stamp_sequence"]
    if len(chains) != 1 or len(chains[0]) == 0:
        raise Invalid("expected one archive timestamp chain")
    mldsa_pub = base64.b64decode(pub["mldsa87"])
    slh_pub = base64.b64decode(pub["slhdsa"])
    slh_oid = SLH_OIDS.get(pub["slhdsa_param"])
    if slh_oid is None:
        raise Invalid("unknown SLH-DSA parameter set " + pub["slhdsa_param"])
    cover = sha384(doc)
    with tempfile.TemporaryDirectory() as tmp:
        for i, ats in enumerate(chains[0]):
            alg = ats["digest_algorithm"]
            if alg.native is not None and alg["algorithm"].dotted != SHA384_OID:
                raise Invalid(f"archive timestamp {i} does not use SHA-384")
            rht = [[h.native for h in lst] for lst in ats["reduced_hashtree"]]
            try:
                root = tree_root(cover, rht)
            except Invalid:
                raise Invalid("file has changed since it was sealed" if i == 0
                              else f"renewal {i} does not cover the timestamp before it") from None
            token = ats["time_stamp"].dump()
            check_timestamp(tmp, token, root, roots_pem, i)

            payload = seal_payload(ats, i)
            if sha384(raw_meta(payload)) not in rht[0]:
                raise Invalid(f"archive timestamp {i}: sealed file name or PDF check was altered")
            seal = json.loads(payload)["seal"]
            if base64.b64decode(seal["root"]) != root:
                raise Invalid(f"archive timestamp {i}: seal is for another root")
            msg, version = statement(seal, token)
            verify_sig(tmp, f"ML-DSA-87 ({i})", MLDSA87_OID, mldsa_pub, msg,
                       base64.b64decode(seal["mldsa87_sig"]), version)
            verify_sig(tmp, f"SLH-DSA ({i})", slh_oid, slh_pub, msg,
                       base64.b64decode(seal["slhdsa_sig"]), "" if version == "qvault-seal/v5" else version)
            cover = sha384(token)
    return len(chains[0])


def seal_payload(ats: ArchiveTimeStamp, i: int) -> bytes:
    """The single Q-Vault seal attribute value (an OCTET STRING of JSON)."""
    found = [a for a in ats["attributes"] or [] if a["type"].dotted == SEAL_ATTR_OID]
    if len(found) != 1 or len(found[0]["values"]) != 1:
        raise Invalid(f"archive timestamp {i} needs exactly one Q-Vault seal attribute value")
    return core.OctetString.load(found[0]["values"][0].dump()).native


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    path, proof_path, pub_path, roots_pem = sys.argv[1:]
    with open(path, "rb") as f:
        doc = f.read()
    with open(proof_path, "rb") as f:
        proof = f.read()
    with open(pub_path, "rb") as f:
        pub = json.load(f)
    try:
        n = verify(doc, proof, pub, roots_pem)
    except Invalid as e:
        print("INVALID:", e)
        return 1
    except (ValueError, KeyError, TypeError) as e:  # malformed proof or key file
        print("INVALID: unreadable proof or key:", e)
        return 1
    print(f"VALID: hash tree, {n} timestamp(s) and both post-quantum signatures check out independently")
    return 0


if __name__ == "__main__":
    sys.exit(main())
