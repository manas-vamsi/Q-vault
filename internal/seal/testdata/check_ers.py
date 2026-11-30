"""Independent RFC 4998 check: python check_ers.py <proof.ers> <document>.

Parses the evidence record with asn1crypto (strict DER), recomputes the
document's path to the root per RFC 4998 section 4.3, and checks that the
RFC 3161 timestamp's imprint is that root. Shares no code with Q-Vault.
Prints OK and the attribute OIDs, or exits non-zero.
"""

import hashlib
import sys

from asn1crypto import algos, cms, core, tsp  # noqa: F401  (tsp registers TSTInfo)


class PartialHashtree(core.SequenceOf):
    _child_spec = core.OctetString


class ReducedHashtree(core.SequenceOf):
    _child_spec = PartialHashtree


class AnySet(core.SetOf):
    _child_spec = core.Any


class Attribute(core.Sequence):
    _fields = [("type", core.ObjectIdentifier), ("values", AnySet)]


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
    _fields = [("encryption_info_type", core.ObjectIdentifier), ("encryption_info_value", core.Any)]


class EvidenceRecord(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("digest_algorithms", DigestAlgorithms),
        ("crypto_infos", CryptoInfos, {"implicit": 0, "optional": True}),
        ("encryption_info", EncryptionInfo, {"implicit": 1, "optional": True}),
        ("archive_time_stamp_sequence", ArchiveTimeStampSequence),
    ]


def sha384_sorted(hashes: list[bytes]) -> bytes:
    return hashlib.sha384(b"".join(sorted(hashes))).digest()


def check_stamp(ats: ArchiveTimeStamp, h: bytes, what: str) -> None:
    """RFC 4998 sections 4.3 and 5.3: h is in the first list, and the
    timestamp's imprint is the root computed from the reduced hash tree."""
    assert ats["digest_algorithm"]["algorithm"].native == "sha384", "digest algorithm"
    lists = [[x.native for x in pht] for pht in ats["reduced_hashtree"]]
    assert h in lists[0], what + " not in first list"
    cur = sha384_sorted(lists[0])
    for lst in lists[1:]:
        cur = sha384_sorted(lst + [cur])

    ci = ats["time_stamp"]
    assert ci["content_type"].native == "signed_data", "timestamp is not SignedData"
    eci = ci["content"]["encap_content_info"]
    assert eci["content_type"].native == "tst_info", "not an RFC 3161 token"
    mi = eci["content"].parsed["message_imprint"]
    assert mi["hash_algorithm"]["algorithm"].native == "sha384", "imprint algorithm"
    assert mi["hashed_message"].native == cur, "timestamp does not cover the tree root"


def main(ers_path: str, doc_path: str) -> None:
    er = EvidenceRecord.load(open(ers_path, "rb").read(), strict=True)
    assert er["version"].native == 1, "version"
    chain = er["archive_time_stamp_sequence"][0]

    # The initial archive timestamp covers the document; each timestamp
    # renewal covers the hash of the previous timeStamp field (section 5.2).
    h = hashlib.sha384(open(doc_path, "rb").read()).digest()
    for i, ats in enumerate(chain):
        check_stamp(ats, h, "document hash" if i == 0 else "previous timestamp hash")
        h = hashlib.sha384(ats["time_stamp"].dump()).digest()

    oids = [a["type"].dotted for a in chain[0]["attributes"]]
    print("OK", " ".join(oids), "renewals=%d" % (len(chain) - 1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
