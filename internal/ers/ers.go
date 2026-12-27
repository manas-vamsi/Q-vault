// Package ers encodes and decodes RFC 4998 Evidence Records (DER).
//
// A Q-Vault proof is one EvidenceRecord with one ArchiveTimeStamp: the
// reduced hash tree of the document, the RFC 3161 timestamp over the tree
// root, and one extra attribute holding Q-Vault's post-quantum seal. Any
// RFC 4998 verifier can check document -> root -> timestamp; Q-Vault also
// checks the seal attribute.
package ers

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

var oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}

// SealAttrOID is the attribute type for Q-Vault's seal:
// 2.25.112949393375094175248656587334124752697 (a UUID OID per ITU-T X.667;
// UUID 54f9430b-3b8f-492c-8f63-db282cc6cf39).
// ponytail: move to an IANA Private Enterprise Number arc before 1.0.
var SealAttrOID = uuidOID("112949393375094175248656587334124752697")

type evidenceRecord struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier
	CryptoInfos      asn1.RawValue `asn1:"optional,tag:0"`
	EncryptionInfo   asn1.RawValue `asn1:"optional,tag:1"`
	Sequence         [][]archiveTimeStamp
}

type archiveTimeStamp struct {
	DigestAlgorithm pkix.AlgorithmIdentifier `asn1:"optional,tag:0"`
	Attributes      []attribute              `asn1:"optional,tag:1,set"`
	ReducedHashtree [][][]byte               `asn1:"optional,tag:2"`
	TimeStamp       asn1.RawValue
}

// attribute keeps its type as raw DER: Go's ObjectIdentifier can't hold the
// 128-bit arc of a UUID OID.
type attribute struct {
	Type   asn1.RawValue
	Values []asn1.RawValue `asn1:"set"`
}

// Stamp is one Archive Timestamp: a reduced hash tree, the RFC 3161 token
// over its root, and Q-Vault's seal attribute payload (nil if absent).
type Stamp struct {
	ReducedHashtree [][][]byte
	TimeStamp       []byte // RFC 3161 TimeStampToken (CMS ContentInfo, DER)
	Seal            []byte
}

// Record is a Q-Vault evidence record: the initial Archive Timestamp followed
// by its timestamp renewals, i.e. one RFC 4998 ArchiveTimeStampChain.
type Record struct {
	Stamps []Stamp
}

// Marshal encodes r as a DER EvidenceRecord (version 1, SHA-384).
func Marshal(r Record) ([]byte, error) {
	if len(r.Stamps) == 0 {
		return nil, errors.New("ers: at least one archive timestamp is required")
	}
	sha384 := pkix.AlgorithmIdentifier{Algorithm: oidSHA384}
	chain := make([]archiveTimeStamp, len(r.Stamps))
	for i, st := range r.Stamps {
		if len(st.TimeStamp) == 0 {
			return nil, errors.New("ers: a timestamp is required")
		}
		ats := archiveTimeStamp{
			DigestAlgorithm: sha384,
			ReducedHashtree: st.ReducedHashtree,
			TimeStamp:       asn1.RawValue{FullBytes: st.TimeStamp},
		}
		if st.Seal != nil {
			val, err := asn1.Marshal(st.Seal)
			if err != nil {
				return nil, err
			}
			ats.Attributes = []attribute{{Type: asn1.RawValue{FullBytes: SealAttrOID}, Values: []asn1.RawValue{{FullBytes: val}}}}
		}
		chain[i] = ats
	}
	return asn1.Marshal(evidenceRecord{
		Version:          1,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{sha384},
		Sequence:         [][]archiveTimeStamp{chain},
	})
}

// Unmarshal decodes a DER EvidenceRecord with one SHA-384
// ArchiveTimeStampChain (an initial timestamp plus any timestamp renewals).
// ponytail: hash-tree renewal (several chains) comes when SHA-384 needs replacing.
func Unmarshal(der []byte) (Record, error) {
	var er evidenceRecord
	rest, err := asn1.Unmarshal(der, &er)
	if err != nil {
		return Record{}, fmt.Errorf("not an RFC 4998 evidence record: %w", err)
	}
	if len(rest) != 0 {
		return Record{}, errors.New("evidence record has trailing data")
	}
	if er.Version != 1 {
		return Record{}, fmt.Errorf("evidence record version %d, want 1", er.Version)
	}
	if len(er.Sequence) != 1 || len(er.Sequence[0]) == 0 {
		return Record{}, errors.New("evidence record uses hash-tree renewal or is empty; not supported yet")
	}
	var r Record
	for _, ats := range er.Sequence[0] {
		if a := ats.DigestAlgorithm.Algorithm; len(a) != 0 && !a.Equal(oidSHA384) {
			return Record{}, fmt.Errorf("hash algorithm %v not supported (want SHA-384)", a)
		}
		// The timestamp is a CMS ContentInfo, i.e. a SEQUENCE. Without this
		// check a misplaced [1] attribute set could land in TimeStamp.
		if ts := ats.TimeStamp; ts.Class != asn1.ClassUniversal || ts.Tag != asn1.TagSequence || !ts.IsCompound {
			return Record{}, errors.New("archive timestamp's timestamp is not a SEQUENCE")
		}
		st := Stamp{ReducedHashtree: ats.ReducedHashtree, TimeStamp: ats.TimeStamp.FullBytes}
		for _, a := range ats.Attributes {
			if string(a.Type.FullBytes) != string(SealAttrOID) {
				continue
			}
			if len(a.Values) != 1 {
				return Record{}, errors.New("Q-Vault attribute must have exactly one value")
			}
			if _, err := asn1.Unmarshal(a.Values[0].FullBytes, &st.Seal); err != nil {
				return Record{}, fmt.Errorf("Q-Vault attribute: %w", err)
			}
		}
		r.Stamps = append(r.Stamps, st)
	}
	return r, nil
}

// uuidOID returns the DER encoding of OID 2.25.<n>.
func uuidOID(n string) []byte {
	v, ok := new(big.Int).SetString(n, 10)
	if !ok {
		panic("ers: bad UUID OID")
	}
	body := append([]byte{2*40 + 25}, base128(v)...)
	return append([]byte{0x06, byte(len(body))}, body...)
}

func base128(v *big.Int) []byte {
	if v.Sign() == 0 {
		return []byte{0}
	}
	var out []byte
	x := new(big.Int).Set(v)
	mask := big.NewInt(0x7f)
	for x.Sign() > 0 {
		b := byte(new(big.Int).And(x, mask).Uint64())
		if len(out) > 0 {
			b |= 0x80
		}
		out = append([]byte{b}, out...)
		x.Rsh(x, 7)
	}
	return out
}
