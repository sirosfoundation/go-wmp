package mls

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
)

// keyPackageRefLabel is the RefHash label of a KeyPackageRef (RFC 9420
// Section 5.2): MakeKeyPackageRef(value) =
// RefHash("MLS 1.0 KeyPackage Reference", value).
const keyPackageRefLabel = "MLS 1.0 KeyPackage Reference"

// KeyPackageRef computes the KeyPackageRef of an encoded MLS KeyPackage per
// RFC 9420 Section 5.2: the hash, over the varint-framed label and the
// encoded KeyPackage, of the cipher suite the KeyPackage itself names (its
// second TLS field). The result is base64url without padding — the `id`
// member a published KeyPackage list carries (WMP MLS Section 2.3, spec
// #63), the same value a Welcome names the KeyPackage by.
func KeyPackageRef(keyPackage []byte) (string, error) {
	h, err := keyPackageHash(keyPackage)
	if err != nil {
		return "", err
	}
	h.Write(appendTLSVector(nil, []byte(keyPackageRefLabel)))
	h.Write(appendTLSVector(nil, keyPackage))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// keyPackageHash reads the cipher suite out of the encoded KeyPackage
// (version and cipher_suite, two uint16s each, RFC 9420 Section 10) and
// returns its hash function.
func keyPackageHash(keyPackage []byte) (hash.Hash, error) {
	const headerLen = 4 // ProtocolVersion (2) + CipherSuite (2)
	if len(keyPackage) < headerLen {
		return nil, fmt.Errorf("mls: KeyPackage is %d bytes, shorter than its %d-byte header", len(keyPackage), headerLen)
	}
	switch suite := binary.BigEndian.Uint16(keyPackage[2:4]); suite {
	case 0x0001, 0x0002, 0x0003: // DHKEMX25519/P256 ... SHA256
		return sha256.New(), nil
	case 0x0004, 0x0005, 0x0006: // DHKEMX448/P521 ... SHA512
		return sha512.New(), nil
	case 0x0007: // DHKEMP384 AES256GCM SHA384 P384
		return sha512.New384(), nil
	default:
		return nil, fmt.Errorf("mls: KeyPackage names unknown cipher suite 0x%04x", suite)
	}
}

// appendTLSVector appends the RFC 9420 Section 2.1.2 encoding of value to
// dst: the length as a variable-length integer (1, 2 or 4 bytes, the two
// high bits of the first byte) followed by the bytes.
func appendTLSVector(dst, value []byte) []byte {
	n := len(value)
	switch {
	case n < 1<<6:
		dst = append(dst, byte(n))
	case n < 1<<14:
		dst = append(dst, byte(0x40|(n>>8)), byte(n))
	default: // < 1<<30: no KeyPackage reaches a third of a gigabyte
		dst = append(dst, byte(0x80|(n>>24)), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(dst, value...)
}

// NewKeyPackage builds one published KeyPackage entry from an encoded MLS
// KeyPackage: the cipher suite is the one the package itself names, and the
// id is computed from it — the KeyPackageRef (RFC 9420 5.2), base64url
// without padding (WMP MLS 2.3, spec #63).
func NewKeyPackage(encoded []byte) (KeyPackage, error) {
	ref, err := KeyPackageRef(encoded)
	if err != nil {
		return KeyPackage{}, err
	}
	return KeyPackage{
		ID:          ref,
		CipherSuite: int(binary.BigEndian.Uint16(encoded[2:4])),
		KeyPackage:  base64.RawURLEncoding.EncodeToString(encoded),
	}, nil
}

// ValidateKeyPackages checks a list of published KeyPackages the way WMP
// MLS Section 2.3 (spec #63) requires of a recipient: recompute each
// entry's KeyPackageRef from its key_package — never trusting the id the
// list carries — and treat an entry whose id differs as invalid. An entry
// whose key_package does not decode, or names a cipher suite this package
// cannot hash, is invalid too.
func ValidateKeyPackages(keyPackages []KeyPackage) error {
	for i := range keyPackages {
		kp := &keyPackages[i]
		if kp.KeyPackage == "" {
			return fmt.Errorf("mls: KeyPackage entry %d has no key_package", i)
		}
		raw, err := base64.RawURLEncoding.DecodeString(kp.KeyPackage)
		if err != nil {
			// The list may carry padded base64url; the id may not.
			if raw, err = base64.URLEncoding.DecodeString(kp.KeyPackage); err != nil {
				return fmt.Errorf("mls: KeyPackage entry %d has an undecodable key_package", i)
			}
		}
		ref, err := KeyPackageRef(raw)
		if err != nil {
			return fmt.Errorf("mls: KeyPackage entry %d: %w", i, err)
		}
		if kp.ID != ref {
			return fmt.Errorf("mls: KeyPackage entry %d has id %q, want its KeyPackageRef %q", i, kp.ID, ref)
		}
	}
	return nil
}
