package mls

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// keyPackage builds the TLS encoding of a minimal KeyPackage: version 1 and
// the named cipher suite, then payload. RFC 9420 5.2 reads the suite the
// KeyPackage itself names, so only the header is real.
func keyPackage(suite uint16, payload []byte) []byte {
	kp := make([]byte, 4+len(payload))
	kp[0], kp[1] = 0x00, 0x01 // ProtocolVersion 1
	kp[2] = byte(suite >> 8)
	kp[3] = byte(suite)
	copy(kp[4:], payload)
	return kp
}

// The known-answer values were computed with an independent implementation
// of RFC 9420 5.2 (the RefHash input framed by hand), so a change to the
// framing or the hash choice cannot pass unnoticed. The second case's
// package is 104 bytes long, so its length crosses into the two-byte
// varint of RFC 9420 2.1.2.
func TestKeyPackageRefKnownAnswers(t *testing.T) {
	cases := []struct {
		suite   uint16
		payload []byte
		want    string
	}{
		{0x0001, []byte("test"), "kMiDWMRuuEClH7OWF7ZFTPakgkz7a6D5fNHMHf97Npc"},
		{0x0001, []byte(strings.Repeat("A", 100)), "u-Z_Yh3rAKPt--hXfDR6GVM0MngpPbadCX_TQyGsIOI"},
		{0x0004, []byte("CCCCCCCCCC"), "EPbIoCyZ5QmQMmKzFzex1A5NksPUPD4glJM_jNgFN1_GVUf7WhdeBU5tFsPsliASlO_GvtYn4IuYm3Vx48yukg"},
	}
	for _, tc := range cases {
		got, err := KeyPackageRef(keyPackage(tc.suite, tc.payload))
		if err != nil {
			t.Fatalf("suite 0x%04x: %v", tc.suite, err)
		}
		if got != tc.want {
			t.Fatalf("suite 0x%04x ref = %q, want %q", tc.suite, got, tc.want)
		}
		if strings.Contains(got, "=") {
			t.Fatalf("ref %q is not base64url without padding", got)
		}
	}
}

// The suite sets the hash: 0x0007 is SHA-384, an unknown suite fails
// closed, and a header shorter than version+suite is not a KeyPackage.
func TestKeyPackageRefSuiteAndErrors(t *testing.T) {
	got, err := KeyPackageRef(keyPackage(0x0007, []byte("BBBBBBBBBB")))
	if err != nil {
		t.Fatal(err)
	}
	if want := "MeSIvi1dejuE5LUIOC1CDq-E4B-5Ukhv2hS9TZZpJKDLBJpsJOv-d8H9tZ9BFpVb"; got != want {
		t.Fatalf("0x0007 ref = %q, want %q", got, want)
	}
	if _, err := KeyPackageRef(keyPackage(0x00ff, []byte("x"))); err == nil {
		t.Fatal("unknown cipher suite must fail")
	}
	if _, err := KeyPackageRef([]byte{0x00}); err == nil {
		t.Fatal("a KeyPackage shorter than its header must fail")
	}
}

// The RFC 9420 2.1.2 length encoding: one byte below 64, two below 16384,
// four below 2^30.
func TestAppendTLSVector(t *testing.T) {
	cases := []struct {
		n    int
		want []byte
	}{
		{0, []byte{0x00}},
		{63, []byte{0x3f}},
		{64, []byte{0x40, 0x40}},
		{15293, []byte{0x7b, 0xbd}},
		{494878333, []byte{0x9d, 0x7f, 0x3e, 0x7d}},
	}
	for _, tc := range cases {
		got := appendTLSVector(nil, make([]byte, tc.n))
		if len(got) != len(tc.want)+tc.n {
			t.Fatalf("n=%d: got %d bytes, want %d", tc.n, len(got), len(tc.want)+tc.n)
		}
		if string(got[:len(tc.want)]) != string(tc.want) {
			t.Errorf("n=%d: header = % x, want % x", tc.n, got[:len(tc.want)], tc.want)
		}
	}
}

// A recipient of a published list recomputes every KeyPackageRef and treats
// an entry whose id differs as invalid (WMP MLS 2.3, spec #63): the padded
// base64url of the package is fine, a padded id is not.
func TestValidateKeyPackages(t *testing.T) {
	raw := keyPackage(0x0001, []byte("test"))
	ref, err := KeyPackageRef(raw)
	if err != nil {
		t.Fatal(err)
	}
	valid := KeyPackage{ID: ref, CipherSuite: 0x0001, KeyPackage: base64.RawURLEncoding.EncodeToString(raw)}
	if err := ValidateKeyPackages([]KeyPackage{valid}); err != nil {
		t.Fatalf("valid entry refused: %v", err)
	}

	padded := valid
	padded.KeyPackage = base64.URLEncoding.EncodeToString(raw)
	if err := ValidateKeyPackages([]KeyPackage{padded}); err != nil {
		t.Fatalf("padded key_package refused: %v", err)
	}

	wrongID := valid
	wrongID.ID = ref[:len(ref)-1] + "x"
	if err := ValidateKeyPackages([]KeyPackage{wrongID}); err == nil {
		t.Fatal("an id that differs from the KeyPackageRef must be invalid")
	}

	paddedID := valid
	paddedID.ID = ref + "=="
	if err := ValidateKeyPackages([]KeyPackage{paddedID}); err == nil {
		t.Fatal("a padded id differs from the base64url-without-padding ref")
	}

	noID := valid
	noID.ID = ""
	if err := ValidateKeyPackages([]KeyPackage{noID}); err == nil {
		t.Fatal("an absent id differs from the KeyPackageRef")
	}

	if err := ValidateKeyPackages([]KeyPackage{{ID: ref, KeyPackage: "!!!"}}); err == nil {
		t.Fatal("an undecodable key_package must be invalid")
	}
}

// The publisher side computes the id (the KeyPackageRef) from key_package:
// an empty id is filled in, an id that differs is refused (WMP MLS 2.3).
func TestNewKeyPackagesResolveResultIDs(t *testing.T) {
	raw := keyPackage(0x0001, []byte("wmp"))
	ref, err := KeyPackageRef(raw)
	if err != nil {
		t.Fatal(err)
	}

	res, err := NewKeyPackagesResolveResult("ses-1", "did:key:z6Mk", []KeyPackage{{CipherSuite: 0x0001, KeyPackage: base64.RawURLEncoding.EncodeToString(raw)}})
	if err != nil {
		t.Fatal(err)
	}
	var doc KeyPackagesResponse
	if err := json.Unmarshal(res.Metadata, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.KeyPackages[0].ID != ref {
		t.Fatalf("id = %q, want the computed KeyPackageRef %q", doc.KeyPackages[0].ID, ref)
	}
	// What the publisher computed, a recipient accepts.
	if err := ValidateKeyPackages(doc.KeyPackages); err != nil {
		t.Fatalf("published list refused: %v", err)
	}

	wrong := KeyPackage{ID: "not-the-ref", CipherSuite: 0x0001, KeyPackage: base64.RawURLEncoding.EncodeToString(raw)}
	if _, err := NewKeyPackagesResolveResult("ses-1", "did:key:z6Mk", []KeyPackage{wrong}); err == nil {
		t.Fatal("an id that differs from the KeyPackageRef must be refused")
	}
	if _, err := NewKeyPackagesResolveResult("ses-1", "did:key:z6Mk", []KeyPackage{{ID: ref}}); err == nil {
		t.Fatal("an entry without key_package must be refused")
	}
}
