package proof

import (
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

// The jti replay cache is mandatory (WMP Core 4.4.8): a Verifier without
// one refuses every proof, and one that cannot be consulted refuses the
// request (ErrCacheUnavailable, answered 503), the proof unchecked.
func TestReplayCacheIsMandatory(t *testing.T) {
	f := newFixture(t, elliptic.P256())
	f.verifier.Replay = nil
	if _, err := f.verifier.Verify(f.proof(t), f.want); err == nil {
		t.Fatal("a verifier without a replay cache must refuse every proof")
	}
	f.verifier.Replay = NewMemoryReplayCache()
	if _, err := f.verifier.Verify(f.proof(t), f.want); err != nil {
		t.Fatalf("with a cache: %v", err)
	}

	// A cache that cannot be consulted: the proof is not wrong, the
	// receiver cannot check it — ErrCacheUnavailable, not ErrInvalid.
	f.verifier.Replay = failingCache{}
	_, err := f.verifier.Verify(f.proof(t), f.want)
	if !errors.Is(err, ErrCacheUnavailable) {
		t.Fatalf("unavailable cache: %v, want ErrCacheUnavailable", err)
	}
	if errors.Is(err, ErrInvalid) {
		t.Fatal("an unavailable cache is not an invalid proof (503, not 401)")
	}
}

// failingCache fails every consultation, standing in for a shared store
// that is down.
type failingCache struct{}

func (failingCache) Seen(string, time.Time) (bool, error) {
	return false, errors.New("store down")
}

// The x5c bound (WMP Core 4.4.8, chain length): the receiver bounds the
// chain; it accepts chains of up to DefaultMaxChainLen (4) certificates
// and MAY accept more by raising the bound; a chain past the bound is
// refused as any failed check.
func TestChainLengthBound(t *testing.T) {
	f := newFixture(t, elliptic.P256())
	if _, err := f.verifier.Verify(f.proof(t), f.want); err != nil {
		t.Fatalf("the fixture's chain: %v", err)
	}

	long := append(append([]*x509.Certificate(nil), f.creator.Chain...), f.pki.ca, f.pki.ca, f.pki.ca)
	f.creator.Chain = long
	if len(long) <= DefaultMaxChainLen {
		t.Fatalf("the test chain is %d long; it must exceed the bound of %d", len(long), DefaultMaxChainLen)
	}
	if _, err := f.verifier.Verify(f.proof(t), f.want); err == nil {
		t.Fatal("a chain past the bound must be refused")
	}

	f.verifier.MaxChainLen = len(long) // MAY accept more (4.4.8)
	if _, err := f.verifier.Verify(f.proof(t), f.want); err != nil {
		t.Fatalf("the raised bound must accept the longer chain: %v", err)
	}
}

// Each trust anchor lists the identifiers it may vouch for (WMP Core
// 8.2.2): a literal prefix or, for the DNS-based scheme, a domain entry on
// a label boundary; an anchor with no entries vouches for nothing.
func TestAnchorIdentifierEntries(t *testing.T) {
	cases := []struct {
		identifier string
		entry      string
		want       bool
	}{
		{"did:web:example.eu:alice", "did:web:example.eu:", true},
		{"did:web:example.eu:", "did:web:example.eu:", true},
		{"did:web:example.com:alice", "did:web:example.eu:", false},
		{"x509:san:dns:example.eu", "x509:san:dns:example.eu", true},
		{"x509:san:dns:alice.example.eu", "x509:san:dns:example.eu", true},
		{"x509:san:dns:deep.alice.example.eu", "x509:san:dns:example.eu", true},
		{"x509:san:dns:notexample.eu", "x509:san:dns:example.eu", false},
		{"x509:san:dns:example.eu.evil.com", "x509:san:dns:example.eu", false},
		{"x509:san:dns:example.com", "x509:san:dns:example.eu", false},
		// A wildcard has no meaning and is not interpreted (8.2.2).
		{"x509:san:dns:alice.example.eu", "x509:san:dns:*.example.eu", false},
	}
	for _, tc := range cases {
		if got := (IdentifierEntries{tc.entry}).VouchesFor(tc.identifier); got != tc.want {
			t.Errorf("entry %q vouches for %q = %v, want %v", tc.entry, tc.identifier, got, tc.want)
		}
	}
	if (IdentifierEntries{}).VouchesFor("did:web:example.eu:alice") {
		t.Error("an anchor with no entries vouches for nothing (8.2.2)")
	}
}

// The per-anchor rule (WMP Core 8.2.2): the anchor that vouches for a
// chain is the one whose root verifies it, and the leaf's identifiers must
// be inside that anchor's entries — one outside is refused, chain or no
// chain.
func TestAnchorVouchesPerChain(t *testing.T) {
	f := newFixture(t, elliptic.P256())
	leaf := "x509:san:uri:https://wallet.example.com"

	inside := Anchor{Roots: f.pki.roots, Identifiers: IdentifierEntries{"x509:san:uri:https://wallet.example.com"}}
	v := &Verifier{Now: fixedNow, Replay: NewMemoryReplayCache(), Anchors: []Anchor{inside}}
	if _, err := v.Verify(f.proof(t), f.want); err != nil {
		t.Fatalf("an identifier inside its anchor's entries: %v", err)
	}

	// An anchor with no entries vouches for nothing — the chain verifies,
	// the identifier is outside, the proof is refused.
	v.Anchors = []Anchor{{Roots: f.pki.roots}}
	if _, err := v.Verify(f.proof(t), f.want); err == nil {
		t.Fatal("an anchor with no entries must vouch for nothing")
	}

	// A certificate whose identifier is outside the vouching anchor's
	// entries is refused, whatever its chain.
	outside := Anchor{Roots: f.pki.roots, Identifiers: IdentifierEntries{"x509:san:uri:https://other.example.com"}}
	v.Anchors = []Anchor{outside}
	if _, err := v.Verify(f.proof(t), f.want); err == nil {
		t.Fatalf("the identifier %s must be outside the anchor's entries", leaf)
	}
}
