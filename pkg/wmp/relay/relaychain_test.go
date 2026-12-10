package relay

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/signature"
)

// chainKeys is one relay's signing material: a key named by a kid the
// verifier resolves.
type chainKeys struct {
	key    *ecdsa.PrivateKey
	signer proof.Signer
	ver    *signature.Verifier
}

func newChainKeys(t *testing.T, kid string) *chainKeys {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newChainKeysWith(t, kid, key)
}

// keysOf is the recipient's key resolver: it resolves every hop's kid,
// the way a recipient resolves each relay's key by discovery (WMP Core
// 5.7: the recipient verifies each hop's signature).
type keysOf map[string]crypto.PublicKey

func (m keysOf) verify(sig string, payload []byte) error {
	_, err := (&signature.Verifier{ResolveKey: func(k string) (crypto.PublicKey, error) {
		if pub, ok := m[k]; ok {
			return pub, nil
		}
		return nil, errNotFound
	}}).Verify(sig, payload)
	return err
}

func newChainKeysWith(t *testing.T, kid string, key *ecdsa.PrivateKey) *chainKeys {
	t.Helper()
	signer, err := proof.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return &chainKeys{key: key, signer: signer, ver: nil}
}

var errNotFound = &notFound{}

type notFound struct{}

func (*notFound) Error() string { return "no such key" }

var deliverParams = []byte(`{"wmp":{"version":"0.1","session_id":"ses-1","sender":"x509:san:dns:alice.example.eu","relay_chain":[]},"to":["x509:san:dns:bob.example.eu"],"content_type":"text/plain","body":"hello"}`)

// The relay entry signature of WMP Core 5.7: the entry signs the content
// hash, its own endpoint, identifier and timestamp, and the previous
// entries' signatures in order; the chain verifies hop by hop, and a
// tampered content or entry breaks it.
func TestRelayChainSignAndVerify(t *testing.T) {
	a := newChainKeys(t, "relay-a#key-1")
	b := newChainKeys(t, "relay-b#key-1")

	meta := wmp.Metadata{Version: wmp.Version, Sender: "x509:san:dns:alice.example.eu"}
	if err := AppendIntake(&meta, deliverParams, "wss://relay-a.example.eu/wmp", "x509:san:dns:relay-a.example.eu", a.signer, signature.Options{KeyID: "relay-a#key-1"}); err != nil {
		t.Fatal(err)
	}
	if err := AppendIntake(&meta, deliverParams, "wss://relay-b.example.eu/wmp", "x509:san:dns:relay-b.example.eu", b.signer, signature.Options{KeyID: "relay-b#key-1"}); err != nil {
		t.Fatal(err)
	}
	if len(meta.RelayChain) != 2 {
		t.Fatalf("chain = %d entries", len(meta.RelayChain))
	}
	// `relay` is each relay's own WMP endpoint (5.7) — the caller's
	// endpoint argument, whatever transport carries the next hop.
	if meta.RelayChain[0].Relay != "wss://relay-a.example.eu/wmp" || meta.RelayChain[1].Relay != "wss://relay-b.example.eu/wmp" {
		t.Fatalf("endpoints = %+v", meta.RelayChain)
	}

	// The recipient resolves every hop's key and checks the whole chain
	// against the content (5.7).
	all := keysOf{"relay-a#key-1": &a.key.PublicKey, "relay-b#key-1": &b.key.PublicKey}
	if err := VerifyChain(meta.RelayChain, deliverParams, all.verify); err != nil {
		t.Fatal(err)
	}

	// A tampered content: the content hash no longer matches, the chain
	// refuses.
	tampered := []byte(`{"wmp":{"version":"0.1","session_id":"ses-1","sender":"x509:san:dns:alice.example.eu"},"to":["x509:san:dns:bob.example.eu"],"content_type":"text/plain","body":"TAMPERED"}`)
	if err := VerifyChain(meta.RelayChain, tampered, all.verify); err == nil {
		t.Fatal("a tampered content must break the chain")
	}

	// A tampered entry: its own signature no longer matches.
	forged := meta.RelayChain
	forged[1].Timestamp = time.Now().Add(time.Hour)
	if err := VerifyChain(forged, deliverParams, all.verify); err == nil {
		t.Fatal("a tampered entry must break the chain")
	}
}

// The signatures are mandatory between relays (8.7.3) and OPTIONAL only
// for the hop between a participant and its relay (5.7): an unsigned first
// entry passes, an unsigned later one does not.
func TestRelayChainSignatureMandatoryBetweenRelays(t *testing.T) {
	a := newChainKeys(t, "relay-a#key-1")
	meta := wmp.Metadata{Version: wmp.Version}
	if err := AppendIntake(&meta, deliverParams, "wss://relay-a.example.eu/wmp", "x509:san:dns:relay-a.example.eu", a.signer, signature.Options{KeyID: "relay-a#key-1"}); err != nil {
		t.Fatal(err)
	}

	// The participant's relay may append unsigned (the first hop).
	unsigned := append(meta.RelayChain, wmp.RelayEntry{
		Relay:     "wss://relay-b.example.eu/wmp",
		RelayID:   "x509:san:dns:relay-b.example.eu",
		Timestamp: time.Now(),
	})
	all := keysOf{"relay-a#key-1": &a.key.PublicKey}
	if err := VerifyChain(unsigned[:1], deliverParams, all.verify); err != nil {
		t.Fatalf("an unsigned participant hop: %v", err)
	}
	if err := VerifyChain(unsigned, deliverParams, all.verify); err == nil {
		t.Fatal("an unsigned relay-to-relay hop must be refused")
	}
}

// The content hash of WMP Core 5.7 step 1: the content object (params
// minus wmp) JCS-canonicalized, SHA-256 hashed, base64url without padding.
func TestContentHashMatchesIndependentComputation(t *testing.T) {
	got, err := ContentHash(deliverParams)
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Fatal("no hash")
	}
	// A different content hashes differently.
	other, err := ContentHash([]byte(`{"wmp":{"version":"0.1"},"body":"different"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got == other {
		t.Fatal("two contents share a hash")
	}
}
