package relay

import (
	"crypto"
	"encoding/json"
	"testing"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/signature"
)

// forwardedParams builds a forwarded deliver's params: alice's message,
// carried by relay-a, then relay-b (the peer under test), each entry
// signed. senderSig, when set, is a section 5.4 signature over the content
// made by the sender.
func forwardedParams(t *testing.T, a, b *chainKeys, senderSigner *chainKeys) []byte {
	t.Helper()
	meta := wmp.Metadata{Version: wmp.Version, SessionID: "ses-1", Sender: "x509:san:dns:alice.example.eu"}
	if senderSigner != nil {
		content, err := signature.ContentObject(deliverParams)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signature.Sign(content, senderSigner.signer, signature.Options{KeyID: "alice#key-1"})
		if err != nil {
			t.Fatal(err)
		}
		meta.Signature = sig
	}
	if err := AppendIntake(&meta, deliverParams, "wss://relay-a.example.eu/wmp", "x509:san:dns:relay-a.example.eu", a.signer, signature.Options{KeyID: "relay-a#key-1"}); err != nil {
		t.Fatal(err)
	}
	if err := AppendIntake(&meta, deliverParams, "wss://relay-b.example.eu/wmp", "x509:san:dns:relay-b.example.eu", b.signer, signature.Options{KeyID: "relay-b#key-1"}); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"wmp":          meta,
		"to":           []string{"x509:san:dns:bob.example.eu"},
		"content_type": "text/plain",
		"body":         "hello",
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The forwarding checks of WMP Core 8.7.3, on a connection authenticated
// as relay-b: the last chain entry names relay-b and its signature (and
// the earlier entries') verify; the peer is trusted for the sender's
// identifier, or the sender's section 5.4 signature stands in; nothing
// else is accepted, and a peer with no entry is trusted for nothing.
func TestAcceptForwarded(t *testing.T) {
	a := newChainKeys(t, "relay-a#key-1")
	b := newChainKeys(t, "relay-b#key-1")
	sender := newChainKeys(t, "alice#key-1")
	resolveAll := keysOf{
		"relay-a#key-1": &a.key.PublicKey,
		"relay-b#key-1": &b.key.PublicKey,
		"alice#key-1":   &sender.key.PublicKey,
	}
	verifyChain := resolveAll.verify
	verifySender := func(sig string, content []byte) (string, error) {
		if _, err := (&signature.Verifier{ResolveKey: func(k string) (crypto.PublicKey, error) {
			if pub, ok := resolveAll[k]; ok {
				return pub, nil
			}
			return nil, errNotFound
		}}).Verify(sig, content); err != nil {
			return "", err
		}
		// The test's resolver maps the kid to the sender it belongs to.
		return "x509:san:dns:alice.example.eu", nil
	}

	t.Run("trusted for the sender", func(t *testing.T) {
		p := &ForwardingPolicy{Peers: map[string]PeerEntry{
			"x509:san:dns:relay-b.example.eu": {TrustedFor: proof.IdentifierEntries{"x509:san:dns:alice.example.eu"}},
		}}
		params := forwardedParams(t, a, b, nil)
		if err := p.AcceptForwarded(params, "x509:san:dns:relay-b.example.eu", verifyChain, verifySender); err != nil {
			t.Fatalf("trusted: %v", err)
		}
	})

	t.Run("the last entry must name the peer", func(t *testing.T) {
		p := &ForwardingPolicy{Peers: map[string]PeerEntry{
			"x509:san:dns:relay-c.example.eu": {TrustedFor: proof.IdentifierEntries{"x509:san:dns:alice.example.eu"}},
		}}
		params := forwardedParams(t, a, b, nil)
		if err := p.AcceptForwarded(params, "x509:san:dns:relay-c.example.eu", verifyChain, verifySender); err == nil {
			t.Fatal("a peer the last entry does not name must be refused")
		}
	})

	t.Run("a peer with no entry is trusted for nothing", func(t *testing.T) {
		p := &ForwardingPolicy{}
		params := forwardedParams(t, a, b, nil)
		if err := p.AcceptForwarded(params, "x509:san:dns:relay-b.example.eu", verifyChain, verifySender); err == nil {
			t.Fatal("an unconfigured peer must be trusted for nothing")
		}
	})

	t.Run("a broken chain is refused", func(t *testing.T) {
		p := &ForwardingPolicy{Peers: map[string]PeerEntry{
			"x509:san:dns:relay-b.example.eu": {TrustedFor: proof.IdentifierEntries{"x509:san:dns:alice.example.eu"}},
		}}
		params := forwardedParams(t, a, b, nil)
		// Tamper with the content: the chain's hash breaks.
		broken := []byte(string(params)[:len(params)-3] + `"}`)
		_ = broken
		var parsed map[string]json.RawMessage
		if json.Unmarshal(params, &parsed) != nil {
			t.Fatal(params)
		}
		parsed["body"] = json.RawMessage(`"TAMPERED"`)
		out, _ := json.Marshal(parsed)
		if err := p.AcceptForwarded(out, "x509:san:dns:relay-b.example.eu", verifyChain, verifySender); err == nil {
			t.Fatal("a broken chain must be refused")
		}
	})

	t.Run("a sender outside the peer's entries needs a signature", func(t *testing.T) {
		p := &ForwardingPolicy{Peers: map[string]PeerEntry{
			"x509:san:dns:relay-b.example.eu": {TrustedFor: proof.IdentifierEntries{"x509:san:dns:other.example.eu"}},
		}}
		unsigned := forwardedParams(t, a, b, nil)
		if err := p.AcceptForwarded(unsigned, "x509:san:dns:relay-b.example.eu", verifyChain, verifySender); err == nil {
			t.Fatal("an unsigned sender outside the entries must be refused")
		}
		// The sender's own section 5.4 signature stands in (8.7.3).
		signed := forwardedParams(t, a, b, sender)
		if err := p.AcceptForwarded(signed, "x509:san:dns:relay-b.example.eu", verifyChain, verifySender); err != nil {
			t.Fatalf("a signed sender outside the entries: %v", err)
		}
	})

	t.Run("a forged signature is refused", func(t *testing.T) {
		p := &ForwardingPolicy{Peers: map[string]PeerEntry{
			"x509:san:dns:relay-b.example.eu": {TrustedFor: proof.IdentifierEntries{"x509:san:dns:other.example.eu"}},
		}}
		// Signed by someone else, claiming alice: the established sender
		// does not match wmp.sender.
		mallory := newChainKeys(t, "mallory#key-1")
		params := forwardedParams(t, a, b, mallory)
		if err := p.AcceptForwarded(params, "x509:san:dns:relay-b.example.eu", verifyChain, verifySender); err == nil {
			t.Fatal("a forged signature must be refused")
		}
	})
}

// The outstanding-request registry of one relay-to-relay connection
// (8.7.3): a response is accepted on the authenticated connection plus an
// outstanding request id; two outstanding requests with the same id are
// not kept — the second is held; and a relay never rewrites a forwarded
// id (the registry works on the id the request carried).
func TestOutstandingRequests(t *testing.T) {
	r := NewRequests()
	if !r.Track("req-1") {
		t.Fatal("the first request must be trackable")
	}
	if r.Track("req-1") {
		t.Fatal("a second outstanding request with the same id must be held, not tracked")
	}
	if !r.Take("req-1") {
		t.Fatal("the response to the outstanding request must be accepted")
	}
	// The held one goes next (8.7.3: held until the first was answered).
	if !r.Take("req-1") {
		t.Fatal("the held request's response must be accepted after the re-send")
	}
	if r.Take("req-1") {
		t.Fatal("a response with no outstanding request must not be accepted")
	}
	if r.Take("never-tracked") {
		t.Fatal("a response for an unknown id must not be accepted")
	}
	// Notifications track nothing (8.7.3: the id of a notification is
	// absent).
	if !r.Track("") {
		t.Fatal("a notification must not be held")
	}
}

// One WMP-over-AS4 payload is one complete JSON-RPC message
// (wmp-edelivery 7.4): a request keeps its method, a response carries its
// id, and anything else — params alone, a batch, a fragment — is refused.
func TestParseWMPOverAS4(t *testing.T) {
	kind, method, err := ParseWMPOverAS4([]byte(`{"jsonrpc":"2.0","id":"1","method":"wmp.message.deliver","params":{"wmp":{"version":"0.1"},"body":"hi"}}`))
	if err != nil || kind != WMPMessageRequest || method != "wmp.message.deliver" {
		t.Fatalf("a request: %v %v %v", kind, method, err)
	}
	kind, method, err = ParseWMPOverAS4([]byte(`{"jsonrpc":"2.0","id":"1","result":{"wmp":{"version":"0.1"}}}`))
	if err != nil || kind != WMPMessageResponse || method != "" {
		t.Fatalf("a response: %v %v %v", kind, method, err)
	}
	for name, payload := range map[string]string{
		"params alone":             `{"wmp":{"version":"0.1"},"body":"hi"}`,
		"a batch":                  `[{"jsonrpc":"2.0","id":"1","method":"wmp.message.deliver","params":{"wmp":{"version":"0.1"}}}]`,
		"garbage":                  `not json at all`,
		"a response without id":    `{"jsonrpc":"2.0","result":{}}`,
		"a request without params": `{"jsonrpc":"2.0","id":"1","method":"wmp.message.deliver"}`,
	} {
		if kind, _, err := ParseWMPOverAS4([]byte(payload)); err == nil || kind != WMPMessageRefused {
			t.Errorf("%s: kind %v err %v, want refused", name, kind, err)
		}
	}
}
