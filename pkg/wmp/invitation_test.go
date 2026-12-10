package wmp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp/jcs"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/signature"
)

func TestNewInvitation(t *testing.T) {
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Provider != "x509:san:dns:wallet.example.com" {
		t.Fatalf("provider: %q", inv.Provider)
	}
	if inv.Sender != "did:key:z6MkTest" {
		t.Fatalf("sender: %q", inv.Sender)
	}
	if !strings.HasPrefix(inv.Nonce, "inv-") {
		t.Fatalf("nonce should start with inv-: %q", inv.Nonce)
	}
	if inv.Purpose != InvitationPurposeSession {
		t.Fatalf("purpose: %q", inv.Purpose)
	}
	if inv.IsExpired() {
		t.Fatal("new invitation should not be expired")
	}
}

func TestInvitationURIRoundTrip(t *testing.T) {
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	inv.Relay = "wss://wallet.example.com/wmp"
	inv.Label = "Test Wallet"
	inv.Signature = "eyJhbGciOiJFZERTQSJ9..fakesig"

	uri, err := inv.URI()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "wmp://invite?data=") {
		t.Fatalf("unexpected URI prefix: %q", uri)
	}

	parsed, err := ParseInvitationURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Provider != inv.Provider {
		t.Fatalf("provider mismatch: %q vs %q", parsed.Provider, inv.Provider)
	}
	if parsed.Sender != inv.Sender {
		t.Fatalf("sender mismatch: %q vs %q", parsed.Sender, inv.Sender)
	}
	if parsed.Nonce != inv.Nonce {
		t.Fatalf("nonce mismatch: %q vs %q", parsed.Nonce, inv.Nonce)
	}
	if parsed.Relay != inv.Relay {
		t.Fatalf("relay mismatch: %q vs %q", parsed.Relay, inv.Relay)
	}
	if parsed.Label != inv.Label {
		t.Fatalf("label mismatch: %q vs %q", parsed.Label, inv.Label)
	}
	if parsed.Signature != inv.Signature {
		t.Fatalf("signature mismatch: %q vs %q", parsed.Signature, inv.Signature)
	}
}

func TestInvitationHTTPSURIRoundTrip(t *testing.T) {
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	inv.Signature = "eyJ..sig"

	uri, err := inv.HTTPSURI()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "https://wallet.example.com/wmp/invite#") {
		t.Fatalf("unexpected HTTPS URI: %q", uri)
	}

	parsed, err := ParseInvitationURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Nonce != inv.Nonce {
		t.Fatalf("nonce mismatch: %q vs %q", parsed.Nonce, inv.Nonce)
	}
}

func TestInvitationSigningPayload(t *testing.T) {
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	inv.Signature = "should-be-excluded"

	payload, err := inv.SigningPayload()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "should-be-excluded") {
		t.Fatal("signing payload should not include signature")
	}
	if !strings.Contains(string(payload), inv.Nonce) {
		t.Fatal("signing payload should include nonce")
	}
	// The payload is the RFC 8785 form already: canonicalizing it again
	// changes nothing (wmp-invitation 2.3 step 2).
	if again, err := jcs.Canonicalize(payload); err != nil || !bytes.Equal(again, payload) {
		t.Fatalf("payload is not the RFC 8785 form: %s (%v)", again, err)
	}
}

// TestInvitationSigningPayloadIsJCS pins the payload M of the wmp-invitation
// 2.2 example: the members in RFC 8785 order (capabilities < expires_at <
// label < nonce < provider < purpose < relay < sender), minimal escaping, and
// the numbers in their ECMAScript form.
func TestInvitationSigningPayloadIsJCS(t *testing.T) {
	inv := &Invitation{
		Provider:  "x509:san:dns:wallet.example.com",
		Sender:    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
		Nonce:     "inv-7f3a9b2c4e5d6f1a",
		Relay:     "wss://wallet.example.com/wmp",
		Purpose:   "session",
		Label:     "Alice's Wallet",
		ExpiresAt: time.Date(2026, 5, 29, 14, 30, 0, 0, time.UTC),
	}
	inv.Capabilities = Capabilities{
		"messaging": json.RawMessage(`{"max_size": 65536}`),
		"flows":     json.RawMessage(`{"max_concurrent": 5}`),
	}

	payload, err := inv.SigningPayload()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"capabilities":{"flows":{"max_concurrent":5},"messaging":{"max_size":65536}},"expires_at":"2026-05-29T14:30:00Z","label":"Alice's Wallet","nonce":"inv-7f3a9b2c4e5d6f1a","provider":"x509:san:dns:wallet.example.com","purpose":"session","relay":"wss://wallet.example.com/wmp","sender":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}`
	if string(payload) != want {
		t.Fatalf("payload:\n got %s\nwant %s", payload, want)
	}
}

// invitationTestKey returns the §2.3 test trio: a working signer, a verifier
// that resolves only the matching kid, and the public key for verifiers that
// accept any kid (the crafted-signature tests below).
func invitationTestKey(t *testing.T) (proof.Signer, InvitationSignatureVerifier, crypto.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := proof.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	kid := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	verifier := InvitationSignatureVerifier{signature.Verifier{
		ResolveKey: func(id string) (crypto.PublicKey, error) {
			if id != kid {
				return nil, errors.New("unknown kid")
			}
			return pub, nil
		},
	}}
	return signer, verifier, pub
}

// TestSignInvitationAndVerify walks the 2.3 construction and verification:
// SignInvitation produces a detached JWS (empty payload segment) over the
// RFC 8785 payload, and InvitationSignatureVerifier accepts it — through a
// URI round trip too, the form an invitee receives.
func TestSignInvitationAndVerify(t *testing.T) {
	signer, verifier, _ := invitationTestKey(t)
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	kid := inv.Sender + "#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	if err := SignInvitation(inv, signer, signature.Options{KeyID: kid}); err != nil {
		t.Fatal(err)
	}

	// A detached JWS: three segments, the middle one empty.
	parts := strings.Split(inv.Signature, ".")
	if len(parts) != 3 || parts[1] != "" || parts[0] == "" || parts[2] == "" {
		t.Fatalf("signature is not a detached JWS: %q", inv.Signature)
	}
	var header map[string]json.RawMessage
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(decoded, &header) != nil {
		t.Fatalf("header does not decode: %v", err)
	}
	if string(header["b64"]) != "false" || string(header["crit"]) != `["b64"]` {
		t.Fatalf("header is not the 2.3 form: %s", decoded)
	}

	if err := verifier.VerifyInvitation(context.Background(), inv); err != nil {
		t.Fatalf("VerifyInvitation: %v", err)
	}

	// The form an invitee receives: the URI carries the signed invitation.
	uri, err := inv.URI()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseInvitationURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyInvitation(context.Background(), parsed); err != nil {
		t.Fatalf("VerifyInvitation through the URI: %v", err)
	}
}

func TestSignInvitationRefusesAKidThatDoesNotNameTheSender(t *testing.T) {
	signer, _, _ := invitationTestKey(t)
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignInvitation(inv, signer, signature.Options{KeyID: "did:key:other#fragment"}); err == nil {
		t.Fatal("expected an error for a kid that does not name the sender")
	}
}

func TestVerifyInvitationRefuses(t *testing.T) {
	signer, verifier, _ := invitationTestKey(t)
	base, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// No signature at all.
	if err := verifier.VerifyInvitation(context.Background(), base); err == nil {
		t.Fatal("expected an error for an unsigned invitation")
	}

	// A tampered payload: the signature covers a different nonce.
	signed := *base
	if err := SignInvitation(&signed, signer, signature.Options{KeyID: signed.Sender + "#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}); err != nil {
		t.Fatal(err)
	}
	tampered := signed
	tampered.Nonce = "inv-someone-elses"
	if err := verifier.VerifyInvitation(context.Background(), &tampered); err == nil {
		t.Fatal("expected an error for a tampered invitation")
	}

	// A kid that does not name the sender the invitation claims: the same
	// invitation signed under its real sender, then relabelled.
	relabelled, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignInvitation(relabelled, signer, signature.Options{KeyID: relabelled.Sender + "#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}); err != nil {
		t.Fatal(err)
	}
	relabelled.Sender = "did:key:imposter"
	if err := verifier.VerifyInvitation(context.Background(), relabelled); err == nil {
		t.Fatal("expected an error for a kid that does not name the sender")
	}

	// An x509 sender without its certificate chain (2.3 requires x5c).
	x509Inv, err := NewInvitation("x509:san:dns:wallet.example.com", "x509:san:dns:wallet.example.com", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignInvitation(x509Inv, signer, signature.Options{KeyID: x509Inv.Sender + "#key-1"}); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyInvitation(context.Background(), x509Inv); err == nil {
		t.Fatal("expected an error for an x509 sender with no x5c chain")
	}
}

func TestInvitationExpiry(t *testing.T) {
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", -1*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !inv.IsExpired() {
		t.Fatal("invitation with negative TTL should be expired")
	}
}

func TestMemoryInvitationStore(t *testing.T) {
	store := NewMemoryInvitationStore()

	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Put
	if err := store.Put(inv.Nonce, inv); err != nil {
		t.Fatal(err)
	}

	// Duplicate put should fail: a live nonce's name is taken.
	if err := store.Put(inv.Nonce, inv); err == nil {
		t.Fatal("duplicate nonce should fail")
	}

	// Reserve returns the invitation and holds the nonce (4.2 step 6).
	got, err := store.Reserve(inv.Nonce)
	if err != nil || got.Sender != inv.Sender {
		t.Fatalf("reserve: %v %v", got, err)
	}

	// A concurrent create does not proceed (4.2 step 6: exactly one).
	if _, err := store.Reserve(inv.Nonce); !errors.Is(err, ErrNonceReserved) {
		t.Fatalf("second reserve: %v, want ErrNonceReserved", err)
	}

	// Consume is the spend: the tombstone stays (2.4)...
	if err := store.Consume(inv.Nonce); err != nil {
		t.Fatal(err)
	}
	// ...so the replay is told from an unknown nonce (5.2).
	if _, err := store.Reserve(inv.Nonce); !errors.Is(err, ErrNonceConsumed) {
		t.Fatalf("replay of consumed: %v, want ErrNonceConsumed", err)
	}

	// Release never resurrects a consumed nonce (5.2, store failure).
	store.Release(inv.Nonce)
	if _, err := store.Reserve(inv.Nonce); !errors.Is(err, ErrNonceConsumed) {
		t.Fatalf("released tombstone: %v, want ErrNonceConsumed", err)
	}
}

func TestMemoryInvitationStore_Expired(t *testing.T) {
	store := NewMemoryInvitationStore()

	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", -1*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(inv.Nonce, inv); err != nil {
		t.Fatal(err)
	}

	// An expired nonce is never reserved, and touching it cleans it up (2.4).
	if _, err := store.Reserve(inv.Nonce); !errors.Is(err, ErrNonceExpired) {
		t.Fatalf("reserve of expired: %v, want ErrNonceExpired", err)
	}
	if _, err := store.Reserve(inv.Nonce); !errors.Is(err, ErrNonceUnknown) {
		t.Fatalf("expired nonce must be cleaned up: %v, want ErrNonceUnknown", err)
	}
}

func TestMemoryInvitationStore_Cleanup(t *testing.T) {
	store := NewMemoryInvitationStore()

	// Add expired and valid invitations
	expired, _ := NewInvitation("x509:san:dns:a.example.com", "did:key:z6MkA", -1*time.Second)
	valid, _ := NewInvitation("x509:san:dns:b.example.com", "did:key:z6MkB", 5*time.Minute)
	// And a consumed tombstone whose invitation has expired: the tombstone
	// leaves with Cleanup too (2.4).
	dead, _ := NewInvitation("x509:san:dns:c.example.com", "did:key:z6MkC", time.Minute)
	store.Put(expired.Nonce, expired)
	store.Put(valid.Nonce, valid)
	if err := store.Put(dead.Nonce, dead); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reserve(dead.Nonce); err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(dead.Nonce); err != nil {
		t.Fatal(err)
	}
	dead.ExpiresAt = time.Now().Add(-time.Second) // the store holds the same invitation

	count, err := store.Cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("cleanup should remove 2 expired (one live, one tombstone), got %d", count)
	}

	// Valid should still be reservable
	if _, err := store.Reserve(valid.Nonce); err != nil {
		t.Fatal("valid nonce should survive cleanup")
	}
}

// A consumed nonce whose invitation is still live keeps its tombstone past
// Cleanup, and a nonce whose tombstone expired may be re-issued (2.4).
func TestMemoryInvitationStore_TombstoneLife(t *testing.T) {
	store := NewMemoryInvitationStore()
	live, _ := NewInvitation("x509:san:dns:a.example.com", "did:key:z6MkA", time.Minute)
	if err := store.Put(live.Nonce, live); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reserve(live.Nonce); err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(live.Nonce); err != nil {
		t.Fatal(err)
	}
	if n, _ := store.Cleanup(); n != 0 {
		t.Fatalf("a live tombstone must not be cleaned up, got %d", n)
	}
	if _, err := store.Reserve(live.Nonce); !errors.Is(err, ErrNonceConsumed) {
		t.Fatalf("live tombstone: %v", err)
	}
	if err := store.Put(live.Nonce, live); err == nil {
		t.Fatal("a live tombstone keeps the name taken")
	}
}

func TestStartInvitationCreate(t *testing.T) {
	store := NewMemoryInvitationStore()

	inv, _ := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	store.Put(inv.Nonce, inv)

	// Valid nonce: reserved for the create to settle.
	got, reservation, rpcErr := StartInvitationCreate(context.Background(), store, inv.Nonce, nil)
	if rpcErr != nil || got.Sender != inv.Sender || reservation == nil {
		t.Fatalf("start: %v %v %v", got, reservation, rpcErr)
	}

	// Settling by release keeps the nonce valid (5.2 rule 3).
	reservation.Release()
	if _, reservation, rpcErr := StartInvitationCreate(context.Background(), store, inv.Nonce, nil); rpcErr != nil {
		t.Fatalf("released nonce must be valid again: %v", rpcErr)
	} else {
		reservation.Consume()
	}

	// Replay: the tombstone answers invitation_consumed (5.2).
	_, _, rpcErr = StartInvitationCreate(context.Background(), store, inv.Nonce, nil)
	if rpcErr == nil || rpcErr.Code != ErrNotAuthorized {
		t.Fatalf("replay: %v", rpcErr)
	}
	if string(rpcErr.Data) != `{"reason":"invitation_consumed"}` {
		t.Fatalf("replay data: %s", rpcErr.Data)
	}

	// Empty nonce
	if _, _, rpcErr := StartInvitationCreate(context.Background(), store, "", nil); rpcErr == nil || rpcErr.Code != ErrNotAuthorized {
		t.Fatalf("empty nonce: %v", rpcErr)
	}

	// Unknown nonce
	if _, _, rpcErr := StartInvitationCreate(context.Background(), store, "never-issued", nil); rpcErr == nil || string(rpcErr.Data) != `{"reason":"invalid_invitation_nonce"}` {
		t.Fatalf("unknown nonce: %v", rpcErr)
	}
}

func TestStartInvitationCreate_Expired(t *testing.T) {
	store := NewMemoryInvitationStore()
	inv, _ := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", -1*time.Second)
	if err := store.Put(inv.Nonce, inv); err != nil {
		t.Fatal(err)
	}
	_, _, rpcErr := StartInvitationCreate(context.Background(), store, inv.Nonce, nil)
	if rpcErr == nil || rpcErr.Code != ErrNotAuthorized || string(rpcErr.Data) != `{"reason":"invitation_expired"}` {
		t.Fatalf("expired nonce: %v", rpcErr)
	}
}

func TestStartInvitationNonce_Verifier(t *testing.T) {
	store := NewMemoryInvitationStore()
	inv, _ := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	store.Put(inv.Nonce, inv)

	verifier := &mockVerifier{err: nil}
	got, _, rpcErr := StartInvitationCreate(context.Background(), store, inv.Nonce, verifier)
	if rpcErr != nil || got.Nonce != inv.Nonce {
		t.Fatalf("start with verifier: %v %v", got, rpcErr)
	}

	// A failed verification consumes the nonce and refuses with its own
	// reason (rule 2).
	inv2, _ := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkTest", 5*time.Minute)
	store.Put(inv2.Nonce, inv2)
	reject := &mockVerifier{err: errors.New("bad sig")}
	_, _, rpcErr = StartInvitationCreate(context.Background(), store, inv2.Nonce, reject)
	if rpcErr == nil || rpcErr.Code != ErrNotAuthorized || string(rpcErr.Data) != `{"reason":"invalid_invitation_nonce"}` {
		t.Fatalf("verification failure: %v", rpcErr)
	}
	if _, err := store.Reserve(inv2.Nonce); !errors.Is(err, ErrNonceConsumed) {
		t.Fatalf("a failed verification must spend the nonce: %v", err)
	}
}

func TestInvitation_IsExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)

	if !(&Invitation{ExpiresAt: past}).IsExpired() {
		t.Fatal("past expiration should be expired")
	}
	if (&Invitation{ExpiresAt: future}).IsExpired() {
		t.Fatal("future expiration should not be expired")
	}
	if (&Invitation{}).IsExpired() {
		t.Fatal("zero expiration should not be expired")
	}
}

type mockVerifier struct {
	err error
}

func (m *mockVerifier) VerifyInvitation(_ context.Context, _ *Invitation) error {
	return m.err
}

func TestInvitationNonceInSessionCreate(t *testing.T) {
	// Verify that InvitationNonce round-trips through JSON
	params := SessionCreateParams{
		WMP:             Metadata{Version: Version, Sender: "x509:san:dns:bob.example.com"},
		Security:        SecurityMode{Mode: "tls"},
		InvitationNonce: "inv-test-nonce-123",
	}

	data, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}

	var decoded SessionCreateParams
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.InvitationNonce != "inv-test-nonce-123" {
		t.Fatalf("invitation_nonce: %q", decoded.InvitationNonce)
	}
}

func TestParseInvitationURI_Invalid(t *testing.T) {
	cases := []string{
		"http://example.com",
		"wmp://invite",
		"wmp://invite?foo=bar",
		"https://example.com/wmp/invite#!!!invalid-base64",
	}
	for _, uri := range cases {
		_, err := ParseInvitationURI(uri)
		if err == nil {
			t.Fatalf("expected error for URI %q", uri)
		}
	}
}

func TestGenerateNonce_Uniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		nonce, err := GenerateNonce()
		if err != nil {
			t.Fatal(err)
		}
		if seen[nonce] {
			t.Fatalf("duplicate nonce generated: %q", nonce)
		}
		seen[nonce] = true
	}
}

// failingSigner implements proof.Signer and fails on every signature, so
// SignInvitation's signer-error arm is reachable.
type failingSigner struct{}

func (failingSigner) Algorithm() string { return proof.AlgEdDSA }

func (failingSigner) Sign([]byte) ([]byte, error) { return nil, errors.New("signing failed") }

// TestSignInvitationRefusesBadInput covers the construction's refusal arms:
// no invitation, no signer, a kid with an empty key fragment, a payload that
// does not marshal, one that has no RFC 8785 form, and a signer that fails.
func TestSignInvitationRefusesBadInput(t *testing.T) {
	signer, _, _ := invitationTestKey(t)
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	if err := SignInvitation(nil, signer, signature.Options{KeyID: "a#b"}); err == nil {
		t.Error("no invitation: no error")
	}
	if err := SignInvitation(inv, nil, signature.Options{KeyID: inv.Sender + "#key-1"}); err == nil {
		t.Error("no signer: no error")
	}
	// A kid with an empty key fragment does not name the sender.
	if err := SignInvitation(inv, signer, signature.Options{KeyID: inv.Sender + "#"}); err == nil {
		t.Error("empty key fragment: no error")
	}
	// A capability that is not JSON does not marshal.
	unmarshalable := *inv
	unmarshalable.Capabilities = Capabilities{"m": json.RawMessage("{invalid")}
	if err := SignInvitation(&unmarshalable, signer, signature.Options{KeyID: inv.Sender + "#key-1"}); err == nil {
		t.Error("unmarshalable payload: no error")
	}
	// A lone surrogate escape has no RFC 8785 form.
	nonCanonical := *inv
	nonCanonical.Capabilities = Capabilities{"m": json.RawMessage(`"\ud800"`)}
	if err := SignInvitation(&nonCanonical, signer, signature.Options{KeyID: inv.Sender + "#key-1"}); err == nil {
		t.Error("payload with no canonical form: no error")
	}
	if err := SignInvitation(inv, failingSigner{}, signature.Options{KeyID: inv.Sender + "#key-1"}); err == nil {
		t.Error("failing signer: no error")
	}
}

// TestVerifyInvitationRefusesCraftedSignatures reaches the verifier's own
// rules, past the JWS check: signatures made directly with signature.Sign
// (not through SignInvitation, which refuses them itself) so the kid rule and
// the 2.3 x5c rule are what fires.
func TestVerifyInvitationRefusesCraftedSignatures(t *testing.T) {
	signer, verifier, pub := invitationTestKey(t)
	accepting := InvitationSignatureVerifier{signature.Verifier{
		ResolveKey: func(string) (crypto.PublicKey, error) { return pub, nil },
	}}

	// A kid that names a sender other than the invitation's.
	inv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := inv.SigningPayload()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signature.Sign(payload, signer, signature.Options{KeyID: "did:key:someone-else#key-1"})
	if err != nil {
		t.Fatal(err)
	}
	inv.Signature = sig
	if err := accepting.VerifyInvitation(context.Background(), inv); err == nil {
		t.Error("a kid that names another sender: no error")
	}

	// The 2.3 x5c rule: an x509 sender whose kid resolves but that presents
	// no certificate chain.
	x509Inv, err := NewInvitation("x509:san:dns:wallet.example.com", "x509:san:dns:wallet.example.com", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	payload, err = x509Inv.SigningPayload()
	if err != nil {
		t.Fatal(err)
	}
	sig, err = signature.Sign(payload, signer, signature.Options{KeyID: x509Inv.Sender + "#key-1"})
	if err != nil {
		t.Fatal(err)
	}
	x509Inv.Signature = sig
	if err := accepting.VerifyInvitation(context.Background(), x509Inv); err == nil {
		t.Error("x509 sender with no x5c chain: no error")
	}

	// No invitation at all.
	if err := accepting.VerifyInvitation(context.Background(), nil); err == nil {
		t.Error("no invitation: no error")
	}

	// A payload that cannot be rebuilt under a present signature: the
	// signed invitation acquires a capability with no RFC 8785 form.
	signedInv, err := NewInvitation("x509:san:dns:wallet.example.com", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignInvitation(signedInv, signer, signature.Options{KeyID: signedInv.Sender + "#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}); err != nil {
		t.Fatal(err)
	}
	broken := *signedInv
	broken.Capabilities = Capabilities{"m": json.RawMessage(`"\ud800"`)}
	if err := verifier.VerifyInvitation(context.Background(), &broken); err == nil {
		t.Error("payload with no canonical form: no error")
	}
}
