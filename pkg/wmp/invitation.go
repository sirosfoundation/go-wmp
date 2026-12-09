package wmp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp/jcs"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/signature"
)

// InvitationVerifier verifies the signature on an Invitation.
// Implementations must check that the invitation was signed by the sender
// (or a delegate authorized by the sender) and that the key material is
// bound to the provider/sender identifier.
type InvitationVerifier interface {
	VerifyInvitation(ctx context.Context, inv *Invitation) error
}

// Invitation purpose constants.
const (
	InvitationPurposeSession = "session"
	InvitationPurposeOID4VCI = "oid4vci"
	InvitationPurposeOID4VP  = "oid4vp"
	InvitationPurposeJoin    = "join"
)

// Invitation is a self-contained, signed object that bootstraps a WMP session.
// See wmp-invitation.md §2.
type Invitation struct {
	Provider     string       `json:"provider"`
	Sender       string       `json:"sender"`
	Nonce        string       `json:"nonce"`
	Relay        string       `json:"relay,omitempty"`
	Purpose      string       `json:"purpose,omitempty"`
	SessionID    string       `json:"session_id,omitempty"`
	Label        string       `json:"label,omitempty"`
	Capabilities Capabilities `json:"capabilities,omitempty"`
	ExpiresAt    time.Time    `json:"expires_at"`
	// Signature is the detached JWS of wmp-invitation §2.3 (compact
	// serialization, unencoded payload) over the RFC 8785 form of the
	// invitation without this member. Build it with SignInvitation.
	Signature string `json:"signature,omitempty"`
}

// IsExpired returns true if the invitation has expired.
func (inv *Invitation) IsExpired() bool {
	return !inv.ExpiresAt.IsZero() && time.Now().After(inv.ExpiresAt)
}

// SigningPayload returns the payload M that the invitation's signature
// covers (wmp-invitation §2.3): the JSON object of all invitation fields
// except "signature", serialized in the RFC 8785 (JCS) form the section's
// signature construction requires. The caller builds the detached JWS over
// exactly these bytes — or calls SignInvitation, which does.
func (inv *Invitation) SigningPayload() ([]byte, error) {
	// Create a copy without the Signature field.
	type noSig Invitation
	tmp := noSig(*inv)
	tmp.Signature = ""
	// jcs.Marshal omits Signature because it is empty+omitempty, and emits
	// the members in RFC 8785 order.
	return jcs.Marshal(tmp)
}

// SignInvitation completes inv with the signature of wmp-invitation §2.3: a
// detached JWS (RFC 7515 compact serialization with an unencoded payload,
// RFC 7797: "b64": false, "crit": ["b64"]) over SigningPayload, signed with
// the sender's key, and sets inv.Signature to it. The caller then serializes
// the invitation as usual (for example with URI).
//
// opts names the signing key in the JWS header (see signature.Options). For a
// "did:key" or "did:jwk" sender, KeyID is the kid: the sender identifier plus
// its key fragment, "<sender>#<fragment>" (§2.3). For an "x509:san:*" sender,
// Chain is the certificate chain the header must carry (§2.3); KeyID, when
// also set, must name the sender the same "<sender>#<fragment>" way.
func SignInvitation(inv *Invitation, signer proof.Signer, opts signature.Options) error {
	if inv == nil {
		return errors.New("wmp: no invitation")
	}
	if signer == nil {
		return errors.New("wmp: no signer")
	}
	if inv.Sender != "" && opts.KeyID != "" && !senderKeyID(inv.Sender, opts.KeyID) {
		return fmt.Errorf("wmp: invitation kid %q does not name the sender %q", opts.KeyID, inv.Sender)
	}
	payload, err := inv.SigningPayload()
	if err != nil {
		return err
	}
	sig, err := signature.Sign(payload, signer, opts)
	if err != nil {
		return err
	}
	inv.Signature = sig
	return nil
}

// senderKeyID reports whether kid is the §2.3 form for sender: the sender
// identifier, a '#' and a non-empty key fragment.
func senderKeyID(sender, kid string) bool {
	prefix := sender + "#"
	return strings.HasPrefix(kid, prefix) && len(kid) > len(prefix)
}

// InvitationSignatureVerifier verifies an invitation's signature per
// wmp-invitation §2.3. It implements InvitationVerifier, so it plugs straight
// into ValidateInvitationNonce. The embedded signature.Verifier does the JWS
// work and keeps the zero value fail-closed: set Roots to accept an "x5c"
// chain, ResolveKey to accept a "kid".
//
// On top of the JWS check it enforces the §2.3 header rules: a "kid", when
// present, must name the invitation's sender as "<sender>#<key-fragment>",
// and an "x509:" sender must present its certificate chain in "x5c". The key
// the header resolves to is the caller's to bind to the sender: ResolveKey
// resolves the kid, Roots anchor the chain.
type InvitationSignatureVerifier struct {
	signature.Verifier
}

// VerifyInvitation implements InvitationVerifier.
func (v InvitationSignatureVerifier) VerifyInvitation(_ context.Context, inv *Invitation) error {
	if inv == nil || inv.Signature == "" {
		return errors.New("wmp: invitation carries no signature")
	}
	payload, err := inv.SigningPayload()
	if err != nil {
		return err
	}
	s, err := v.Verify(inv.Signature, payload)
	if err != nil {
		return err
	}
	if inv.Sender != "" && s.KeyID != "" && !senderKeyID(inv.Sender, s.KeyID) {
		return fmt.Errorf("wmp: invitation kid %q does not name the sender %q", s.KeyID, inv.Sender)
	}
	if strings.HasPrefix(inv.Sender, "x509:") && len(s.Chain) == 0 {
		return fmt.Errorf("wmp: x509 sender %q presents no x5c chain", inv.Sender)
	}
	return nil
}

// URI returns the invitation as a wmp://invite?data=<base64url> URI.
func (inv *Invitation) URI() (string, error) {
	data, err := json.Marshal(inv)
	if err != nil {
		return "", fmt.Errorf("marshal invitation: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(data)
	return "wmp://invite?data=" + encoded, nil
}

// HTTPSURI returns the invitation as an HTTPS fallback URI using the
// provider domain: https://<domain>/wmp/invite#<base64url>.
func (inv *Invitation) HTTPSURI() (string, error) {
	domain := ExtractDomain(inv.Provider)
	if domain == "" {
		return "", fmt.Errorf("cannot extract domain from provider %q", inv.Provider)
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return "", fmt.Errorf("marshal invitation: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(data)
	return "https://" + domain + "/wmp/invite#" + encoded, nil
}

// GenerateNonce creates a cryptographically random nonce with the "inv-" prefix.
func GenerateNonce() (string, error) {
	b := make([]byte, 16) // 128 bits
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return "inv-" + base64.RawURLEncoding.EncodeToString(b), nil
}

// NewInvitation creates a new unsigned invitation. The caller must set
// Signature after signing the payload with the sender's key.
func NewInvitation(provider, sender string, ttl time.Duration) (*Invitation, error) {
	nonce, err := GenerateNonce()
	if err != nil {
		return nil, err
	}
	return &Invitation{
		Provider:  provider,
		Sender:    sender,
		Nonce:     nonce,
		Purpose:   InvitationPurposeSession,
		ExpiresAt: time.Now().Add(ttl),
	}, nil
}

// ParseInvitationURI parses an invitation from a wmp://invite?data=... URI
// or an https://...#... fallback URI. Does NOT verify the signature.
func ParseInvitationURI(uri string) (*Invitation, error) {
	var encoded string

	switch {
	case strings.HasPrefix(uri, "wmp://invite"):
		u, err := url.Parse(uri)
		if err != nil {
			return nil, fmt.Errorf("parse invitation URI: %w", err)
		}
		encoded = u.Query().Get("data")
		if encoded == "" {
			// Try ref parameter — not resolved here, just reported.
			if ref := u.Query().Get("ref"); ref != "" {
				return nil, fmt.Errorf("invitation uses ref=%q: fetch the URL to get the full invitation", ref)
			}
			return nil, fmt.Errorf("invitation URI missing 'data' parameter")
		}

	case strings.Contains(uri, "/wmp/invite#"):
		idx := strings.LastIndex(uri, "#")
		if idx < 0 || idx == len(uri)-1 {
			return nil, fmt.Errorf("HTTPS invitation URI missing fragment")
		}
		encoded = uri[idx+1:]

	default:
		return nil, fmt.Errorf("unrecognised invitation URI scheme: %q", uri)
	}

	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode invitation data: %w", err)
	}

	var inv Invitation
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("unmarshal invitation: %w", err)
	}
	return &inv, nil
}

// ParseInvitationJSON parses an invitation from raw JSON bytes.
// Does NOT verify the signature.
func ParseInvitationJSON(data []byte) (*Invitation, error) {
	var inv Invitation
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("unmarshal invitation: %w", err)
	}
	return &inv, nil
}

// --------------------------------------------------------------------------
// Invitation Store
// --------------------------------------------------------------------------

// InvitationStore tracks issued invitation nonces. A nonce is cleaned up
// after its expiry (wmp-invitation §2.4): Consume removes an expired nonce
// it is asked for, but the store keeps every other one until Cleanup runs —
// an inviter calls Cleanup periodically (nothing else in this library does),
// so expired nonces are not retained forever.
type InvitationStore interface {
	// Put stores a nonce with its expiry. Returns error if the nonce already exists.
	Put(nonce string, inv *Invitation) error
	// Consume atomically removes a nonce and returns the invitation.
	// Returns (nil, false) if the nonce is not found or expired.
	Consume(nonce string) (*Invitation, bool)
	// Cleanup removes expired nonces and returns the count removed.
	Cleanup() (int, error)
}

// MemoryInvitationStore is a thread-safe in-memory InvitationStore. Its
// expired nonces stay until Consume happens to touch them or Cleanup runs,
// so an embedder that hands nonces out sweeps it periodically — for example
// from the same ticker that sweeps its sessions.
type MemoryInvitationStore struct {
	mu     sync.Mutex
	nonces map[string]*Invitation
}

// NewMemoryInvitationStore creates a new in-memory invitation store.
func NewMemoryInvitationStore() *MemoryInvitationStore {
	return &MemoryInvitationStore{nonces: make(map[string]*Invitation)}
}

func (s *MemoryInvitationStore) Put(nonce string, inv *Invitation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.nonces[nonce]; exists {
		return fmt.Errorf("nonce %q already exists", nonce)
	}
	s.nonces[nonce] = inv
	return nil
}

func (s *MemoryInvitationStore) Consume(nonce string) (*Invitation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.nonces[nonce]
	if !ok {
		return nil, false
	}
	if inv.IsExpired() {
		delete(s.nonces, nonce)
		return nil, false
	}
	delete(s.nonces, nonce)
	return inv, true
}

func (s *MemoryInvitationStore) Cleanup() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for nonce, inv := range s.nonces {
		if inv.IsExpired() {
			delete(s.nonces, nonce)
			count++
		}
	}
	return count, nil
}

// --------------------------------------------------------------------------
// Nonce validation helper
// --------------------------------------------------------------------------

// ValidateInvitationNonce checks the invitation_nonce from a
// wmp.session.create request. Returns the original invitation on success,
// or a JSON-RPC-style error code and message on failure.
// If verifier is non-nil, the invitation's signature is verified before it is
// accepted; a failed verification is treated the same as an invalid nonce.
// Validation consumes the nonce it names and touches no other, so the rest
// stay until the store's Cleanup runs — the embedder's periodic duty (see
// InvitationStore).
func ValidateInvitationNonce(ctx context.Context, store InvitationStore, nonce string, verifier InvitationVerifier) (*Invitation, int, string) {
	if nonce == "" {
		return nil, ErrNotAuthorized, "missing invitation_nonce"
	}
	inv, ok := store.Consume(nonce)
	if !ok {
		return nil, ErrNotAuthorized, "invalid_invitation_nonce"
	}
	if inv.IsExpired() {
		return nil, ErrNotAuthorized, "invitation expired"
	}
	if verifier != nil {
		if err := verifier.VerifyInvitation(ctx, inv); err != nil {
			return nil, ErrNotAuthorized, "invitation signature verification failed"
		}
	}
	return inv, 0, ""
}
