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
//
// The sender is the inviter's participant identifier (wmp-invitation 2.1:
// the value wmp.sender carries in subsequent messages, WMP Core 7.4) —
// never an internal key such as a tenant and subject pair.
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
// Invitation Store — the nonce lifecycle of wmp-invitation 2.4, 5.2
// --------------------------------------------------------------------------

// The refusal reasons of an invited create (wmp-invitation 5.2, 5.3, 5.4):
// the data.reason of the -31002 the responder answers.
const (
	// InvitationReasonInvalidNonce: the nonce is unknown to the store, or
	// the create does not match the invitation it names (5.2, 5.3).
	InvitationReasonInvalidNonce = "invalid_invitation_nonce"
	// InvitationReasonExpired: the nonce is past the invitation's
	// expires_at (5.2).
	InvitationReasonExpired = "invitation_expired"
	// InvitationReasonConsumed: the nonce's tombstone — it was consumed by
	// an earlier create and is kept until expires_at so the replay is
	// told from an unknown nonce (2.4, 5.2).
	InvitationReasonConsumed = "invitation_consumed"
	// InvitationReasonCredentialInvalid: the invitee's inline credential
	// is missing or failed; the create is never run anonymously (5.4).
	InvitationReasonCredentialInvalid = "invitation_credential_invalid"
)

// invitationRefusal builds the -31002 (Not authorized) of a refused invited
// create, carrying data.reason (wmp-invitation 5.2).
func invitationRefusal(reason string) *RPCError {
	return NewRPCError(ErrNotAuthorized, map[string]string{"reason": reason})
}

// The sentinel errors an InvitationStore's Reserve reports for a nonce it
// cannot reserve. Each maps to its own -31002 reason (wmp-invitation 5.2).
var (
	// ErrNonceUnknown: the nonce was never issued by this inviter (or its
	// tombstone has passed expires_at, wmp-invitation 2.4).
	ErrNonceUnknown = errors.New("wmp: invitation nonce is unknown")
	// ErrNonceConsumed: the nonce was consumed by an earlier create; the
	// tombstone stays until expires_at.
	ErrNonceConsumed = errors.New("wmp: invitation nonce is consumed")
	// ErrNonceExpired: the nonce was issued but is past the invitation's
	// expires_at.
	ErrNonceExpired = errors.New("wmp: invitation nonce is expired")
	// ErrNonceReserved: a create holds the nonce right now; concurrent
	// creates with the same nonce let exactly one proceed (4.2 step 6).
	ErrNonceReserved = errors.New("wmp: invitation nonce is reserved")
)

// InvitationStore tracks issued invitation nonces through the lifecycle of
// wmp-invitation 2.4 and 5.2: issued (available), reserved by a create in
// flight, or consumed — and a consumed nonce is a tombstone kept until the
// invitation's expires_at, never deleted on consumption, so a replay is
// told from an unknown nonce.
//
// The store's duties, in the order a create meets them (4.2 step 6):
//
//   - Reserve is the atomic gate: exactly one concurrent create with a nonce
//     proceeds. It reports the nonce's state as a sentinel error
//     (ErrNonceUnknown, ErrNonceExpired, ErrNonceConsumed,
//     ErrNonceReserved) or a store failure as any other error — a failure
//     the responder cannot classify answers -32603 and the nonce stays as
//     it was (5.2, store failure).
//   - Consume is the spend: success (5.2 rule 1), or a refusal that rests
//     on the request or the invitee (rule 2). It tombstones the nonce; an
//     error means the consume may or may not have been recorded, and the
//     nonce must then never become valid again — the responder answers
//     -32603 and the invitation has to be reissued. A shared or replicated
//     store records the consume durably before the responder sends the
//     result that activates the session (5.2, store failure).
//   - Release returns a reservation to available (rule 3: the refusal
//     rests on the responder). It never un-consumes and never resurrects
//     an expired nonce.
//   - Cleanup drops expired nonces and expired tombstones (2.4); the
//     embedder calls it periodically, from the same ticker that sweeps its
//     sessions.
type InvitationStore interface {
	// Put stores a newly issued nonce with its invitation. It fails when
	// the nonce exists in any state: a tombstone keeps the name taken until
	// it expires (2.4).
	Put(nonce string, inv *Invitation) error
	// Reserve atomically holds the nonce for one create in flight (4.2
	// step 6) and returns the invitation it was issued with.
	Reserve(nonce string) (*Invitation, error)
	// Consume tombstones the nonce (2.4, 5.2 rules 1 and 2). See the
	// interface comment for the failure contract.
	Consume(nonce string) error
	// Release returns a reserved nonce to available (5.2 rule 3).
	Release(nonce string)
	// Cleanup removes expired nonces and expired tombstones, returning the
	// count removed (2.4).
	Cleanup() (int, error)
}

// memoryNonceEntry is one nonce's record: the invitation, its reservation,
// and its tombstone.
type memoryNonceEntry struct {
	inv      *Invitation
	reserved bool
	consumed bool // the tombstone of 2.4: kept until expires_at
}

// MemoryInvitationStore is a thread-safe in-memory InvitationStore. A
// consumed nonce stays as a tombstone until the invitation's expires_at has
// passed (wmp-invitation 2.4): Consume never deletes it, Reserve reports
// ErrNonceConsumed for it, and Cleanup drops it once expired — after which
// a request naming it is answered as an unknown nonce.
type MemoryInvitationStore struct {
	mu     sync.Mutex
	nonces map[string]*memoryNonceEntry
}

// NewMemoryInvitationStore creates a new in-memory invitation store.
func NewMemoryInvitationStore() *MemoryInvitationStore {
	return &MemoryInvitationStore{nonces: make(map[string]*memoryNonceEntry)}
}

func (s *MemoryInvitationStore) Put(nonce string, inv *Invitation) error {
	if nonce == "" {
		return errors.New("wmp: invitation nonce is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, exists := s.nonces[nonce]; exists {
		if e.consumed && e.inv.IsExpired() {
			// The one state that may be re-issued: the tombstone expired
			// (2.4) and nothing else holds the name.
			delete(s.nonces, nonce)
		} else {
			return fmt.Errorf("nonce %q already exists", nonce)
		}
	}
	s.nonces[nonce] = &memoryNonceEntry{inv: inv}
	return nil
}

func (s *MemoryInvitationStore) Reserve(nonce string) (*Invitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.nonces[nonce]
	if !ok {
		return nil, ErrNonceUnknown
	}
	switch {
	case e.consumed:
		return nil, ErrNonceConsumed
	case e.inv.IsExpired():
		// A nonce that was never consumed is cleaned up at expiry (2.4).
		delete(s.nonces, nonce)
		return nil, ErrNonceExpired
	case e.reserved:
		return nil, ErrNonceReserved
	}
	e.reserved = true
	return e.inv, nil
}

func (s *MemoryInvitationStore) Consume(nonce string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.nonces[nonce]
	if !ok || e.consumed || !e.reserved {
		return ErrNonceUnknown
	}
	// The tombstone (2.4): consumed, not deleted; the record leaves with
	// Cleanup once expires_at has passed.
	e.consumed, e.reserved = true, false
	return nil
}

func (s *MemoryInvitationStore) Release(nonce string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.nonces[nonce]; ok && e.reserved {
		e.reserved = false
	}
}

func (s *MemoryInvitationStore) Cleanup() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for nonce, e := range s.nonces {
		if e.inv.IsExpired() {
			// Expired never-consumed nonces and expired tombstones both go
			// (2.4); a reservation on an expired nonce is dropped with it.
			delete(s.nonces, nonce)
			count++
		}
	}
	return count, nil
}

// --------------------------------------------------------------------------
// Nonce validation — the invited create of wmp-invitation 4.2 step 6, 5.2
// --------------------------------------------------------------------------

// NonceReservation settles the nonce of one invited create
// (wmp-invitation 5.2). StartInvitationCreate hands it out reserved; the
// create settles it exactly once, by the rules of 5.2:
//
//   - Consume is the spend (rules 1 and 2): the create succeeded, or it was
//     refused for a reason that rests on the request or the invitee. A
//     nil return tombstones the nonce. A non-nil return means the consume
//     may or may not have been recorded: the nonce must never become valid
//     again — answer -32603 (Internal error) and reissue the invitation.
//   - Release is rule 3: the create was refused for a reason that rests on
//     the responder (the join session or group is not live, the store or a
//     dependency is unavailable, the request is rate limited), and the
//     nonce stays valid until expires_at.
//
// After Consume has been called (successfully or not), Release is a no-op:
// a consumed nonce never becomes valid again (5.2, store failure).
type NonceReservation struct {
	store InvitationStore
	nonce string
	done  bool // settled once: never released after a consume
}

// Consume tombstones the nonce (wmp-invitation 2.4, 5.2 rules 1 and 2).
// The reservation settles exactly once: a second Consume is a no-op that
// reports the first settlement's outcome. See NonceReservation for the
// failure contract.
func (r *NonceReservation) Consume() error {
	if r == nil || r.done {
		return nil
	}
	r.done = true
	return r.store.Consume(r.nonce)
}

// Release returns the nonce to valid (wmp-invitation 5.2 rule 3). It is a
// no-op once the reservation has settled.
func (r *NonceReservation) Release() {
	if r == nil || r.done {
		return
	}
	r.done = true
	r.store.Release(r.nonce)
}

// StartInvitationCreate validates the invitation_nonce of a
// wmp.session.create the way wmp-invitation 4.2 step 6 and 5.2 order it:
// the store is consulted first, so a replaying or unknown nonce is refused
// by its own state; the nonce is then reserved atomically — concurrent
// creates with the same nonce let exactly one proceed — and the returned
// NonceReservation is the settle the create owes.
//
// The refusals, each -31002 with its data.reason (5.2): unknown nonce →
// invalid_invitation_nonce; expired → invitation_expired; a consumed
// tombstone → invitation_consumed; a nonce held by a concurrent create →
// invalid_invitation_nonce (it is not available to this create; retry). A
// store failure the store cannot classify is -32603: the nonce stays as it
// was.
//
// When verifier is non-nil the stored invitation's signature is verified
// while the nonce is only reserved; a failed verification consumes the
// nonce (rule 2) and refuses with invalid_invitation_nonce.
func StartInvitationCreate(ctx context.Context, store InvitationStore, nonce string, verifier InvitationVerifier) (*Invitation, *NonceReservation, *RPCError) {
	if nonce == "" {
		return nil, nil, invitationRefusal(InvitationReasonInvalidNonce)
	}
	inv, err := store.Reserve(nonce)
	if err != nil {
		switch {
		case errors.Is(err, ErrNonceUnknown):
			return nil, nil, invitationRefusal(InvitationReasonInvalidNonce)
		case errors.Is(err, ErrNonceConsumed):
			return nil, nil, invitationRefusal(InvitationReasonConsumed)
		case errors.Is(err, ErrNonceExpired):
			return nil, nil, invitationRefusal(InvitationReasonExpired)
		case errors.Is(err, ErrNonceReserved):
			return nil, nil, invitationRefusal(InvitationReasonInvalidNonce)
		default:
			// The store failed in a way it could not classify: the nonce
			// stays as it was (5.2, store failure) and the create does not
			// proceed on a nonce whose state is unknown.
			return nil, nil, NewRPCError(ErrInternalError, nil)
		}
	}
	r := &NonceReservation{store: store, nonce: nonce}
	if inv.IsExpired() {
		// The store's own expiry check missed it (a store that does not
		// look at expires_at on Reserve); the refusal is 5.2's expired
		// case, and the nonce is spent — it is past its life in any case.
		_ = r.Consume()
		return nil, nil, invitationRefusal(InvitationReasonExpired)
	}
	if verifier != nil {
		if err := verifier.VerifyInvitation(ctx, inv); err != nil {
			// The invitation the nonce names does not verify: a refusal
			// that rests on the request, so the nonce is spent (rule 2).
			_ = r.Consume()
			return nil, nil, invitationRefusal(InvitationReasonInvalidNonce)
		}
	}
	return inv, r, nil
}
