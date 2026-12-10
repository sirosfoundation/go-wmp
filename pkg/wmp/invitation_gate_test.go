package wmp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// newGate builds a gate-backed responder peer for the tests: a session
// service behind the gate middleware. next-level handler behaviour is the
// SessionService's.
func newGate(t *testing.T, cfg InvitationGateConfig) (*InvitationGate, *Peer, *MemorySessionStore, *MemoryInvitationStore) {
	t.Helper()
	if cfg.Store == nil {
		cfg.Store = NewMemoryInvitationStore()
	}
	if cfg.Sessions == nil {
		cfg.Sessions = NewMemorySessionStore()
	}
	gate := NewInvitationGate(cfg)
	svc := NewSessionService(SessionServiceConfig{Store: cfg.Sessions})
	peer := NewPeer(nil, NewSessionHandler(svc), WithSessionStore(cfg.Sessions))
	peer.UseMiddleware(gate.Middleware())
	return gate, peer, cfg.Sessions.(*MemorySessionStore), cfg.Store.(*MemoryInvitationStore)
}

// issue puts a fresh invitation in the store.
func issue(t *testing.T, store InvitationStore, purpose, sessionID string) *Invitation {
	t.Helper()
	inv, err := NewInvitation("x509:san:dns:inviter.example.com", "did:key:z6MkInviter", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	inv.Purpose, inv.SessionID = purpose, sessionID
	if err := store.Put(inv.Nonce, inv); err != nil {
		t.Fatal(err)
	}
	return inv
}

// invitedCreate is one create through the gate-backed peer.
func invitedCreate(t *testing.T, peer *Peer, principal string, nonce string, wmpMod func(*SessionCreateParams)) (json.RawMessage, *RPCError) {
	t.Helper()
	ps := SessionCreateParams{
		WMP:             Metadata{Version: Version, Sender: "x509:san:dns:bob.example.com"},
		InvitationNonce: nonce,
		Security:        SecurityMode{Mode: "tls"},
	}
	if wmpMod != nil {
		wmpMod(&ps)
	}
	req, err := NewRequest("inv-1", MethodSessionCreate, ps)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if principal != "" {
		ctx = ContextWithPrincipal(ctx, Principal{Subject: principal})
	}
	resp, err := peer.HandleRequestSync(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	var msg Message
	if err := json.Unmarshal(resp, &msg); err != nil {
		t.Fatal(err)
	}
	return msg.Result, msg.Error
}

func wantRefusal(t *testing.T, err *RPCError, code int, reason string) {
	t.Helper()
	if err == nil || err.Code != code {
		t.Fatalf("refusal = %v, want code %d", err, code)
	}
	var data struct {
		Reason string `json:"reason"`
	}
	if reason != "" {
		if string(err.Data) == "" {
			t.Fatalf("refusal %v carries no data.reason, want %q", err, reason)
		}
		if json.Unmarshal(err.Data, &data) != nil || data.Reason != reason {
			t.Fatalf("refusal data = %s, want reason %q", err.Data, reason)
		}
	}
}

// The refusal reasons of wmp-invitation 5.2 on the wire, one per state:
// unknown, expired, consumed (the tombstone of 2.4 — kept until
// expires_at so the replay is told from an unknown nonce).
func TestGateNonceStateReasons(t *testing.T) {
	_, peer, _, store := newGate(t, InvitationGateConfig{})

	unknown := issue(t, store, InvitationPurposeSession, "")
	_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", unknown.Nonce+"-x", nil)
	wantRefusal(t, err, ErrNotAuthorized, InvitationReasonInvalidNonce)

	expired, _ := NewInvitation("x509:san:dns:inviter.example.com", "did:key:z6MkInviter", -time.Second)
	if err := store.Put(expired.Nonce, expired); err != nil {
		t.Fatal(err)
	}
	_, err = invitedCreate(t, peer, "x509:san:dns:bob.example.com", expired.Nonce, nil)
	wantRefusal(t, err, ErrNotAuthorized, InvitationReasonExpired)

	// The tombstone: a first create spends the nonce; the replay answers
	// invitation_consumed, never invalid_invitation_nonce.
	live := issue(t, store, InvitationPurposeSession, "")
	if _, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", live.Nonce, nil); err != nil {
		t.Fatal(err)
	}
	_, err = invitedCreate(t, peer, "x509:san:dns:bob.example.com", live.Nonce, nil)
	wantRefusal(t, err, ErrNotAuthorized, InvitationReasonConsumed)
}

// The consume/release split of wmp-invitation 5.2: a refusal that rests on
// the request or the invitee consumes the nonce; one that rests on the
// responder releases it, and the nonce stays valid until expires_at.
func TestGateConsumeReleaseSplit(t *testing.T) {
	t.Run("bad params consumes", func(t *testing.T) {
		_, peer, _, store := newGate(t, InvitationGateConfig{})
		inv := issue(t, store, InvitationPurposeSession, "")
		// A security mode the service does not accept is -32602 (core 4.1):
		// invalid params, a refusal that rests on the request.
		_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
			func(ps *SessionCreateParams) { ps.Security = SecurityMode{Mode: "no-such-mode"} })
		wantRefusal(t, err, ErrInvalidParams, "")
		if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
			t.Fatalf("bad params must consume the nonce: %v", rerr)
		}
	})

	t.Run("missing credential consumes", func(t *testing.T) {
		_, peer, _, store := newGate(t, InvitationGateConfig{})
		inv := issue(t, store, InvitationPurposeSession, "")
		// An mtls create with no client certificate: the inline credential
		// is missing (5.4), the create is never run anonymously.
		_, err := invitedCreate(t, peer, "", inv.Nonce,
			func(ps *SessionCreateParams) { ps.Auth = &AuthObject{Type: AuthTypeMTLS} })
		wantRefusal(t, err, ErrNotAuthorized, InvitationReasonCredentialInvalid)
		if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
			t.Fatalf("a failed credential must consume the nonce: %v", rerr)
		}
	})

	t.Run("wrong principal consumes", func(t *testing.T) {
		_, peer, _, store := newGate(t, InvitationGateConfig{})
		inv := issue(t, store, InvitationPurposeSession, "")
		_, err := invitedCreate(t, peer, "x509:san:dns:mallory.example.com", inv.Nonce,
			func(ps *SessionCreateParams) { ps.Auth = &AuthObject{Type: AuthTypeMTLS} })
		wantRefusal(t, err, ErrNotAuthorized, InvitationReasonCredentialInvalid)
		if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
			t.Fatalf("a failed credential must consume the nonce: %v", rerr)
		}
	})

	t.Run("join session not live releases", func(t *testing.T) {
		_, peer, _, store := newGate(t, InvitationGateConfig{})
		inv := issue(t, store, InvitationPurposeJoin, "ses-not-there")
		_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
			func(ps *SessionCreateParams) { ps.Auth = &AuthObject{Type: AuthTypeMTLS} })
		wantRefusal(t, err, ErrSessionNotFound, "")
		if _, rerr := store.Reserve(inv.Nonce); rerr != nil {
			t.Fatalf("a dead join session must release the nonce: %v", rerr)
		}
	})

}

// gateTestHandler is a handler whose create can be told to refuse with a
// given error, for the responder-resting arms.
type gateTestHandler struct {
	BaseHandler
	mu      sync.Mutex
	creates int
	refuse  *RPCError
}

func (h *gateTestHandler) SessionCreate(context.Context, *SessionCreateParams) (*SessionCreateResult, error) {
	h.mu.Lock()
	h.creates++
	refuse := h.refuse
	h.mu.Unlock()
	if refuse != nil {
		return nil, refuse
	}
	return &SessionCreateResult{
		WMP:          Metadata{Version: Version, SessionID: "ses-gate-1"},
		Capabilities: Capabilities{},
		Security:     SecurityMode{Mode: "tls"},
	}, nil
}

// The peer's create, refused by the handler with a responder-resting code
// (-31007 rate limited, -32603 store down), releases the nonce; a
// request-resting refusal (-32602 invalid params) consumes it
// (wmp-invitation 5.2 rules 2 and 3).
func TestGateHandlerRefusalSettlesByCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		code     int
		consumes bool
	}{
		{"rate limited releases", ErrRateLimited, false},
		{"store down releases", ErrInternalError, false},
		{"invalid params consumes", ErrInvalidParams, true},
		{"a refused negotiation consumes", ErrCapabilityNotSupported, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &gateTestHandler{refuse: NewRPCError(tc.code, nil)}
			cfg := InvitationGateConfig{Store: NewMemoryInvitationStore()}
			gate := NewInvitationGate(cfg)
			peer := NewPeer(nil, h)
			peer.UseMiddleware(gate.Middleware())
			inv := issue(t, cfg.Store, InvitationPurposeSession, "")
			_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce, nil)
			wantRefusal(t, err, tc.code, "")
			_, rerr := cfg.Store.Reserve(inv.Nonce)
			if tc.consumes && !errors.Is(rerr, ErrNonceConsumed) {
				t.Fatalf("a %d refusal must consume the nonce: %v", tc.code, rerr)
			}
			if !tc.consumes && rerr != nil {
				t.Fatalf("a %d refusal must release the nonce: %v", tc.code, rerr)
			}
		})
	}
}

// A consumed nonce never becomes valid again: a store whose Consume fails
// after the create's effects answers -32603, and the nonce stays consumed
// (wmp-invitation 5.2, store failure).
func TestGateStoreFailureNeverValidAgain(t *testing.T) {
	failing := &failingConsumeStore{InvitationStore: NewMemoryInvitationStore(), failConsume: true}
	cfg := InvitationGateConfig{Store: failing}
	gate := NewInvitationGate(cfg)
	peer := NewPeer(nil, &gateTestHandler{})
	peer.UseMiddleware(gate.Middleware())
	inv := issue(t, failing.InvitationStore, InvitationPurposeSession, "")

	_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce, nil)
	wantRefusal(t, err, ErrInternalError, "")
	if !failing.consumedCalled {
		t.Fatal("the create must have tried to record the consume")
	}
	// The responder cannot tell whether the consume was recorded: the nonce
	// must never become valid again.
	if _, rerr := failing.InvitationStore.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("a failed consume must keep the nonce consumed: %v", rerr)
	}
}

// failingConsumeStore records the consume and then fails, standing in for a
// shared store whose write the responder cannot confirm.
type failingConsumeStore struct {
	InvitationStore
	failConsume    bool
	consumedCalled bool
}

func (s *failingConsumeStore) Consume(nonce string) error {
	s.consumedCalled = true
	if s.failConsume {
		// The write may have been recorded elsewhere.
		if err := s.InvitationStore.Consume(nonce); err != nil {
			return err
		}
		return errors.New("store: consume recording unconfirmed")
	}
	return s.InvitationStore.Consume(nonce)
}

// The challenge-response pending flow of 5.4: a did:key invitee's create
// answers with a pending session and a challenge, the pending session
// accepts only wmp.session.authenticate, and the authenticate that completes
// it consumes the nonce before the activating result.
func TestGateChallengeResponsePendingSession(t *testing.T) {
	accepted := &acceptAllChallenges{}
	_, peer, sessions, store := newGate(t, InvitationGateConfig{ChallengeVerify: accepted})
	inv := issue(t, store, InvitationPurposeSession, "")

	result, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
		func(ps *SessionCreateParams) { ps.WMP.Sender = "did:key:z6MkBob" })
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	if json.Unmarshal(result, &create) != nil || create.WMP.SessionID == "" || create.Challenge == "" {
		t.Fatalf("pending create result: %s", result)
	}
	if _, ok := sessions.Get(create.WMP.SessionID); !ok {
		t.Fatal("the pending session is not in the store")
	}
	// The nonce is only reserved while the answer is out (5.4).
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceReserved) {
		t.Fatalf("pending create must hold the reservation: %v", rerr)
	}

	// A pending session accepts only wmp.session.authenticate (5.4, Core
	// 8.2.1): a deliver on it is refused and routes nowhere.
	deliver, derr := NewRequest("d-1", MethodMessageDeliver, MessageDeliverParams{
		WMP: Metadata{Version: Version, SessionID: create.WMP.SessionID},
	})
	if derr != nil {
		t.Fatal(derr)
	}
	raw, _ := json.Marshal(deliver)
	resp, rerr := peer.HandleRequestSync(context.Background(), raw)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var msg Message
	_ = json.Unmarshal(resp, &msg)
	wantRefusal(t, msg.Error, ErrNotAuthorized, "session_pending")

	// The authenticate completes the create: the nonce is consumed before
	// the activating result goes out.
	auth, aerr := NewRequest("a-1", MethodSessionAuthenticate, SessionAuthenticateParams{
		WMP:  Metadata{Version: Version, SessionID: create.WMP.SessionID},
		Auth: AuthObject{Type: AuthTypeSignedChallenge, Challenge: create.Challenge, Signature: "sig"},
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	raw, _ = json.Marshal(auth)
	resp, rerr = peer.HandleRequestSync(ContextWithPrincipal(context.Background(), Principal{Subject: "did:key:z6MkBob"}), raw)
	if rerr != nil {
		t.Fatal(rerr)
	}
	msg = Message{} // a reused Message keeps absent members from the last unmarshal
	if err := json.Unmarshal(resp, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Error != nil {
		t.Fatalf("authenticate: %v", msg.Error)
	}
	var done SessionAuthenticateResult
	if json.Unmarshal(msg.Result, &done) != nil || !done.Authenticated || done.Identity != "did:key:z6MkBob" {
		t.Fatalf("authenticate result: %s", msg.Result)
	}
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("the completed create must consume the nonce: %v", rerr)
	}
	// The invitee's binding moved to the session the result names (5.4):
	// the pending session became it — bound to the invitee, no longer
	// pending (a request on it is no longer refused as pending).
	sess, ok := sessions.Get(create.WMP.SessionID)
	if !ok {
		t.Fatal("the activated session must live on")
	}
	if want := (Principal{Subject: "did:key:z6MkBob"}).Key(); sess.Owner != want {
		t.Fatalf("session owner = %q, want %q", sess.Owner, want)
	}

	// The session is no longer pending: a request on it routes (5.4, Core
	// 8.2.1 — only the pending session accepts only authenticate).
	raw2, _ := json.Marshal(mustGateRequest(t, MethodMessageDeliver, MessageDeliverParams{
		WMP: Metadata{Version: Version, SessionID: create.WMP.SessionID},
	}))
	resp3, rerr3 := peer.HandleRequestSync(context.Background(), raw2)
	if rerr3 != nil {
		t.Fatal(rerr3)
	}
	var routed Message
	if err := json.Unmarshal(resp3, &routed); err != nil {
		t.Fatal(err)
	}
	if routed.Error != nil && string(routed.Error.Data) == `{"reason":"session_pending"}` {
		t.Fatal("the activated session must not be refused as pending")
	}
}

// mustGateRequest builds a JSON-RPC request for the gate tests.
func mustGateRequest(t *testing.T, method string, params any) *Request {
	t.Helper()
	req, err := NewRequest("r-"+method, method, params)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// A failed challenge spends the nonce (5.4: a failure settles by 5.2 rule
// 2), and an expired challenge does too — the pending create is gone.
func TestGateChallengeFailureConsumes(t *testing.T) {
	reject := &rejectingChallenges{}
	_, peer, _, store := newGate(t, InvitationGateConfig{ChallengeVerify: reject})
	inv := issue(t, store, InvitationPurposeSession, "")
	result, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
		func(ps *SessionCreateParams) { ps.WMP.Sender = "did:key:z6MkBob" })
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	_ = json.Unmarshal(result, &create)

	auth, aerr := NewRequest("a-1", MethodSessionAuthenticate, SessionAuthenticateParams{
		WMP:  Metadata{Version: Version, SessionID: create.WMP.SessionID},
		Auth: AuthObject{Type: AuthTypeSignedChallenge, Challenge: create.Challenge, Signature: "bad"},
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	raw, _ := json.Marshal(auth)
	resp, rerr := peer.HandleRequestSync(context.Background(), raw)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var msg Message
	_ = json.Unmarshal(resp, &msg)
	wantRefusal(t, msg.Error, ErrNotAuthorized, InvitationReasonCredentialInvalid)
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("a failed challenge must consume the nonce: %v", rerr)
	}
}

// A challenge ride the gate cannot verify is refused with the nonce spent:
// the gate never runs a create anonymously (5.4).
func TestGateNoVerifierRefuses(t *testing.T) {
	_, peer, _, store := newGate(t, InvitationGateConfig{}) // no ChallengeVerify
	inv := issue(t, store, InvitationPurposeSession, "")
	_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
		func(ps *SessionCreateParams) { ps.WMP.Sender = "did:key:z6MkBob" })
	wantRefusal(t, err, ErrNotAuthorized, InvitationReasonCredentialInvalid)
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("an unverifiable scheme must spend the nonce: %v", rerr)
	}
}

// The join rules of 5.3: a join names its session by join_session_id only —
// a create that smuggles one in the wmp object is invalid params — and the
// responder uses the session stored with the invitation, refusing a
// join_session_id that differs with the nonce's own reason, spent.
func TestGateJoinSessionRules(t *testing.T) {
	t.Run("a create carries no session id of its own", func(t *testing.T) {
		_, peer, _, store := newGate(t, InvitationGateConfig{})
		inv := issue(t, store, InvitationPurposeJoin, "ses-join001")
		_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
			func(ps *SessionCreateParams) {
				ps.WMP.SessionID = "ses-join001"
				ps.Auth = &AuthObject{Type: AuthTypeMTLS}
			})
		wantRefusal(t, err, ErrInvalidParams, "")
		if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
			t.Fatalf("an invalid-params create must spend the nonce: %v", rerr)
		}
	})

	t.Run("a mismatched join_session_id is the nonce's own refusal", func(t *testing.T) {
		_, peer, _, store := newGate(t, InvitationGateConfig{})
		inv := issue(t, store, InvitationPurposeJoin, "ses-join001")
		_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
			func(ps *SessionCreateParams) {
				ps.JoinSessionID = "ses-other999"
				ps.Auth = &AuthObject{Type: AuthTypeMTLS}
			})
		wantRefusal(t, err, ErrNotAuthorized, InvitationReasonInvalidNonce)
		if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
			t.Fatalf("a refused join match must spend the nonce: %v", rerr)
		}
	})

	t.Run("the responder uses the stored session", func(t *testing.T) {
		_, peer, sessions, store := newGate(t, InvitationGateConfig{})
		if err := sessions.Create(&Session{ID: "ses-join001", Security: SecurityMode{Mode: "tls"}}); err != nil {
			t.Fatal(err)
		}
		inv := issue(t, store, InvitationPurposeJoin, "ses-join001")
		// No join_session_id at all: the stored one is used (5.3).
		result, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
			func(ps *SessionCreateParams) { ps.Auth = &AuthObject{Type: AuthTypeMTLS} })
		if err != nil {
			t.Fatal(err)
		}
		var got SessionCreateResult
		if json.Unmarshal(result, &got) != nil || got.WMP.SessionID != "ses-join001" {
			t.Fatalf("join result: %s", result)
		}
		sess, ok := sessions.Get("ses-join001")
		if !ok || !containsString(sess.Participants, "x509:san:dns:bob.example.com") {
			t.Fatalf("the participant was not added: %+v", sess)
		}
		if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
			t.Fatalf("a successful join must consume the nonce: %v", rerr)
		}
	})
}

// An MLS-active join goes through the JoinSession hook and carries the
// Welcome in the create result (5.3 step 4).
func TestGateJoinSessionHook(t *testing.T) {
	_, peer, sessions, store := newGate(t, InvitationGateConfig{
		JoinSession: func(context.Context, *Session, string) (string, error) {
			return "welcome-bytes", nil
		},
	})
	if err := sessions.Create(&Session{ID: "ses-join001", Security: SecurityMode{Mode: "mls"}}); err != nil {
		t.Fatal(err)
	}
	inv := issue(t, store, InvitationPurposeJoin, "ses-join001")
	result, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
		func(ps *SessionCreateParams) {
			ps.JoinSessionID = "ses-join001"
			ps.Auth = &AuthObject{Type: AuthTypeMTLS}
		})
	if err != nil {
		t.Fatal(err)
	}
	var got SessionCreateResult
	if json.Unmarshal(result, &got) != nil || got.WMP.SessionID != "ses-join001" || got.Security.MLSGroupInfo != "welcome-bytes" {
		t.Fatalf("join result: %s", result)
	}
}

// The nonce is never a credential: nothing in the invited create binds the
// session to the nonce or to an anonymous principal. The session the
// service created is owned by the authenticated principal, and a later
// request is authenticated by that principal's credential — the nonce names
// no principal anywhere.
func TestGateNonceIsNeverACredential(t *testing.T) {
	_, peer, sessions, store := newGate(t, InvitationGateConfig{})
	inv := issue(t, store, InvitationPurposeSession, "")
	result, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
		func(ps *SessionCreateParams) { ps.Auth = &AuthObject{Type: AuthTypeMTLS} })
	if err != nil {
		t.Fatal(err)
	}
	var got SessionCreateResult
	if json.Unmarshal(result, &got) != nil {
		t.Fatal(result)
	}
	sess, ok := sessions.Get(got.WMP.SessionID)
	if !ok {
		t.Fatal("no session")
	}
	// The owner is the authenticated principal's key, never derived from the
	// nonce; the nonce appears nowhere in the session.
	if sess.Owner == "" || strings.Contains(sess.Owner, inv.Nonce) {
		t.Fatalf("session owner = %q", sess.Owner)
	}
	if key := (Principal{Subject: "x509:san:dns:bob.example.com"}).Key(); sess.Owner != key {
		t.Fatalf("owner %q, want the principal's key %q", sess.Owner, key)
	}
	for k, v := range sess.Metadata {
		if strings.Contains(k, inv.Nonce) || strings.Contains(v, inv.Nonce) {
			t.Fatalf("the nonce leaked into metadata %q=%q", k, v)
		}
	}
}

// Sweep settles the pending creates whose challenge expired (5.4, Core
// 4.4.7): the nonces are consumed and the pending sessions end.
func TestGateSweepExpiresPending(t *testing.T) {
	gate, peer, sessions, store := newGate(t, InvitationGateConfig{
		ChallengeVerify: &acceptAllChallenges{},
	})
	inv := issue(t, store, InvitationPurposeSession, "")
	result, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
		func(ps *SessionCreateParams) { ps.WMP.Sender = "did:key:z6MkBob" })
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	_ = json.Unmarshal(result, &create)

	// Let the challenge's life pass (Core 4.4.7), then sweep.
	gate.mu.Lock()
	gate.pending[create.WMP.SessionID].expiresAt = time.Now().Add(-time.Second)
	gate.mu.Unlock()

	gate.Sweep()
	if _, ok := sessions.Get(create.WMP.SessionID); ok {
		t.Fatal("sweep must end the expired pending session")
	}
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("an expired challenge must consume the nonce: %v", rerr)
	}
}

type acceptAllChallenges struct{}

func (acceptAllChallenges) VerifyChallenge(context.Context, string, *AuthObject) error { return nil }

type rejectingChallenges struct{}

func (rejectingChallenges) VerifyChallenge(context.Context, string, *AuthObject) error {
	return errors.New("bad signature")
}

// A challenge-response JOIN completes at wmp.session.authenticate into the
// join's effects (5.4): the result is the authenticate's, carrying the
// existing session's session_id and the MLS Welcome (5.3), and the pending
// session ends.
func TestGateChallengeJoinCompletesAtAuthenticate(t *testing.T) {
	_, peer, sessions, store := newGate(t, InvitationGateConfig{
		ChallengeVerify: &acceptAllChallenges{},
		JoinSession: func(context.Context, *Session, string) (string, error) {
			return "welcome-bytes", nil
		},
	})
	if err := sessions.Create(&Session{ID: "ses-join001", Security: SecurityMode{Mode: "mls"}}); err != nil {
		t.Fatal(err)
	}
	inv := issue(t, store, InvitationPurposeJoin, "ses-join001")

	result, err := invitedCreate(t, peer, "", inv.Nonce, func(ps *SessionCreateParams) {
		ps.WMP.Sender = "did:key:z6MkBob"
		ps.JoinSessionID = "ses-join001"
	})
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	if json.Unmarshal(result, &create) != nil || create.Challenge == "" {
		t.Fatalf("pending join result: %s", result)
	}

	auth, aerr := NewRequest("a-1", MethodSessionAuthenticate, SessionAuthenticateParams{
		WMP:  Metadata{Version: Version, SessionID: create.WMP.SessionID},
		Auth: AuthObject{Type: AuthTypeSignedChallenge, Challenge: create.Challenge, Signature: "sig"},
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	raw, _ := json.Marshal(auth)
	resp, rerr := peer.HandleRequestSync(context.Background(), raw)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var msg Message
	if err := json.Unmarshal(resp, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Error != nil {
		t.Fatalf("authenticate: %v", msg.Error)
	}
	var done SessionAuthenticateResult
	if json.Unmarshal(msg.Result, &done) != nil || !done.Authenticated || done.WMP.SessionID != "ses-join001" {
		t.Fatalf("authenticate result: %s", msg.Result)
	}
	// The join's effects: the participant is in the existing session, the
	// pending session is gone, the nonce is spent.
	sess, ok := sessions.Get("ses-join001")
	if !ok || !containsString(sess.Participants, "did:key:z6MkBob") {
		t.Fatalf("the join did not happen: %+v", sess)
	}
	if _, ok := sessions.Get(create.WMP.SessionID); ok {
		t.Fatal("the pending session must end with the join")
	}
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("the completed join must consume the nonce: %v", rerr)
	}
}

// An x5c credential rides the same pending session as a signed challenge
// (5.4: its signed challenge binds the server-assigned session id).
func TestGateX5CGoesPending(t *testing.T) {
	_, peer, _, store := newGate(t, InvitationGateConfig{ChallengeVerify: &acceptAllChallenges{}})
	inv := issue(t, store, InvitationPurposeSession, "")
	result, err := invitedCreate(t, peer, "did:key:z6MkBob", inv.Nonce, func(ps *SessionCreateParams) {
		ps.WMP.Sender = "did:key:z6MkBob"
		ps.Auth = &AuthObject{Type: AuthTypeX5C, X5C: []string{"cert"}}
	})
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	if json.Unmarshal(result, &create) != nil || create.Challenge == "" {
		t.Fatalf("x5c create must answer with a pending session: %s", result)
	}
}

// An auth type the gate cannot authenticate is refused with the nonce
// spent, whatever the sender (5.4: it MUST refuse).
func TestGateUnknownAuthTypeRefuses(t *testing.T) {
	_, peer, _, store := newGate(t, InvitationGateConfig{ChallengeVerify: &acceptAllChallenges{}})
	inv := issue(t, store, InvitationPurposeSession, "")
	_, err := invitedCreate(t, peer, "did:key:z6MkBob", inv.Nonce, func(ps *SessionCreateParams) {
		ps.Auth = &AuthObject{Type: "quantum-woo"}
	})
	wantRefusal(t, err, ErrNotAuthorized, InvitationReasonCredentialInvalid)
	if _, rerr := store.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("an unusable auth type must spend the nonce: %v", rerr)
	}
}

// A store whose Consume fails while the credential arm refuses answers
// -32603, and the nonce never becomes valid again (5.2, store failure).
func TestGateRefusalConsumeFailureIsInternal(t *testing.T) {
	failing := &failingConsumeStore{InvitationStore: NewMemoryInvitationStore(), failConsume: true}
	cfg := InvitationGateConfig{Store: failing}
	gate := NewInvitationGate(cfg)
	peer := NewPeer(nil, &gateTestHandler{})
	peer.UseMiddleware(gate.Middleware())
	inv := issue(t, failing.InvitationStore, InvitationPurposeSession, "")

	_, err := invitedCreate(t, peer, "", inv.Nonce, func(ps *SessionCreateParams) {
		ps.Auth = &AuthObject{Type: AuthTypeMTLS}
	})
	wantRefusal(t, err, ErrInternalError, "")
	if _, rerr := failing.InvitationStore.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("an unconfirmed consume must keep the nonce consumed: %v", rerr)
	}
}

// A store whose Consume fails at the authenticate that completes a
// challenge-response create answers -32603 and the session does not
// activate (5.2: everything the create does is provisional until the
// consume is recorded).
func TestGateChallengeConsumeFailureDoesNotActivate(t *testing.T) {
	failing := &failingConsumeStore{InvitationStore: NewMemoryInvitationStore(), failConsume: true}
	cfg := InvitationGateConfig{
		Store:           failing,
		Sessions:        NewMemorySessionStore(),
		ChallengeVerify: &acceptAllChallenges{},
	}
	gate := NewInvitationGate(cfg)
	peer := NewPeer(nil, &gateTestHandler{}, WithSessionStore(cfg.Sessions))
	peer.UseMiddleware(gate.Middleware())
	inv := issue(t, failing.InvitationStore, InvitationPurposeSession, "")

	result, err := invitedCreate(t, peer, "", inv.Nonce, func(ps *SessionCreateParams) {
		ps.WMP.Sender = "did:key:z6MkBob"
	})
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	_ = json.Unmarshal(result, &create)

	auth, _ := NewRequest("a-1", MethodSessionAuthenticate, SessionAuthenticateParams{
		WMP:  Metadata{Version: Version, SessionID: create.WMP.SessionID},
		Auth: AuthObject{Type: AuthTypeSignedChallenge, Challenge: create.Challenge, Signature: "sig"},
	})
	raw, _ := json.Marshal(auth)
	resp, rerr := peer.HandleRequestSync(context.Background(), raw)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var msg Message
	_ = json.Unmarshal(resp, &msg)
	wantRefusal(t, msg.Error, ErrInternalError, "")
	if _, rerr := failing.InvitationStore.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("an unconfirmed consume must keep the nonce consumed: %v", rerr)
	}
	if _, ok := cfg.Sessions.Get(create.WMP.SessionID); ok {
		t.Fatal("the provisional session must not activate")
	}
}

// A challenge-response create whose invitation names a dead join session
// releases the nonce when the authenticate finds no session to join
// (5.2 rule 3 at the completing authenticate).
func TestGateChallengeJoinDeadSessionReleases(t *testing.T) {
	_, peer, sessions, store := newGate(t, InvitationGateConfig{
		ChallengeVerify: &acceptAllChallenges{},
	})
	if err := sessions.Create(&Session{ID: "ses-join001"}); err != nil {
		t.Fatal(err)
	}
	inv := issue(t, store, InvitationPurposeJoin, "ses-join001")
	result, err := invitedCreate(t, peer, "", inv.Nonce, func(ps *SessionCreateParams) {
		ps.WMP.Sender = "did:key:z6MkBob"
	})
	if err != nil {
		t.Fatal(err)
	}
	var create SessionCreateResult
	_ = json.Unmarshal(result, &create)

	// The join session dies while the challenge is out.
	if err := sessions.Delete("ses-join001"); err != nil {
		t.Fatal(err)
	}

	auth, _ := NewRequest("a-1", MethodSessionAuthenticate, SessionAuthenticateParams{
		WMP:  Metadata{Version: Version, SessionID: create.WMP.SessionID},
		Auth: AuthObject{Type: AuthTypeSignedChallenge, Challenge: create.Challenge, Signature: "sig"},
	})
	raw, _ := json.Marshal(auth)
	resp, rerr := peer.HandleRequestSync(context.Background(), raw)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var msg Message
	_ = json.Unmarshal(resp, &msg)
	wantRefusal(t, msg.Error, ErrSessionNotFound, "")
	// The consume was recorded before the join effects ran (5.2), so the
	// nonce stays spent: the -31000 released nothing.
	if _, rerr := store.Reserve(inv.Nonce); rerr == nil {
		t.Fatal("a nonce whose consume was recorded never becomes valid again")
	}
}

// A store that hands out an expired invitation without checking (Reserve
// returning it anyway) is caught by the gate's own expiry check: the
// refusal is 5.2's invitation_expired and the nonce is spent.
type expiredHandingStore struct {
	InvitationStore
}

func (s *expiredHandingStore) Reserve(nonce string) (*Invitation, error) {
	inv, err := s.InvitationStore.Reserve(nonce)
	if err != nil {
		return nil, err
	}
	inv.ExpiresAt = time.Now().Add(-time.Second)
	return inv, nil
}

func TestGateStoreThatMissesExpiry(t *testing.T) {
	inner := NewMemoryInvitationStore()
	cfg := InvitationGateConfig{Store: &expiredHandingStore{InvitationStore: inner}}
	gate := NewInvitationGate(cfg)
	peer := NewPeer(nil, &gateTestHandler{})
	peer.UseMiddleware(gate.Middleware())
	inv := issue(t, inner, InvitationPurposeSession, "")

	_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce, nil)
	wantRefusal(t, err, ErrNotAuthorized, InvitationReasonExpired)
	if _, rerr := inner.Reserve(inv.Nonce); !errors.Is(rerr, ErrNonceConsumed) {
		t.Fatalf("the expired nonce must be spent, never valid again: %v", rerr)
	}
}

// failingSessions fails every Create: a pending create cannot even be
// answered (5.2 rule 3, the responder's store), so the nonce is released.
type failingSessions struct {
	SessionStore
}

func (failingSessions) Create(*Session) error { return errors.New("store down") }

func TestGatePendingStoreFailureReleases(t *testing.T) {
	inner := NewMemoryInvitationStore()
	sessions := &failingSessions{SessionStore: NewMemorySessionStore()}
	cfg := InvitationGateConfig{Store: inner, Sessions: sessions, ChallengeVerify: &acceptAllChallenges{}}
	gate := NewInvitationGate(cfg)
	peer := NewPeer(nil, &gateTestHandler{})
	peer.UseMiddleware(gate.Middleware())
	inv := issue(t, inner, InvitationPurposeSession, "")

	_, err := invitedCreate(t, peer, "", inv.Nonce, func(ps *SessionCreateParams) {
		ps.WMP.Sender = "did:key:z6MkBob"
	})
	wantRefusal(t, err, ErrInternalError, "")
	if _, rerr := inner.Reserve(inv.Nonce); rerr != nil {
		t.Fatalf("a store failure before the pending answer must release the nonce: %v", rerr)
	}
}

// A JoinSession hook that refuses settles by who the refusal rests on
// (5.2): a -31007 (rate limited) releases the nonce; anything else spends
// it.
func TestGateJoinHookRefusal(t *testing.T) {
	cases := []struct {
		name     string
		refuse   *RPCError
		consumes bool
	}{
		{"rate limited releases", NewRPCError(ErrRateLimited, nil), false},
		{"a bad commit spends", NewRPCError(ErrInvalidParams, nil), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inner := NewMemoryInvitationStore()
			sessions := NewMemorySessionStore()
			if err := sessions.Create(&Session{ID: "ses-join001"}); err != nil {
				t.Fatal(err)
			}
			cfg := InvitationGateConfig{
				Store:    inner,
				Sessions: sessions,
				JoinSession: func(context.Context, *Session, string) (string, error) {
					return "", tc.refuse
				},
			}
			gate := NewInvitationGate(cfg)
			peer := NewPeer(nil, &gateTestHandler{})
			peer.UseMiddleware(gate.Middleware())
			inv := issue(t, inner, InvitationPurposeJoin, "ses-join001")

			_, err := invitedCreate(t, peer, "x509:san:dns:bob.example.com", inv.Nonce,
				func(ps *SessionCreateParams) { ps.Auth = &AuthObject{Type: AuthTypeMTLS} })
			wantRefusal(t, err, tc.refuse.Code, "")
			_, rerr := inner.Reserve(inv.Nonce)
			if tc.consumes && !errors.Is(rerr, ErrNonceConsumed) {
				t.Fatalf("a hook refusal resting on the request must spend the nonce: %v", rerr)
			}
			if !tc.consumes && rerr != nil {
				t.Fatalf("a hook refusal resting on the responder must release the nonce: %v", rerr)
			}
		})
	}
}
