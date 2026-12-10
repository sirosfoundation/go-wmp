package wmp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// The invitation gate enforces the invited create's rules on a responder
// (wmp-invitation 4.2 step 6, 5.2, 5.3, 5.4): the nonce lifecycle, the
// invitee's credential, and the join-session comparison. Register its
// Middleware on the serving Peer:
//
//	gate := wmp.NewInvitationGate(wmp.InvitationGateConfig{...})
//	peer := wmp.NewPeer(transport, handler,
//		wmp.UseMiddleware(gate.Middleware()))
//
// A wmp.session.create that carries no invitation_nonce passes through
// untouched. The gate is the reference responder-side lifecycle; the
// embedding application still owns the invitation's business (issuing,
// signing, and for an MLS-active join the group add and Welcome of 5.3,
// which the gate coordinates through JoinSession).
type InvitationGate struct {
	cfg InvitationGateConfig

	mu      sync.Mutex
	pending map[string]*pendingCreate // keyed by pending session id
}

// ChallengeVerifier completes the challenge-response authentication of an
// invited create (wmp-invitation 5.4): the invitee signs the WMP Core 4.4.3
// object — challenge, session_id (the pending session), sender, timestamp —
// and the verifier checks the signature against the sender's key material
// (a did:key resolver, an x5c chain, whatever the deployment anchors). The
// gate itself never resolves keys: no verifier configured means the create
// is refused (fail closed, 5.4).
type ChallengeVerifier interface {
	VerifyChallenge(ctx context.Context, sender string, auth *AuthObject) error
}

// JoinSession is the hook an MLS-active join goes through
// (wmp-invitation 5.3 steps 2 and 4): the gate has validated the nonce and
// the invitee and asks the hook to add the participant to the session's
// group — mls.group.add — and to return the Welcome the result carries.
// Nil, or a nil Welcome, skips the MLS part; the participant-list change is
// still made. An error refuses the join and settles by 5.2: an error whose
// message carries the responder (a store, a group not live) releases the
// nonce, any other error consumes it — return a *RPCError to name the
// settlement (see restsOnResponder).
type JoinSession func(ctx context.Context, session *Session, participant string) (welcome string, err error)

// InvitationGateConfig configures an InvitationGate.
type InvitationGateConfig struct {
	// Store tracks the invitation nonces. Required.
	Store InvitationStore
	// Sessions holds the sessions the gate creates for the
	// challenge-response pending flow (5.4). Required for that flow; a
	// create that rides a challenge is refused without one.
	Sessions SessionStore
	// Verifier, when set, is consulted by StartInvitationCreate on the
	// stored invitation's signature.
	Verifier InvitationVerifier
	// ChallengeVerify completes the challenge-response of 5.4. Without one,
	// a create whose credential rides a challenge (a did:key or did:jwk
	// invitee, or an x5c or signed_challenge auth) is refused with -31002
	// and its nonce spent: the gate never runs a create anonymously.
	ChallengeVerify ChallengeVerifier
	// JoinSession is the MLS-active join hook of 5.3. Optional.
	JoinSession JoinSession
	// PrincipalMatches reports whether the authenticated principal is the
	// identifier wmp.sender names (5.4: the invitee authenticates as its
	// wmp.sender). Default: the principal's Subject equals the sender.
	// An embedder whose transport authenticates by another subject shape
	// supplies its own comparison.
	PrincipalMatches func(principal Principal, sender string) bool
	// ChallengeTTL bounds a pending challenge's life (WMP Core 4.4.7).
	// Default: 5 minutes.
	ChallengeTTL time.Duration
	// NewChallenge generates the challenge string of a pending create.
	// Default: 128 random bits, base64url.
	NewChallenge func() string
	// NewSessionID names the pending session a challenge-response create
	// answers with. Default: the default session id generator.
	NewSessionID func() string
}

// NewInvitationGate builds a gate from cfg, applying defaults. It panics on
// a nil Store, which is a programming error.
func NewInvitationGate(cfg InvitationGateConfig) *InvitationGate {
	if cfg.Store == nil {
		panic("wmp: InvitationGateConfig.Store is required")
	}
	if cfg.PrincipalMatches == nil {
		cfg.PrincipalMatches = func(p Principal, sender string) bool { return p.Subject == sender }
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 5 * time.Minute
	}
	if cfg.NewChallenge == nil {
		cfg.NewChallenge = func() string {
			b := make([]byte, 16) // 128 bits, wmp-invitation 2.4
			if _, err := rand.Read(b); err != nil {
				panic(fmt.Sprintf("wmp: crypto/rand unavailable: %v", err))
			}
			return base64.RawURLEncoding.EncodeToString(b)
		}
	}
	if cfg.NewSessionID == nil {
		cfg.NewSessionID = defaultSessionID
	}
	return &InvitationGate{cfg: cfg, pending: make(map[string]*pendingCreate)}
}

// pendingCreate is one challenge-response create in flight (5.4): the
// pending session it answered with, the reservation it holds, the sender
// and challenge the invitee signs, the create params, and when the
// challenge expires. The authenticate that completes it carries what a
// create result carries (5.4): for a join, the existing session's
// session_id and the MLS Welcome (5.3); otherwise the pending session,
// activated and bound to the invitee.
type pendingCreate struct {
	reservation *NonceReservation
	sender      string
	challenge   string
	sessionID   string
	expiresAt   time.Time
	inv         *Invitation
	params      *SessionCreateParams
}

// Middleware returns the Peer middleware that runs the gate.
func (g *InvitationGate) Middleware() Middleware {
	return func(ctx context.Context, method string, params json.RawMessage, next MiddlewareFunc) (interface{}, error) {
		switch method {
		case MethodSessionCreate:
			var ps SessionCreateParams
			if err := json.Unmarshal(params, &ps); err != nil || ps.InvitationNonce == "" {
				return next(ctx, method, params)
			}
			return g.create(ctx, &ps, params, next)
		case MethodSessionAuthenticate:
			var ps SessionAuthenticateParams
			if err := json.Unmarshal(params, &ps); err != nil {
				return next(ctx, method, params)
			}
			if p := g.takePending(ps.WMP.SessionID, false); p != nil {
				return g.completePending(ctx, &ps, p)
			}
			return next(ctx, method, params)
		default:
			// A pending session accepts only wmp.session.authenticate
			// (wmp-invitation 5.4, Core 8.2.1).
			var meta struct {
				WMP Metadata `json:"wmp"`
			}
			if json.Unmarshal(params, &meta) == nil && g.hasPending(meta.WMP.SessionID) {
				return nil, NewRPCError(ErrNotAuthorized, map[string]string{
					"reason": "session_pending",
				})
			}
			return next(ctx, method, params)
		}
	}
}

// hasPending reports whether a pending create holds the session id.
func (g *InvitationGate) hasPending(sessionID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.pending[sessionID]
	return ok
}

// takePending removes the pending record of sessionID when drop is set, or
// peeks at it.
func (g *InvitationGate) takePending(sessionID string, drop bool) *pendingCreate {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.pending[sessionID]
	if !ok {
		return nil
	}
	if drop {
		delete(g.pending, sessionID)
	}
	return p
}

// create runs the invited create of wmp-invitation 4.2 step 6.
func (g *InvitationGate) create(ctx context.Context, ps *SessionCreateParams, raw json.RawMessage, next MiddlewareFunc) (interface{}, error) {
	// A wmp.session.create carries no session id of its own
	// (wmp-transport 4.3.1); a join names its session by join_session_id
	// only (5.3). One smuggled in the wmp object is invalid params, and
	// the nonce is spent (5.2 rule 2).
	if ps.WMP.SessionID != "" {
		_, reservation, rpcErr := g.start(ctx, ps)
		if rpcErr != nil {
			return nil, rpcErr
		}
		_ = reservation.Consume()
		return nil, NewRPCError(ErrInvalidParams, map[string]string{
			"reason": "a session.create carries no session_id of its own (wmp-transport 4.3.1)",
		})
	}

	inv, reservation, rpcErr := g.start(ctx, ps)
	if rpcErr != nil {
		return nil, rpcErr
	}

	// The invitee's credential (5.4): the nonce is never one. The inline
	// types must arrive with an authenticated principal that matches the
	// sender; a credential that rides a challenge goes to the pending
	// flow; a type the gate cannot authenticate is refused with the nonce
	// spent.
	//
	// The join comparison (5.3) runs while the nonce is reserved, for both
	// credential kinds: the responder uses the session stored with the
	// invitation, and a create that names another one is refused with the
	// nonce's own reason, spent.
	if inv.SessionID != "" {
		if ps.JoinSessionID != "" && ps.JoinSessionID != inv.SessionID {
			return nil, refuseInvitee(reservation, InvitationReasonInvalidNonce)
		}
	}
	if pending, rpcErr := g.credential(ctx, ps, inv, reservation); rpcErr != nil {
		return nil, rpcErr
	} else if pending != nil {
		return pending, nil
	}

	// The join create (5.3): the session the invitation names, the
	// participant added to it, and — through the JoinSession hook — the
	// MLS group add and Welcome.
	if inv.SessionID != "" {
		return g.joinCreate(ctx, ps, inv, reservation)
	}

	// An ordinary invited create: the nonce is spent when it settles, by
	// the rules of 5.2.
	result, err := next(ctx, MethodSessionCreate, raw)
	if serr := g.settle(reservation, err); serr != nil {
		// The consume could not be confirmed: everything the create did is
		// provisional and none of it has happened (5.2, store failure) —
		// the session the create made is undone before the -32603, when
		// the gate knows the store it lives in.
		if created, ok := result.(*SessionCreateResult); ok && created != nil && g.cfg.Sessions != nil {
			_ = g.cfg.Sessions.Delete(created.WMP.SessionID)
		}
		return nil, serr
	}
	return result, nil
}

// start validates the nonce and reserves it (4.2 step 6 items 1 to 3).
func (g *InvitationGate) start(ctx context.Context, ps *SessionCreateParams) (*Invitation, *NonceReservation, *RPCError) {
	return StartInvitationCreate(ctx, g.cfg.Store, ps.InvitationNonce, g.cfg.Verifier)
}

// credential enforces wmp-invitation 5.4: the invitee authenticates as
// its wmp.sender, by the mechanism of its identifier scheme (Core 4.4.6) —
// the nonce is never one. It returns a non-nil *SessionCreateResult when
// the create answered with a pending session.
func (g *InvitationGate) credential(ctx context.Context, ps *SessionCreateParams, inv *Invitation, r *NonceReservation) (*SessionCreateResult, *RPCError) {
	sender := ps.WMP.Sender
	authType := ""
	if ps.Auth != nil {
		authType = ps.Auth.Type
	}
	principal, havePrincipal := PrincipalFromContext(ctx)

	switch {
	case authType == AuthTypeBearer || authType == AuthTypeDPoP || authType == AuthTypeMTLS:
		// The whole credential is in the create (5.4): an authenticated
		// principal that is the sender, or the create is refused and never
		// run anonymously.
		if !havePrincipal || !g.cfg.PrincipalMatches(principal, sender) {
			return nil, refuseInvitee(r, InvitationReasonCredentialInvalid)
		}
		return nil, nil

	case authType == AuthTypeX5C || authType == AuthTypeSignedChallenge:
		// x5c's signed challenge binds the server-assigned session id, so
		// it goes through a pending session completed by
		// wmp.session.authenticate (5.4), like any challenge-response. No
		// verifier configured means the responder cannot authenticate this
		// sender's scheme: refused, nonce spent, never anonymous.
		if g.cfg.ChallengeVerify == nil || g.cfg.Sessions == nil {
			return nil, refuseInvitee(r, InvitationReasonCredentialInvalid)
		}
		return g.answerPending(ps, inv, r)

	case authType == "":
		// No auth object: the transport's own authentication decides. An
		// authenticated principal that is the sender is the mtls case of
		// an x509 invitee (the auth object would only name the type); a
		// did:key or did:jwk invitee rides challenge-response (5.4); a
		// create that arrives with no credential at all is refused, the
		// nonce spent, never anonymous.
		if havePrincipal && g.cfg.PrincipalMatches(principal, sender) {
			return nil, nil
		}
		if ridesChallenge(sender) {
			if g.cfg.ChallengeVerify == nil || g.cfg.Sessions == nil {
				return nil, refuseInvitee(r, InvitationReasonCredentialInvalid)
			}
			return g.answerPending(ps, inv, r)
		}
		return nil, refuseInvitee(r, InvitationReasonCredentialInvalid)

	default:
		// A type the responder cannot authenticate (5.4: it MUST refuse).
		return nil, refuseInvitee(r, InvitationReasonCredentialInvalid)
	}
}

// ridesChallenge reports whether the sender scheme authenticates by
// challenge-response (wmp-invitation 5.4: did:key, did:jwk).
func ridesChallenge(sender string) bool {
	return strings.HasPrefix(sender, "did:key:") || strings.HasPrefix(sender, "did:jwk:")
}

// refuseInvitee spends the nonce (5.2 rule 2) and builds the refusal.
func refuseInvitee(r *NonceReservation, reason string) *RPCError {
	if err := r.Consume(); err != nil {
		// The consume may have been recorded: never make the nonce valid
		// again; answer -32603 (5.2, store failure).
		return NewRPCError(ErrInternalError, nil)
	}
	return invitationRefusal(reason)
}

// answerPending builds the pending session and challenge of a
// challenge-response create (wmp-invitation 5.4, Core 4.4.3). The nonce is
// only reserved while the answer is out; it settles when
// wmp.session.authenticate completes, fails, or the challenge expires.
func (g *InvitationGate) answerPending(ps *SessionCreateParams, inv *Invitation, r *NonceReservation) (*SessionCreateResult, *RPCError) {
	p := &pendingCreate{
		reservation: r,
		sender:      ps.WMP.Sender,
		challenge:   g.cfg.NewChallenge(),
		expiresAt:   time.Now().Add(g.cfg.ChallengeTTL),
		inv:         inv,
		params:      ps,
	}
	p.sessionID = g.cfg.NewSessionID()
	sess := &Session{
		ID:        p.sessionID,
		Security:  SecurityMode{Mode: "tls"},
		Metadata:  map[string]string{MetadataKeyVersion: Version},
		CreatedAt: time.Now(),
		ExpiresAt: p.expiresAt,
	}
	if err := g.cfg.Sessions.Create(sess); err != nil {
		// The responder's store is unavailable (5.2 rule 3): release.
		r.Release()
		return nil, NewRPCError(ErrInternalError, nil)
	}
	g.mu.Lock()
	g.pending[p.sessionID] = p
	g.mu.Unlock()
	return &SessionCreateResult{
		WMP:       Metadata{Version: Version, SessionID: p.sessionID},
		Challenge: p.challenge,
	}, nil
}

// completePending settles the challenge-response create at
// wmp.session.authenticate (wmp-invitation 5.4): the reservation is held
// until this succeeds, fails, or the challenge expired (Core 4.4.7). The
// activation result is the authenticate's own result (not a second create
// result): for a join it carries the existing session's session_id and the
// MLS Welcome (5.4, 5.3); otherwise the pending session, activated and
// bound to the invitee — the invitee's binding moves to the session the
// result names, and the pending session's pendingness ends.
func (g *InvitationGate) completePending(ctx context.Context, ps *SessionAuthenticateParams, p *pendingCreate) (interface{}, error) {
	if time.Now().After(p.expiresAt) || g.cfg.ChallengeVerify == nil || ps.Auth.Challenge != p.challenge {
		g.endPending(p)
		// An expired or unproven challenge settles by rule 2: the nonce is
		// consumed, and the create never ran anonymously.
		return nil, refuseInvitee(p.reservation, InvitationReasonCredentialInvalid)
	}
	if err := g.cfg.ChallengeVerify.VerifyChallenge(ctx, p.sender, &ps.Auth); err != nil {
		g.endPending(p)
		return nil, refuseInvitee(p.reservation, InvitationReasonCredentialInvalid)
	}
	// The create settled: record the consume durably before the result
	// that activates the session (5.2, store failure) — everything the
	// create does is provisional until the consume is recorded.
	if err := p.reservation.Consume(); err != nil {
		// The consume may have been recorded: never valid again, and the
		// provisional session has not activated (5.2).
		g.endPending(p)
		return nil, NewRPCError(ErrInternalError, nil)
	}
	// The pending record ends; the session it named is what activates.
	g.takePending(p.sessionID, true)
	if p.inv.SessionID != "" {
		// A join completed by authenticate: the pending session ends, the
		// effects are the join's (5.3), the session is the invitation's —
		// the nonce is already spent, so a store failure here answers
		// -32603 without a second settlement.
		_ = g.cfg.Sessions.Delete(p.sessionID)
		result, err := g.applyJoin(ctx, p.params, p.inv, p.reservation)
		if err != nil {
			return nil, err
		}
		return &SessionAuthenticateResult{
			WMP:           result.WMP,
			Authenticated: true,
			Identity:      p.sender,
		}, nil
	}
	// The pending session becomes the session: bound to the invitee that
	// authenticated as its wmp.sender (5.4, Core 8.7.1), its participants
	// and life as the create asked.
	sess, ok := g.cfg.Sessions.Get(p.sessionID)
	if !ok {
		return nil, NewRPCError(ErrInternalError, nil)
	}
	sess.Owner = Principal{Subject: p.sender}.Key()
	if len(p.params.Participants) > 0 {
		sess.Participants = p.params.Participants
	}
	ttl := time.Duration(p.params.TTL) * time.Second
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	if ttl > maxSessionTTL {
		ttl = maxSessionTTL
	}
	sess.ExpiresAt = time.Now().Add(ttl)
	if err := g.cfg.Sessions.Update(sess); err != nil {
		return nil, NewRPCError(ErrInternalError, nil)
	}
	return &SessionAuthenticateResult{
		WMP:           Metadata{Version: Version, SessionID: p.sessionID},
		Authenticated: true,
		Identity:      p.sender,
	}, nil
}

// endPending ends a pending create that did not activate: the pending
// record and the pending session both go (the invitee's binding never
// moved, and the create failed or expired).
func (g *InvitationGate) endPending(p *pendingCreate) {
	g.takePending(p.sessionID, true)
	_ = g.cfg.Sessions.Delete(p.sessionID)
}

// joinCreate runs the join create of wmp-invitation 5.3: the session the
// invitation names, the participant added to it, and — through the
// JoinSession hook — the MLS group add and Welcome.
func (g *InvitationGate) joinCreate(ctx context.Context, ps *SessionCreateParams, inv *Invitation, r *NonceReservation) (interface{}, error) {
	result, err := g.applyJoin(ctx, ps, inv, r)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// applyJoin performs the join's effects (wmp-invitation 5.3): the session
// the invitation names, the participant added to its list, and the
// JoinSession hook's group add. r is the reservation the create holds; a
// refusal that rests on the responder releases it, every other outcome has
// already consumed it (the caller records the consume for the happy path).
func (g *InvitationGate) applyJoin(ctx context.Context, ps *SessionCreateParams, inv *Invitation, r *NonceReservation) (*SessionCreateResult, error) {
	sess, ok := g.cfg.Sessions.Get(inv.SessionID)
	if !ok {
		// The join session is not live (5.2 rule 3): release.
		r.Release()
		return nil, NewRPCError(ErrSessionNotFound, nil)
	}
	var welcome string
	if g.cfg.JoinSession != nil {
		w, err := g.cfg.JoinSession(ctx, sess, ps.WMP.Sender)
		if err != nil {
			// The group add refused: by who it rests on (5.2).
			return nil, g.settle(r, err)
		}
		welcome = w
	}
	// The participant-list change is provisional until the consume is
	// recorded (5.2, store failure): record first, publish second.
	if err := r.Consume(); err != nil {
		// The consume may have been recorded: never valid again; undo what
		// was not published (the participant-list change this gate made
		// itself; a JoinSession hook's group add is the hook's to undo, or
		// to recover forward by a compensating remove, wmp-mls 3.4).
		return nil, NewRPCError(ErrInternalError, nil)
	}
	if !containsString(sess.Participants, ps.WMP.Sender) {
		sess.Participants = append(sess.Participants, ps.WMP.Sender)
		if err := g.cfg.Sessions.Update(sess); err != nil {
			// Published effects cannot be half-made: the nonce is spent
			// and the responder answers its store failure.
			return nil, NewRPCError(ErrInternalError, nil)
		}
	}
	result := &SessionCreateResult{
		WMP: Metadata{Version: Version, SessionID: inv.SessionID},
	}
	if welcome != "" {
		result.Security = SecurityMode{Mode: "mls", MLSGroupInfo: welcome}
	}
	return result, nil
}

// settle ends a reservation by the refusal it answers (wmp-invitation 5.2):
// a refusal that rests on the responder releases the nonce; every other
// outcome consumes it. A consume whose recording the store could not
// confirm turns the answer into -32603.
func (g *InvitationGate) settle(r *NonceReservation, err error) error {
	if err == nil {
		if cerr := r.Consume(); cerr != nil {
			return NewRPCError(ErrInternalError, nil)
		}
		return nil
	}
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || !restsOnResponder(rpcErr.Code) {
		if cerr := r.Consume(); cerr != nil {
			return NewRPCError(ErrInternalError, nil)
		}
		return err
	}
	r.Release()
	return err
}

// restsOnResponder reports whether an error code names a refusal that rests
// on the responder and does not depend on the invitee (wmp-invitation 5.2
// rule 3): the join session or group is not live (-31000, -31001), the
// store or a dependency is unavailable (-32603), or the request is rate
// limited (-31007). Everything else — invalid params (-32602), a failed
// credential or negotiation, a refused join match — rests on the request
// (rule 2), and the unknown default consumes: a refusal that left the nonce
// usable would let a holder of the nonce probe the responder without limit.
func restsOnResponder(code int) bool {
	switch code {
	case ErrSessionNotFound, ErrSessionExpired, ErrInternalError, ErrRateLimited:
		return true
	}
	return false
}

// Sweep settles the pending creates whose challenge expired while no
// authenticate arrived (wmp-invitation 5.4, Core 4.4.7): their nonces are
// consumed (rule 2) and their pending sessions end. The embedder calls it
// periodically, from the same ticker that sweeps its sessions and its
// invitation store.
func (g *InvitationGate) Sweep() {
	g.mu.Lock()
	var expired []*pendingCreate
	for id, p := range g.pending {
		if time.Now().After(p.expiresAt) {
			expired = append(expired, p)
			delete(g.pending, id)
		}
	}
	g.mu.Unlock()
	for _, p := range expired {
		_ = p.reservation.Consume()
		_ = g.cfg.Sessions.Delete(p.sessionID)
	}
}
