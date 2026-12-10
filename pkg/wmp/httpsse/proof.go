package httpsse

import (
	"crypto/subtle"
	"errors"
	"net/http"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
)

// ProofConfig makes a secured handler require the per-request proof of WMP
// Core section 4.4.8. A request that names a session needs a proof whose
// "sid" is that session. A wmp.session.create is authenticated by a proof
// without a "sid", or, when it carries no proof, by Authenticate.
//
// Both wire forms of section 4.4.8 and RFC 9449 are accepted: the proof
// alone in Authorization (the WMP form), or the proof in the DPoP header
// with the access token in Authorization (the RFC 9449 form) — in which case
// the proof's "ath" must be the hash of the presented token (RFC 9449
// section 4.3 step 12) and the token is the Principal callback's to
// validate.
type ProofConfig struct {
	// Verifier checks the proofs. Required.
	Verifier *proof.Verifier

	// Principal maps a verified proof to the Principal it authenticates,
	// from the leaf certificate's SAN or the key id. It decides who may
	// create a session with a proof: go-wmp has verified the proof, not
	// that its identity is welcome. A request in the RFC 9449 form also
	// carries an access token (p.AccessToken, its hash already checked
	// against the proof's "ath" per RFC 9449 section 4.3 step 12); the
	// callback validates that token itself, and that it is bound to the
	// proof's key (the same step's second bullet) — a Bearer token is not
	// accepted (RFC 9449 section 7.2). The session lookup
	// then admits the request only on a session that Principal created,
	// which is the identity match of the verification's last step: a proof
	// of another identity is answered as an unknown session (-31000, or 404
	// on the event stream), as the transport requires for a session the
	// caller does not own. An error, or a Principal with no Subject, is
	// answered with 401. Required.
	Principal func(p *proof.Proof) (wmp.Principal, error)

	// URL returns the URL the client sent r to. Set it behind a proxy that
	// rewrites the scheme, host or path. Default: proof.RequestURL.
	URL func(r *http.Request) string
}

type proofKey struct{}

// proofState is what serveSecured learned about the proof of a request.
type proofState struct {
	presented bool
	// unavailable says the proof could not be checked: the jti replay
	// cache could not be consulted (WMP Core 4.4.8). The request is
	// answered 503, never 401 — the proof is not wrong, the receiver
	// cannot check it, and it is not accepted unchecked.
	unavailable bool
	sessionID   string // the verified "sid"; empty when the proof has none
}

// authenticate verifies the proof of r, if it carries one. ok is false when
// there is none (state.presented false) or it does not pass (true).
func (c *ProofConfig) authenticate(r *http.Request) (wmp.Principal, proofState, bool) {
	if _, _, presented := proof.FromRequest(r); !presented {
		return wmp.Principal{}, proofState{}, false
	}
	state := proofState{presented: true}
	if c.Verifier == nil || c.Principal == nil {
		return wmp.Principal{}, state, false
	}
	url := ""
	if c.URL != nil {
		url = c.URL(r)
	}
	verified, err := c.Verifier.VerifyRequest(r, url, "")
	if err != nil {
		if errors.Is(err, proof.ErrCacheUnavailable) {
			// The jti replay cache could not be consulted (WMP Core
			// 4.4.8): answered 503, the proof not accepted unchecked.
			state.unavailable = true
		}
		return wmp.Principal{}, state, false
	}
	p, err := c.Principal(verified)
	if err != nil || p.Key() == "" {
		return wmp.Principal{}, state, false
	}
	state.sessionID = verified.SessionID
	return p, state, true
}

// proofBinds reports whether the request may act on session id: a handler
// that requires proofs admits a request naming a session only with a
// verified proof whose "sid" is that session. A request that names none
// (wmp.session.create) is admitted with a proof that has no "sid", or
// without a proof as authenticated by Authenticate. A request
// that did not come through ServeHTTP (ServeAuthenticated, WithPrincipal)
// was authenticated by the embedder and is not checked here.
func proofBinds(r *http.Request, id string) bool {
	state, required := r.Context().Value(proofKey{}).(proofState)
	if !required {
		return true
	}
	if id == "" {
		return state.sessionID == ""
	}
	return state.presented && subtle.ConstantTimeCompare([]byte(state.sessionID), []byte(id)) == 1
}
