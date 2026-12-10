package wmp

import (
	"context"
	"encoding/json"
)

// sessionExempt are the requests that are not session-scoped, or that
// select their session or sessions by a method parameter (WMP Core 3.2,
// wmp-transport 4.5): a session-scoped request other than these names its
// session by the binding's carrier — this metadata member, and on HTTPS
// also the Wmp-Session-Id header or the session_id query parameter.
var sessionExempt = map[string]bool{
	MethodSessionCreate: true, // names no session: the server assigns it
	MethodSessionResume: true, // params.session_id (Core 4.5.1)
	// The MLS fetch selects its sessions by params.sessions
	// (wmp-mls.md 5.4).
	"wmp.message.fetch": true,
	// wmp.relay.register is sessionless (wmp-transport 6.5).
	MethodRelayRegister: true,
}

// coreSessionScoped are the core methods the Peer dispatches itself: each
// one is session-scoped unless it is sessionExempt. A method the Peer does
// not know (core or profile) is not refused here — it is answered as
// unknown (-32601) by the dispatch, and the no-session rule presumes a
// session-scoped method that exists.
var coreSessionScoped = map[string]bool{
	MethodSessionClose:           true,
	MethodSessionAuthenticate:    true,
	MethodMessageDeliver:         true,
	MethodMessageAck:             true,
	MethodMessageStatus:          true,
	MethodMessagePoll:            true,
	MethodCapabilityUpdate:       true,
	MethodCapabilityList:         true,
	MethodFlowStart:              true,
	MethodFlowProgress:           true,
	MethodFlowAction:             true,
	MethodFlowComplete:           true,
	MethodFlowError:              true,
	MethodFlowCancel:             true,
	MethodResolve:                true,
	MethodCredentialNotification: true,
}

// requireSession enforces the no-session rule on every binding (WMP Core
// 3.2, spec #80): a session-scoped request that names no session in its wmp
// metadata is refused with -32602 and is not run — the responder does not
// choose a session for it, not even when the principal owns exactly one.
func (p *Peer) requireSession(method string, params json.RawMessage) error {
	if sessionExempt[method] {
		return nil
	}
	var m struct {
		WMP struct {
			SessionID string `json:"session_id"`
		} `json:"wmp"`
	}
	if json.Unmarshal(params, &m) == nil && m.WMP.SessionID != "" {
		return nil
	}
	if !coreSessionScoped[method] {
		if _, known := p.registry.lookupMethod(method); !known {
			// Not a method this responder has: nothing session-scoped to
			// refuse the request for, and the dispatch answers -32601.
			return nil
		}
	}
	return NewRPCError(ErrInvalidParams, map[string]string{"reason": "session id required"})
}

// WithPrincipalIdentifier sets how an authenticated Principal names itself
// as a WMP participant identifier (WMP Core 7.4) — the identifier
// wmp.sender MUST carry on a message it sends (Core 5.1, 8.7.1). The
// default is the principal's Subject; an embedding whose transport
// authenticates by an internal subject shape supplies the mapping to the
// identifier its principals present.
func WithPrincipalIdentifier(id func(Principal) string) PeerOption {
	return func(p *Peer) { p.principalIdentifier = id }
}

// participantIdentifier is the participant identifier the principal
// presents (Core 7.4): its Subject by default,
// WithPrincipalIdentifier's mapping when one is set.
func (p *Peer) participantIdentifier(principal Principal) string {
	if p.principalIdentifier != nil {
		return p.principalIdentifier(principal)
	}
	return principal.Subject
}

// checkDeliver enforces Core 5.1's sender and recipients rules (spec #74)
// on an inbound wmp.message.deliver:
//
//   - wmp.sender, when the deliver carries one (Core 3.2 makes it
//     OPTIONAL), MUST equal the participant identifier of the
//     authenticated principal the session is bound to (Section 8.7.1). A
//     deliver whose sender differs is refused with -31002 and is neither
//     stored nor forwarded.
//   - to holds participant identifiers, never session identifiers, and
//     each MUST name a participant of the session. One that does not is
//     refused with -31008, and no recipient receives the message.
//
// The checks need the session record and the authenticated principal; a
// peer without a session store, or a deliver that arrives unauthenticated,
// exposes neither, and the transport's own authentication posture (Core
// 4.4) is what refuses those.
func (p *Peer) checkDeliver(ctx context.Context, ps *MessageDeliverParams) error {
	sess := SessionFromContext(ctx)
	principal, authenticated := PrincipalFromContext(ctx)
	if sess == nil || !authenticated {
		return nil
	}
	if ps.WMP.Sender != "" && ps.WMP.Sender != p.participantIdentifier(principal) {
		return NewRPCError(ErrNotAuthorized, nil)
	}
	for _, to := range ps.To {
		if !containsString(sess.Participants, to) {
			return NewRPCError(ErrParticipantNotFound, nil)
		}
	}
	return nil
}
