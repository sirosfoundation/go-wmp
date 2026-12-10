package relay

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/signature"
)

// PeerEntry is the peer-relay configuration of WMP Core 8.7.3: the
// identifiers a peer relay may forward for without a section 5.4
// signature, in the two entry forms of 8.2.2 (a literal prefix, or a DNS
// domain entry on a label boundary), keyed by the peer's relay_id. A peer
// with no entry is trusted for nothing.
type PeerEntry struct {
	// TrustedFor are the sender identifiers this peer may forward for.
	// A peer relay with no entries is trusted for nothing (8.7.3).
	TrustedFor proof.IdentifierEntries
}

// ForwardingPolicy is what a relay checks on a connection authenticated as
// another relay (WMP Core 8.7.3), for every forwarded request and
// notification:
//
//   - the last relay_chain entry names the authenticated relay as
//     relay_id, and that entry's signature verifies, and the message's
//     earlier entries verify;
//   - the peer relay is configured as trusted to forward for the
//     identifier in wmp.sender — for signed messages too: a signature
//     alone does not make a message safe to accept from a peer, which
//     could replay it under a new id and timestamp;
//   - wmp.sender matches the sender's section 5.4 signature where the
//     message carries one, instead of against the connection.
//
// Nothing here relaxes the rule for participant connections: a message a
// participant forwards still answers 8.7.3's first paragraph (sender =
// the connection's authenticated identity). A message a relay ORIGINATES
// itself has no previous hop and no chain entry and is authenticated by
// the normal binding.
type ForwardingPolicy struct {
	// Peers are the peer relays this relay receives from, keyed by the
	// peer's relay_id (8.7.3's peer-relay entries).
	Peers map[string]PeerEntry
}

// AcceptForwarded decides a forwarded request or notification that arrived
// on a connection authenticated as relay peerID (WMP Core 8.7.3). params
// is the whole message params (the chain rides in its wmp object, and the
// content hash covers params minus wmp). verifyChain verifies a relay
// entry's signature over its payload; verifySender, when the message
// carries a wmp.signature, verifies that section 5.4 signature over the
// content object (params minus wmp, 5.4's extraction — the callback
// receives it) and reports the sender identity it establishes.
//
// A refusal is the -31002 the spec names: the message is not accepted, not
// queued, not forwarded.
func (p *ForwardingPolicy) AcceptForwarded(params []byte, peerID string, verifyChain func(sig string, payload []byte) error, verifySender func(sig string, content []byte) (sender string, err error)) error {
	var parsed struct {
		WMP wmp.Metadata `json:"wmp"`
	}
	if err := json.Unmarshal(params, &parsed); err != nil {
		return wmp.NewRPCError(wmp.ErrInvalidParams, nil)
	}
	content, err := signature.ContentObject(params)
	if err != nil {
		return wmp.NewRPCError(wmp.ErrInvalidParams, nil)
	}
	chain := parsed.WMP.RelayChain
	if len(chain) == 0 {
		// A forwarded message carries the chain of the hops it took
		// (5.7): one without it is not a forwarded message this policy
		// can accept on a relay connection.
		return wmp.NewRPCError(wmp.ErrNotAuthorized, nil)
	}
	last := chain[len(chain)-1]
	if last.RelayID != peerID {
		// The last entry must name the authenticated relay (8.7.3).
		return wmp.NewRPCError(wmp.ErrNotAuthorized, nil)
	}
	if err := VerifyChain(chain, params, verifyChain); err != nil {
		return wmp.NewRPCError(wmp.ErrNotAuthorized, nil)
	}

	// The peer's configured authority (8.7.3): trusted for the sender's
	// identifier — also for signed messages, which a peer could replay.
	peer, ok := p.Peers[peerID]
	sender := parsed.WMP.Sender
	if ok && peer.TrustedFor.VouchesFor(sender) {
		// Trusted for this sender without a signature; a section 5.4
		// signature, where present, must still match wmp.sender.
		if parsed.WMP.Signature != "" && verifySender != nil {
			established, err := verifySender(parsed.WMP.Signature, content)
			if err != nil || established != sender {
				return wmp.NewRPCError(wmp.ErrNotAuthorized, nil)
			}
		}
		return nil
	}
	// Not covered by the peer's entries: the sender's own section 5.4
	// signature can stand in (8.7.3) — a message whose sender is not
	// covered by the peer's entries, and that has no signature, is
	// refused.
	if parsed.WMP.Signature != "" && verifySender != nil {
		established, err := verifySender(parsed.WMP.Signature, content)
		if err == nil && established == sender {
			return nil
		}
	}
	return wmp.NewRPCError(wmp.ErrNotAuthorized, nil)
}

// Requests is the outstanding-request registry of one relay-to-relay
// connection (WMP Core 8.7.3): a JSON-RPC response is accepted on the
// strength of the authenticated connection plus an outstanding request
// with that id, and a relay MUST NOT have two outstanding requests with
// the same id on one connection to the same peer — it holds the second
// until the first is answered, or opens another connection. A relay does
// not rewrite the id of a request it forwards: acknowledgments
// (message_ids) and evidence (original_message_id) refer to it.
type Requests struct {
	mu      sync.Mutex
	pending map[string]bool
	held    map[string]int // id -> how many are held behind an outstanding one
}

// NewRequests builds the registry of one relay-to-relay connection.
func NewRequests() *Requests {
	return &Requests{pending: map[string]bool{}, held: map[string]int{}}
}

// Track registers an outgoing request id on the connection. ok is false
// when the id is already outstanding: the caller holds the request until
// the first is answered (8.7.3), and Take must not be called for it.
func (r *Requests) Track(id string) (ok bool) {
	if id == "" {
		// A notification: nothing to track, nothing to hold.
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending[id] {
		r.held[id]++
		return false
	}
	r.pending[id] = true
	return true
}

// Take resolves the outstanding request of a response's id, reporting
// whether one was outstanding: a response with no outstanding request is
// not accepted (8.7.3). A held request of the same id, if any, goes next.
func (r *Requests) Take(id string) (outstanding bool) {
	if id == "" {
		return false // a response always names its request
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pending[id] {
		return false
	}
	if r.held[id] > 0 {
		// The held one becomes the outstanding one; the caller re-sends
		// it now (8.7.3: held until the first was answered).
		r.held[id]--
		return true
	}
	delete(r.pending, id)
	return true
}

// WMPMessageKind classifies a WMP-over-AS4 payload (wmp-edelivery 7.4):
// the AS4 payload is ONE COMPLETE JSON-RPC message, exactly as the sending
// relay would send it over WMP, with the media type application/wmp+json.
// A payload that is anything else — params alone, a batch, a fragment —
// is refused.
type WMPMessageKind int

const (
	// WMPMessageRequest is a request or notification (it has a method).
	WMPMessageRequest WMPMessageKind = iota
	// WMPMessageResponse is a result or error (it has neither method nor
	// params): sent back as its own payload, correlated by the JSON-RPC
	// id of the request and, at the AS4 level, by RefToMessageId.
	WMPMessageResponse
	// WMPMessageRefused is not one complete JSON-RPC message.
	WMPMessageRefused
)

// ParseWMPOverAS4 validates one AS4 payload (wmp-edelivery 7.4): the
// payload must be one complete JSON-RPC message. A request or
// notification keeps its method, so wmp.mls.group.* handshakes travel the
// same way; a response carries no relay_chain entry — only messages whose
// params hold a wmp object do; its provenance is the AS4 hop.
//
// The receiving relay maps the authenticated AS4 sender (the party that
// signed the AS4 message) to a WMP relay_id in its peer-relay
// configuration and applies the checks of wmp-core 8.7.3 (the
// ForwardingPolicy here); an AS4 sender with no entry is trusted for
// nothing. Both relays append their relay_chain entries on intake (5.7):
// the receiving relay appends when it accepts the AS4 message, with
// `relay` its own WMP endpoint, not its AS4 endpoint.
func ParseWMPOverAS4(payload []byte) (WMPMessageKind, string, error) {
	var msg struct {
		Method string          `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(payload, &msg); err != nil {
		return WMPMessageRefused, "", fmt.Errorf("as4: payload is not one JSON-RPC message: %w", err)
	}
	// A batch decodes as an array into... only via a raw check: an array
	// payload is a batch (7.4 refuses it).
	if len(payload) > 0 && payload[0] == '[' {
		return WMPMessageRefused, "", fmt.Errorf("as4: a batch is not one message")
	}
	if msg.Method != "" {
		if len(msg.Params) == 0 {
			return WMPMessageRefused, "", fmt.Errorf("as4: a request without params is not one complete message")
		}
		var params struct {
			WMP *json.RawMessage `json:"wmp"`
		}
		if json.Unmarshal(msg.Params, &params) != nil || params.WMP == nil {
			return WMPMessageRefused, "", fmt.Errorf("as4: a request's params hold no wmp object")
		}
		return WMPMessageRequest, msg.Method, nil
	}
	if len(msg.Result) > 0 || len(msg.Error) > 0 {
		if len(msg.ID) == 0 {
			return WMPMessageRefused, "", fmt.Errorf("as4: a response carries the id of its request")
		}
		return WMPMessageResponse, "", nil
	}
	return WMPMessageRefused, "", fmt.Errorf("as4: neither a request nor a response")
}
