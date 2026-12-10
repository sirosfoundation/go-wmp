// Package relay implements the WMP relay profile — a rendezvous point
// for wallet-to-wallet messaging per wmp-transport.md §6.2–6.5.
//
// A relay:
//   - Accepts registrations from wallets via wmp.relay.register — gated by
//     Config.AuthorizeRegistration, because §6.5 routes a participant's
//     messages to the connection that registered it
//   - Routes incoming session/message traffic to registered wallets
//   - Queues messages when a registered wallet is offline
//
// Registration, queued messages and registrations that expire are retained
// until PurgeExpired runs; an embedding relay calls it periodically (nothing
// in this package does), so expired state cannot accumulate without bound.
//
// Usage:
//
//	r := relay.New(relay.Config{
//	    MaxQueueSize: 1000,
//	    MessageTTL:   24 * time.Hour,
//	    AuthorizeRegistration: authorize, // required: see Config
//	})
//	peer.RegisterMethodHandler(wmp.MethodRelayRegister, r)
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// Errors returned by relay operations.
var (
	ErrParticipantNotRegistered = errors.New("participant not registered with relay")
	ErrQueueFull                = errors.New("message queue is full")
)

// Config configures the relay.
type Config struct {
	// MaxQueueSize is the maximum number of messages queued per participant.
	// Default: 1000.
	MaxQueueSize int

	// MessageTTL is how long queued messages are retained before expiry.
	// Default: 24 hours.
	MessageTTL time.Duration

	// RegistrationTTL is how long a registration is valid.
	// Default: 1 hour. Wallets should re-register before expiry.
	RegistrationTTL time.Duration

	// OnForward is called when a message is forwarded to a registered peer.
	// If nil, messages are queued but not actively forwarded.
	OnForward func(participant string, msg []byte) error

	// AuthorizeRegistration decides whether the principal authenticated on
	// the request may register the participant that params.WMP.Sender names.
	// Required: registration is refused with -31002 when it is nil, so a
	// relay never takes a participant's word for its identity.
	//
	// wmp-transport §6.5 registers a participant with an auth object — its
	// example is a signed_challenge the participant signs — and then routes
	// that identifier's incoming messages to the registering connection:
	// authorizing a registration is authorizing the routing. Verify the
	// params' auth object here (the signature of a signed_challenge, against
	// the sender's key), or apply the deployment's own policy, for example
	// that the sender is the principal's own identifier:
	//
	//	AuthorizeRegistration: func(_ context.Context, p wmp.Principal, params *wmp.RelayRegisterParams) error {
	//		if params.WMP.Sender != p.Subject {
	//			return fmt.Errorf("%q is not %q's identifier", params.WMP.Sender, p.Subject)
	//		}
	//		return nil
	//	}
	AuthorizeRegistration func(ctx context.Context, principal wmp.Principal, params *wmp.RelayRegisterParams) error
}

func (c *Config) defaults() {
	if c.MaxQueueSize <= 0 {
		c.MaxQueueSize = 1000
	}
	if c.MessageTTL <= 0 {
		c.MessageTTL = 24 * time.Hour
	}
	if c.RegistrationTTL <= 0 {
		c.RegistrationTTL = 1 * time.Hour
	}
}

// The acknowledgment statuses of a queued message (WMP Core 5.3.1): an
// entry acknowledged received, read or processed is never redelivered and
// is freed (its id and status stay until its expiry, so a repeated deliver
// with the same id is one delivery); one acknowledged failed or rejected
// stays queued until it is retried or expires.
const (
	AckReceived  = "received"
	AckRead      = "read"
	AckProcessed = "processed"
	AckFailed    = "failed"
	AckRejected  = "rejected"
)

// freesEntry reports whether an acknowledgment status ends the entry's
// redelivery (WMP Core 5.3.1): received, read and processed do; failed and
// rejected leave it queued for a retry.
func freesEntry(status string) bool {
	switch status {
	case AckReceived, AckRead, AckProcessed:
		return true
	}
	return false
}

// QueuedMessage is one message waiting for delivery, with the identity and
// acknowledgment state of its queue entry (WMP Core 5.3.1).
type QueuedMessage struct {
	// ID is the message id of the deliver that queued it — the id an
	// acknowledgment names, and the id a repeated deliver keeps to one
	// delivery.
	ID string
	// Data is the delivered message. An acknowledgment that frees the entry
	// drops it; the entry keeps its id and status until expiry either way.
	Data []byte
	// Status is the last acknowledgment recorded for the entry: "" while
	// none arrived, then the status the recipient acknowledged.
	Status    string
	QueuedAt  time.Time
	ExpiresAt time.Time
}

// ErrUnknownMessage is Ack's answer for an id the participant's queue holds
// no entry or marker for.
var ErrUnknownMessage = errors.New("no such queued message")

// Registration tracks a registered participant.
type Registration struct {
	Participant  string
	RegisteredAt time.Time
	ExpiresAt    time.Time
}

// Relay implements the WMP relay profile.
type Relay struct {
	config Config

	mu            sync.RWMutex
	registrations map[string]*Registration    // participant → registration
	queues        map[string][]*QueuedMessage // participant → message queue
}

// New creates a new relay with the given configuration.
func New(config Config) *Relay {
	config.defaults()
	return &Relay{
		config:        config,
		registrations: make(map[string]*Registration),
		queues:        make(map[string][]*QueuedMessage),
	}
}

// Methods returns the methods this handler supports.
func (r *Relay) Methods() []string {
	return []string{wmp.MethodRelayRegister}
}

// HandleMethod dispatches wmp.relay.register requests. The request must
// carry an authenticated principal (an unauthenticated context registers
// nothing) and Config.AuthorizeRegistration must admit the registration;
// both are answered with -31002, as must every refusal of a registration
// the sender cannot prove it owns.
func (r *Relay) HandleMethod(ctx context.Context, method string, params json.RawMessage) (interface{}, error) {
	if method != wmp.MethodRelayRegister {
		return nil, wmp.NewRPCError(wmp.ErrMethodNotFound, json.RawMessage(`"unknown relay method"`))
	}

	var p wmp.RelayRegisterParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, wmp.NewRPCError(wmp.ErrInvalidParams, nil)
	}

	if p.WMP.Sender == "" {
		return nil, wmp.NewRPCError(wmp.ErrInvalidParams, json.RawMessage(`"sender required"`))
	}

	principal, ok := wmp.PrincipalFromContext(ctx)
	if !ok {
		return nil, wmp.NewRPCError(wmp.ErrNotAuthorized, json.RawMessage(`"relay registration needs an authenticated principal"`))
	}
	if r.config.AuthorizeRegistration == nil {
		return nil, wmp.NewRPCError(wmp.ErrNotAuthorized, json.RawMessage(`"relay registration needs an AuthorizeRegistration policy"`))
	}
	if err := r.config.AuthorizeRegistration(ctx, principal, &p); err != nil {
		return nil, wmp.NewRPCError(wmp.ErrNotAuthorized, map[string]string{"reason": err.Error()})
	}

	now := time.Now()
	reg := &Registration{
		Participant:  p.WMP.Sender,
		RegisteredAt: now,
		ExpiresAt:    now.Add(r.config.RegistrationTTL),
	}

	r.mu.Lock()
	r.registrations[p.WMP.Sender] = reg
	r.mu.Unlock()

	return &wmp.RelayRegisterResult{
		WMP:        wmp.Metadata{Version: wmp.Version},
		Registered: true,
		TTL:        int(r.config.RegistrationTTL.Seconds()),
	}, nil
}

// IsRegistered checks if a participant is currently registered.
func (r *Relay) IsRegistered(participant string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	reg, ok := r.registrations[participant]
	return ok && time.Now().Before(reg.ExpiresAt)
}

// Enqueue adds a message to a participant's offline queue, under the
// message id of the deliver that carried it. A repeated deliver with the
// same id has the effect of one delivery (WMP Core 5.3.1): an id the
// queue still holds — an entry, or the marker of an acknowledged one not
// yet past its expiry — is not enqueued again. Returns ErrQueueFull if
// the queue is at capacity.
func (r *Relay) Enqueue(participant, id string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	queue := r.queues[participant]

	// Drop what expired first: entries and acknowledged markers alike.
	now := time.Now()
	filtered := queue[:0]
	for _, m := range queue {
		if now.Before(m.ExpiresAt) {
			filtered = append(filtered, m)
		}
	}
	r.queues[participant] = filtered
	queue = filtered

	for _, m := range queue {
		if m.ID == id {
			// One delivery, however many times the sender repeats the
			// deliver (WMP Core 5.3.1).
			return nil
		}
	}
	if len(queue) >= r.config.MaxQueueSize {
		return ErrQueueFull
	}

	msg := &QueuedMessage{
		ID:        id,
		Data:      append([]byte(nil), data...), // defensive copy
		QueuedAt:  now,
		ExpiresAt: now.Add(r.config.MessageTTL),
	}
	r.queues[participant] = append(queue, msg)
	return nil
}

// Ack records the recipient's acknowledgment of a queued message (WMP
// Core 5.3.1) and settles the entry by its status:
//
//   - received, read or processed: the entry is never redelivered. Its
//     payload is freed at once; the id and the status stay as a marker
//     until the entry's expiry, so a repeated deliver with the same id
//     still has the effect of one delivery.
//   - failed or rejected: the entry stays queued, its status recorded,
//     until it is retried (Drain hands it out again) or expires.
//
// The transport's event replay is a different mechanism (wmp-transport
// 4.3.3): a replayed event is a retained copy of what the server already
// sent, deduped by event id — Ack touches no replay state.
//
// Ack answers ErrUnknownMessage when the participant's queue holds no entry
// or marker for the id.
func (r *Relay) Ack(participant, messageID, status string) error {
	switch status {
	case AckReceived, AckRead, AckProcessed, AckFailed, AckRejected:
	default:
		return fmt.Errorf("relay: unknown acknowledgment status %q", status)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	queue := r.queues[participant]
	for _, m := range queue {
		if m.ID != messageID {
			continue
		}
		m.Status = status
		if freesEntry(status) {
			// Free the payload; the marker keeps the id and status so the
			// repeated deliver stays one delivery (WMP Core 5.3.1).
			m.Data = nil
		}
		return nil
	}
	return ErrUnknownMessage
}

// Drain hands out the participant's queued messages for delivery: every
// entry not yet freed by a received/read/processed acknowledgment and not
// expired — a failed or rejected one among them, for its retry. The
// entries stay queued: the queue is the store of what may be redelivered
// until the recipient acknowledges it or it expires (WMP Core 5.3.1); the
// acknowledgment, not the draining, frees an entry.
func (r *Relay) Drain(participant string) []*QueuedMessage {
	r.mu.Lock()
	defer r.mu.Unlock()

	queue := r.queues[participant]
	if len(queue) == 0 {
		return nil
	}

	now := time.Now()
	result := make([]*QueuedMessage, 0, len(queue))
	for _, m := range queue {
		if now.Before(m.ExpiresAt) && !freesEntry(m.Status) {
			result = append(result, m)
		}
	}
	return result
}

// QueueLength returns the number of queued messages for a participant.
func (r *Relay) QueueLength(participant string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.queues[participant])
}

// Unregister removes a participant's registration.
func (r *Relay) Unregister(participant string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.registrations, participant)
}

// PurgeExpired removes expired registrations and expired queued messages.
// Nothing in this package calls it: an embedding relay runs it periodically
// (or calls it from its own sweep), so expired registrations and the queues
// of participants that never come back are not retained forever.
func (r *Relay) PurgeExpired() {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()

	// Purge expired registrations
	for id, reg := range r.registrations {
		if now.After(reg.ExpiresAt) {
			delete(r.registrations, id)
		}
	}

	// Purge expired messages
	for id, queue := range r.queues {
		filtered := queue[:0]
		for _, m := range queue {
			if now.Before(m.ExpiresAt) {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) == 0 {
			delete(r.queues, id)
		} else {
			r.queues[id] = filtered
		}
	}
}
