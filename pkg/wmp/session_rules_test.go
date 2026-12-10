package wmp

import (
	"context"
	"encoding/json"
	"testing"
)

// The recipients rule of Core 5.1 (spec #74): `to` holds participant
// identifiers, never session identifiers, and each MUST name a participant
// of the session — one that does not is refused with -31008 and no
// recipient receives the message. A peer that cannot see the session, or a
// deliver that arrives unauthenticated, is not checked here (Core 4.4 is
// the transport's posture).
func TestCheckDeliverRecipients(t *testing.T) {
	store := NewMemorySessionStore()
	if err := store.Create(&Session{
		ID:           "ses-1",
		Participants: []string{"x509:san:dns:alice.example.com", "x509:san:dns:bob.example.com"},
		Capabilities: Capabilities{"messaging": json.RawMessage(`{"max_size":1024}`)},
	}); err != nil {
		t.Fatal(err)
	}
	svc := NewSessionService(SessionServiceConfig{Store: store})
	peer := NewPeer(nil, NewSessionHandler(svc), WithSessionStore(store))
	ctx := ContextWithPrincipal(context.Background(), Principal{Subject: "x509:san:dns:alice.example.com"})

	deliver := func(to ...string) *Message {
		req, err := NewRequest("d-1", MethodMessageDeliver, MessageDeliverParams{
			WMP:  Metadata{Version: Version, SessionID: "ses-1", Sender: "x509:san:dns:alice.example.com"},
			To:   to,
			Body: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(req)
		resp, err := peer.HandleRequestSync(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		var msg Message
		if err := json.Unmarshal(resp, &msg); err != nil {
			t.Fatal(err)
		}
		return &msg
	}

	if m := deliver("x509:san:dns:bob.example.com"); m.Error != nil {
		t.Fatalf("a deliver to a participant: %v", m.Error)
	}
	// A recipient that is not a participant — a session identifier, or an
	// unknown one — refuses the whole message: no recipient receives it.
	if m := deliver("x509:san:dns:bob.example.com", "ses-other"); m.Error == nil || m.Error.Code != ErrParticipantNotFound {
		t.Fatalf("a deliver to a non-participant: %+v, want -31008", m.Error)
	}
	if m := deliver("did:key:z6MkNobody"); m.Error == nil || m.Error.Code != ErrParticipantNotFound {
		t.Fatalf("a deliver to an unknown identifier: %+v, want -31008", m.Error)
	}
}

// WithPrincipalIdentifier maps an authenticated principal to the
// participant identifier it presents (Core 7.4): the deliver's sender is
// checked against it, so an embedding whose Subject is internal still
// enforces Core 5.1's sender rule.
func TestCheckDeliverPrincipalIdentifier(t *testing.T) {
	store := NewMemorySessionStore()
	if err := store.Create(&Session{
		ID:           "ses-1",
		Participants: []string{"did:key:z6MkAlice", "x509:san:dns:bob.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	peer := NewPeer(nil, &msgCounter{}, WithSessionStore(store),
		WithPrincipalIdentifier(func(p Principal) string {
			return "did:key:z6Mk" + p.Subject // the deployment's own mapping
		}))
	ctx := ContextWithPrincipal(context.Background(), Principal{Subject: "Alice"})

	req, err := NewRequest("d-1", MethodMessageDeliver, MessageDeliverParams{
		WMP:  Metadata{Version: Version, SessionID: "ses-1", Sender: "did:key:z6MkAlice"},
		To:   []string{"x509:san:dns:bob.example.com"},
		Body: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(req)
	if _, err := peer.HandleRequestSync(ctx, raw); err != nil {
		t.Fatal(err)
	}

	// A sender that is not the principal's identifier is refused, though
	// the Subject alone matches nothing.
	req, _ = NewRequest("d-2", MethodMessageDeliver, MessageDeliverParams{
		WMP:  Metadata{Version: Version, SessionID: "ses-1", Sender: "did:key:z6MkMallory"},
		To:   []string{"x509:san:dns:bob.example.com"},
		Body: json.RawMessage(`{}`),
	})
	raw, _ = json.Marshal(req)
	resp, err := peer.HandleRequestSync(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	var msg Message
	_ = json.Unmarshal(resp, &msg)
	if msg.Error == nil || msg.Error.Code != ErrNotAuthorized {
		t.Fatalf("a forged sender: %+v, want -31002", msg.Error)
	}
}
