package wmp

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
)

type msgCounter struct {
	BaseHandler
	mu                   sync.Mutex
	deliver, ack, status int
}

func (h *msgCounter) MessageDeliver(context.Context, *MessageDeliverParams) {
	h.mu.Lock()
	h.deliver++
	h.mu.Unlock()
}
func (h *msgCounter) MessageAck(context.Context, *MessageAckParams) {
	h.mu.Lock()
	h.ack++
	h.mu.Unlock()
}
func (h *msgCounter) MessageStatus(context.Context, *MessageStatusParams) {
	h.mu.Lock()
	h.status++
	h.mu.Unlock()
}

type obsRec struct {
	mu   sync.Mutex
	seen []string
}

func (o *obsRec) ObserveInboundMessage(_ context.Context, method string, refused bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if refused {
		method += ":refused"
	}
	o.seen = append(o.seen, method)
}

func sendMsg(t *testing.T, p *Peer, id, method string, params any) *Message {
	t.Helper()
	raw, err := p.HandleRequestSync(context.Background(), mustMakeRequest(t, id, method, params))
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		return nil
	}
	var m Message
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

var msgMeta = Metadata{Version: Version, SessionID: "s"}

// orchStore builds a store holding one session with the given negotiated
// capabilities, for the deliver-refusal split (WMP Core 5.1, spec #29).
func orchStore(t *testing.T, id string, caps Capabilities) SessionStore {
	t.Helper()
	store := NewMemorySessionStore()
	if err := store.Create(&Session{ID: id, Capabilities: caps, Security: SecurityMode{Mode: "tls"}}); err != nil {
		t.Fatal(err)
	}
	return store
}

// The refusal of a deliver Request follows the session's negotiated
// capabilities: -31005 without messaging, -31008 with it (Core 5.1).
func TestOrchestratorDeliverRefusalSplit(t *testing.T) {
	cases := []struct {
		name  string
		caps  Capabilities
		code  int
		data  string
		store bool
	}{
		{"negotiated messaging", Capabilities{"messaging": json.RawMessage(`{"max_size":1024}`)}, ErrParticipantNotFound, "", true},
		{"no messaging, flows and sign", Capabilities{"flows": json.RawMessage(`{}`), "sign": json.RawMessage(`{}`)}, ErrCapabilityNotSupported, `{"unsupported":"messaging"}`, true},
		{"no session record at all", nil, ErrCapabilityNotSupported, `{"unsupported":"messaging"}`, true},
		{"no session store", nil, ErrCapabilityNotSupported, `{"unsupported":"messaging"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := []PeerOption{WithOrchestratorMessages(OrchestratorMessageOptions{})}
			if tc.store {
				opts = append(opts, WithSessionStore(orchStore(t, "s", tc.caps)))
			}
			p := NewPeer(nil, &msgCounter{}, opts...)
			m := sendMsg(t, p, "1", MethodMessageDeliver, MessageDeliverParams{WMP: msgMeta})
			if m == nil || m.Error == nil || m.Error.Code != tc.code {
				t.Fatalf("got %+v, want code %d", m, tc.code)
			}
			var data string
			if m.Error != nil && len(m.Error.Data) > 0 {
				data = string(m.Error.Data)
			}
			if data != tc.data {
				t.Fatalf("data = %s, want %s", data, tc.data)
			}
		})
	}
}

func TestOrchestratorMessages(t *testing.T) {
	h := &msgCounter{}
	obs := &obsRec{}
	p := NewPeer(nil, h, WithOrchestratorMessages(OrchestratorMessageOptions{Observer: obs}))

	m := sendMsg(t, p, "1", MethodMessageDeliver, MessageDeliverParams{WMP: msgMeta})
	if m == nil || m.Error == nil || m.Error.Code != ErrCapabilityNotSupported {
		t.Fatalf("deliver request: got %+v, want -31005", m)
	}
	if got := sendMsg(t, p, "", MethodMessageDeliver, MessageDeliverParams{WMP: msgMeta}); got != nil {
		t.Fatalf("deliver notification must get no response, got %+v", got)
	}
	if m := sendMsg(t, p, "2", MethodMessageAck, MessageAckParams{WMP: msgMeta}); m.Error != nil {
		t.Fatalf("ack: %+v", m.Error)
	}
	if m := sendMsg(t, p, "3", MethodMessageStatus, MessageStatusParams{WMP: msgMeta}); m.Error != nil {
		t.Fatalf("status: %+v", m.Error)
	}
	if h.deliver+h.ack+h.status != 0 {
		t.Fatalf("handler must not be called: %d/%d/%d", h.deliver, h.ack, h.status)
	}
	want := []string{"wmp.message.deliver:refused", "wmp.message.deliver", "wmp.message.ack", "wmp.message.status"}
	if len(obs.seen) != len(want) {
		t.Fatalf("observed %v, want %v", obs.seen, want)
	}
	for i := range want {
		if obs.seen[i] != want[i] {
			t.Fatalf("observed %v, want %v", obs.seen, want)
		}
	}
}

func TestOrchestratorMessages_NoObserver(t *testing.T) {
	p := NewPeer(nil, &msgCounter{}, WithOrchestratorMessages(OrchestratorMessageOptions{}))
	if m := sendMsg(t, p, "1", MethodMessageDeliver, MessageDeliverParams{WMP: msgMeta}); m.Error == nil || m.Error.Code != ErrCapabilityNotSupported {
		t.Fatalf("got %+v", m)
	}
}

// Without the option, messages still reach the Handler (peer-to-peer default).
func TestOrchestratorMessages_DefaultRoutesToHandler(t *testing.T) {
	h := &msgCounter{}
	p := NewPeer(nil, h)
	if m := sendMsg(t, p, "1", MethodMessageDeliver, MessageDeliverParams{WMP: msgMeta}); m.Error != nil {
		t.Fatalf("got %+v", m.Error)
	}
	sendMsg(t, p, "2", MethodMessageAck, MessageAckParams{WMP: msgMeta})
	sendMsg(t, p, "3", MethodMessageStatus, MessageStatusParams{WMP: msgMeta})
	if h.deliver != 1 || h.ack != 1 || h.status != 1 {
		t.Fatalf("handler calls %d/%d/%d, want 1/1/1", h.deliver, h.ack, h.status)
	}
}
