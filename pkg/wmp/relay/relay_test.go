package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// authorizeSender is the doc example's deployment policy: a registration
// must name the authenticated principal's own identifier.
func authorizeSender(_ context.Context, p wmp.Principal, params *wmp.RelayRegisterParams) error {
	if params.WMP.Sender != p.Subject {
		return fmt.Errorf("%q is not %q's identifier", params.WMP.Sender, p.Subject)
	}
	return nil
}

// registerCtx is the context of a request the transport authenticated as
// subject — what a secured transport puts there for its dispatch.
func registerCtx(subject string) context.Context {
	return wmp.ContextWithPrincipal(context.Background(), wmp.Principal{Subject: subject})
}

func registerParams(sender string) json.RawMessage {
	raw, _ := json.Marshal(wmp.RelayRegisterParams{
		WMP: wmp.Metadata{Version: "0.1", Sender: sender},
	})
	return raw
}

func TestRegister(t *testing.T) {
	r := New(Config{RegistrationTTL: 1 * time.Hour, AuthorizeRegistration: authorizeSender})

	const alice = "x509:san:dns:alice.example.com"
	result, err := r.HandleMethod(registerCtx(alice), wmp.MethodRelayRegister, registerParams(alice))
	if err != nil {
		t.Fatalf("HandleMethod: %v", err)
	}

	res, ok := result.(*wmp.RelayRegisterResult)
	if !ok {
		t.Fatalf("result type = %T, want *wmp.RelayRegisterResult", result)
	}
	if !res.Registered {
		t.Fatal("registered = false, want true")
	}
	if res.TTL != 3600 {
		t.Fatalf("TTL = %d, want 3600", res.TTL)
	}

	if !r.IsRegistered(alice) {
		t.Fatal("alice should be registered")
	}
}

func TestRegisterRequiresSender(t *testing.T) {
	r := New(Config{AuthorizeRegistration: authorizeSender})

	_, err := r.HandleMethod(registerCtx("x509:san:dns:alice.example.com"), wmp.MethodRelayRegister, registerParams(""))
	if err == nil {
		t.Fatal("expected error for missing sender")
	}
}

// wmp.relay.register answers nothing without an authenticated principal or
// an authorization policy: the relay routes a participant's messages to the
// registering connection (wmp-transport 6.5), so a registration the sender
// cannot prove is refused with -31002.
func TestRegisterRefused(t *testing.T) {
	const alice = "x509:san:dns:alice.example.com"
	for _, c := range []struct {
		name   string
		config Config
		ctx    context.Context
	}{
		{"no principal", Config{AuthorizeRegistration: authorizeSender}, context.Background()},
		{"no policy", Config{}, registerCtx(alice)},
	} {
		r := New(c.config)
		if _, err := r.HandleMethod(c.ctx, wmp.MethodRelayRegister, registerParams(alice)); err == nil {
			t.Fatalf("%s: no error", c.name)
		} else if rpcErr, ok := err.(*wmp.RPCError); !ok || rpcErr.Code != wmp.ErrNotAuthorized {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.IsRegistered(alice) {
			t.Fatalf("%s: registered anyway", c.name)
		}
	}

	// The policy itself: alice's principal cannot register bob's identifier.
	r := New(Config{AuthorizeRegistration: authorizeSender})
	if _, err := r.HandleMethod(registerCtx(alice), wmp.MethodRelayRegister, registerParams("x509:san:dns:bob.example.com")); err == nil {
		t.Fatal("policy refusal: no error")
	} else if rpcErr, ok := err.(*wmp.RPCError); !ok || rpcErr.Code != wmp.ErrNotAuthorized {
		t.Fatalf("policy refusal: %v", err)
	}
	if r.IsRegistered("x509:san:dns:bob.example.com") {
		t.Fatal("registered anyway")
	}
}

func TestUnknownMethod(t *testing.T) {
	r := New(Config{})

	_, err := r.HandleMethod(context.Background(), "wmp.relay.unknown", nil)
	if err == nil {
		t.Fatal("expected error for unknown method")
	}
}

func TestEnqueueAndDrain(t *testing.T) {
	r := New(Config{MaxQueueSize: 10, MessageTTL: 1 * time.Hour})

	participant := "x509:san:dns:alice.example.com"
	msg1 := []byte(`{"jsonrpc":"2.0","method":"wmp.message.deliver","params":{}}`)
	msg2 := []byte(`{"jsonrpc":"2.0","method":"wmp.message.deliver","params":{"body":"hello"}}`)

	if err := r.Enqueue(participant, "m-1", msg1); err != nil {
		t.Fatalf("Enqueue 1: %v", err)
	}
	if err := r.Enqueue(participant, "m-2", msg2); err != nil {
		t.Fatalf("Enqueue 2: %v", err)
	}

	if r.QueueLength(participant) != 2 {
		t.Fatalf("QueueLength = %d, want 2", r.QueueLength(participant))
	}

	messages := r.Drain(participant)
	if len(messages) != 2 {
		t.Fatalf("Drain returned %d messages, want 2", len(messages))
	}

	// The entries stay queued until the acknowledgment frees them (Core
	// 5.3.1): draining is a delivery attempt, not a free.
	if r.QueueLength(participant) != 2 {
		t.Fatalf("QueueLength after drain = %d, want 2 (the ack frees)", r.QueueLength(participant))
	}
}

func TestEnqueueQueueFull(t *testing.T) {
	r := New(Config{MaxQueueSize: 2, MessageTTL: 1 * time.Hour})

	participant := "x509:san:dns:bob.example.com"
	msg := []byte(`{}`)

	r.Enqueue(participant, "m-1", msg)
	r.Enqueue(participant, "m-2", msg)

	err := r.Enqueue(participant, "m-3", msg)
	if err != ErrQueueFull {
		t.Fatalf("err = %v, want ErrQueueFull", err)
	}
}

func TestUnregister(t *testing.T) {
	r := New(Config{AuthorizeRegistration: authorizeSender})

	const alice = "x509:san:dns:alice.example.com"
	if _, err := r.HandleMethod(registerCtx(alice), wmp.MethodRelayRegister, registerParams(alice)); err != nil {
		t.Fatal(err)
	}

	if !r.IsRegistered(alice) {
		t.Fatal("should be registered")
	}

	r.Unregister(alice)

	if r.IsRegistered(alice) {
		t.Fatal("should not be registered after unregister")
	}
}

func TestPurgeExpired(t *testing.T) {
	r := New(Config{
		RegistrationTTL:       1 * time.Millisecond,
		MessageTTL:            1 * time.Millisecond,
		AuthorizeRegistration: authorizeSender,
	})

	const alice = "x509:san:dns:alice.example.com"

	// Register
	if _, err := r.HandleMethod(registerCtx(alice), wmp.MethodRelayRegister, registerParams(alice)); err != nil {
		t.Fatal(err)
	}

	// Enqueue a message
	r.Enqueue(alice, "m-1", []byte(`{}`))

	// Wait for expiry
	time.Sleep(5 * time.Millisecond)

	r.PurgeExpired()

	if r.IsRegistered(alice) {
		t.Fatal("registration should have expired")
	}
	if r.QueueLength(alice) != 0 {
		t.Fatalf("queue should be empty after purge, got %d", r.QueueLength(alice))
	}
}

func TestMethods(t *testing.T) {
	r := New(Config{})
	methods := r.Methods()
	if len(methods) != 1 || methods[0] != wmp.MethodRelayRegister {
		t.Fatalf("Methods() = %v, want [%s]", methods, wmp.MethodRelayRegister)
	}
}

func TestDrainEmpty(t *testing.T) {
	r := New(Config{})
	messages := r.Drain("x509:san:dns:nobody.example.com")
	if messages != nil {
		t.Fatalf("Drain on empty = %v, want nil", messages)
	}
}

func TestEnqueueDefensiveCopy(t *testing.T) {
	r := New(Config{MaxQueueSize: 10, MessageTTL: 1 * time.Hour})

	participant := "x509:san:dns:alice.example.com"
	data := []byte(`{"original": true}`)
	r.Enqueue(participant, "m-1", data)

	// Mutate the original data
	data[0] = 'X'

	messages := r.Drain(participant)
	if messages[0].Data[0] != '{' {
		t.Fatal("Enqueue did not make a defensive copy")
	}
}

// The acknowledged-entry rules of WMP Core 5.3.1 (spec #74): a message
// acknowledged received, read or processed is never redelivered — its
// payload is freed at the ack, its id and status stay as a marker until
// expiry so a repeated deliver with the same id is one delivery; one
// acknowledged failed stays queued for its retry; an unknown id is
// ErrUnknownMessage.
func TestAcknowledgedEntries(t *testing.T) {
	r := New(Config{MaxQueueSize: 10, MessageTTL: time.Hour})
	const alice = "x509:san:dns:alice.example.com"

	for _, status := range []string{AckReceived, AckRead, AckProcessed} {
		t.Run("ack "+status+" frees and never redelivers", func(t *testing.T) {
			if err := r.Enqueue(alice, "m-"+status, []byte(`{"m":1}`)); err != nil {
				t.Fatal(err)
			}
			if err := r.Ack(alice, "m-"+status, status); err != nil {
				t.Fatal(err)
			}
			for _, m := range r.Drain(alice) {
				if m.ID == "m-"+status {
					t.Fatalf("an entry acknowledged %s was redelivered", status)
				}
			}
			// A repeated deliver with the same id is one delivery: the
			// marker keeps the id until expiry.
			if err := r.Enqueue(alice, "m-"+status, []byte(`{"m":1}`)); err != nil {
				t.Fatal(err)
			}
			for _, m := range r.Drain(alice) {
				if m.ID == "m-"+status {
					t.Fatalf("the marker did not keep the repeated deliver to one delivery")
				}
			}
		})
	}

	t.Run("ack failed stays queued for the retry", func(t *testing.T) {
		if err := r.Enqueue(alice, "m-failed", []byte(`{"m":2}`)); err != nil {
			t.Fatal(err)
		}
		if err := r.Ack(alice, "m-failed", AckFailed); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range r.Drain(alice) {
			if m.ID == "m-failed" && m.Status == AckFailed && m.Data != nil {
				found = true
			}
		}
		if !found {
			t.Fatal("a failed entry must stay queued, with its payload, for its retry")
		}
	})

	t.Run("an unknown id is refused", func(t *testing.T) {
		if err := r.Ack(alice, "m-never", AckReceived); err != ErrUnknownMessage {
			t.Fatalf("err = %v, want ErrUnknownMessage", err)
		}
		if err := r.Ack(alice, "m-failed", "delivered"); err == nil {
			t.Fatal("an unknown status must be refused")
		}
	})

	t.Run("a repeated deliver is one delivery", func(t *testing.T) {
		if err := r.Enqueue(alice, "m-dup", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if err := r.Enqueue(alice, "m-dup", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, m := range r.Drain(alice) {
			if m.ID == "m-dup" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("the repeated deliver queued %d entries, want 1", n)
		}
	})

	t.Run("the marker leaves at expiry", func(t *testing.T) {
		short := New(Config{MessageTTL: time.Millisecond})
		if err := short.Enqueue(alice, "m-gone", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if err := short.Ack(alice, "m-gone", AckProcessed); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond)
		// The entry expired: the id may be used for a fresh delivery.
		if err := short.Enqueue(alice, "m-gone", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range short.Drain(alice) {
			if m.ID == "m-gone" {
				found = true
			}
		}
		if !found {
			t.Fatal("after expiry the id is fresh again")
		}
	})
}
