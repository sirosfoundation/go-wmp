package wmp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp/jcs"
)

func TestChallengeSignaturePayload(t *testing.T) {
	ts := time.Date(2026, 4, 29, 10, 15, 31, 0, time.UTC)
	payload, err := ChallengeSignaturePayload("ch-9f8e7d6c", "ses-a1b2c3d4", "x509:san:dns:alice.example.com", ts)
	if err != nil {
		t.Fatal(err)
	}

	// The payload M is the RFC 8785 form of the 4.4.3 example: the members
	// sorted ("sender" before "session_id"), no space after ':', minimal
	// string escaping. A byte-level pin, so the Go and Rust implementations
	// of the same signature provably agree.
	const wantBytes = `{"challenge":"ch-9f8e7d6c","sender":"x509:san:dns:alice.example.com","session_id":"ses-a1b2c3d4","timestamp":"2026-04-29T10:15:31Z"}`
	if string(payload) != wantBytes {
		t.Fatalf("payload:\n got %s\nwant %s", payload, wantBytes)
	}
	// The bytes are already canonical: canonicalizing them changes nothing.
	if again, err := jcs.Canonicalize(payload); err != nil || string(again) != wantBytes {
		t.Fatalf("payload is not the RFC 8785 form: %s (%v)", again, err)
	}

	var decoded map[string]string
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"challenge":  "ch-9f8e7d6c",
		"session_id": "ses-a1b2c3d4",
		"sender":     "x509:san:dns:alice.example.com",
		"timestamp":  "2026-04-29T10:15:31Z",
	}
	for k, v := range want {
		if decoded[k] != v {
			t.Fatalf("%s: got %q, want %q", k, decoded[k], v)
		}
	}
	if len(decoded) != 4 {
		t.Fatalf("payload members: got %d, want 4", len(decoded))
	}
}

func TestChallengeSignaturePayloadErrors(t *testing.T) {
	ts := time.Date(2026, 4, 29, 10, 15, 31, 0, time.UTC)
	for _, c := range []struct {
		name      string
		challenge string
		sessionID string
		sender    string
		timestamp time.Time
	}{
		{"no challenge", "", "ses-1", "x509:san:dns:a.example.com", ts},
		{"no session", "ch-1", "", "x509:san:dns:a.example.com", ts},
		{"no sender", "ch-1", "ses-1", "", ts},
		{"no timestamp", "ch-1", "ses-1", "x509:san:dns:a.example.com", time.Time{}},
	} {
		if _, err := ChallengeSignaturePayload(c.challenge, c.sessionID, c.sender, c.timestamp); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

// The 4.4.5 mutual-auth flow: the initiator sends a nonce in the create
// params, the responder signs the 4.4.3 object over it in its auth, and the
// initiator rebuilds the same object from the result to verify.
func TestResponderAuthPayload(t *testing.T) {
	ts := time.Date(2026, 4, 29, 10, 15, 30, 0, time.UTC)
	result := &SessionCreateResult{
		WMP: Metadata{Version: Version, SessionID: "ses-a1b2c3d4", Timestamp: &ts},
	}

	signed, err := ResponderAuthPayload("n-123", "x509:san:dns:relay.example.com", result)
	if err != nil {
		t.Fatal(err)
	}

	verified, err := ResponderAuthPayload("n-123", "x509:san:dns:relay.example.com", result)
	if err != nil {
		t.Fatal(err)
	}
	if string(signed) != string(verified) {
		t.Fatalf("responder and initiator payloads differ: %s vs %s", signed, verified)
	}

	// The nonce is the challenge, the responder signs under its own id, and
	// the timestamp is the result's wmp.timestamp — not the current clock.
	var decoded map[string]string
	if err := json.Unmarshal(signed, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["challenge"] != "n-123" {
		t.Fatalf("challenge: got %q, want the nonce", decoded["challenge"])
	}
	if decoded["sender"] != "x509:san:dns:relay.example.com" {
		t.Fatalf("sender: got %q, want the responder id", decoded["sender"])
	}
	if decoded["timestamp"] != "2026-04-29T10:15:30Z" {
		t.Fatalf("timestamp: got %q, want the result's wmp.timestamp", decoded["timestamp"])
	}
}

func TestResponderAuthPayloadNeedsTimestamp(t *testing.T) {
	result := &SessionCreateResult{
		WMP: Metadata{Version: Version, SessionID: "ses-a1b2c3d4"},
	}
	if _, err := ResponderAuthPayload("n-123", "x509:san:dns:relay.example.com", result); err == nil {
		t.Fatal("expected error without a wmp.timestamp")
	} else if !strings.Contains(err.Error(), "timestamp") {
		t.Fatalf("error should name the missing timestamp: %v", err)
	}
}

func TestSessionCreateParams_Nonce(t *testing.T) {
	params := SessionCreateParams{
		WMP:      Metadata{Version: Version},
		Security: SecurityMode{Mode: "tls"},
		Nonce:    "n-123",
	}

	data, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"nonce":"n-123"`) {
		t.Fatalf("nonce not marshalled: %s", data)
	}

	var decoded SessionCreateParams
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Nonce != "n-123" {
		t.Fatalf("nonce: got %q", decoded.Nonce)
	}

	// Without a nonce the member is absent, keeping the wire shape of
	// create requests that predate 4.4.5.
	plain, err := json.Marshal(SessionCreateParams{WMP: Metadata{Version: Version}, Security: SecurityMode{Mode: "tls"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "nonce") {
		t.Fatalf("nonce must be omitted without a value: %s", plain)
	}
}

func TestSessionCreateResult_Auth(t *testing.T) {
	ts := time.Date(2026, 4, 29, 10, 15, 30, 0, time.UTC)
	result := SessionCreateResult{
		WMP:          Metadata{Version: Version, SessionID: "ses-a1b2c3d4", Timestamp: &ts},
		Capabilities: Capabilities{},
		Security:     SecurityMode{Mode: "tls"},
		Auth: &AuthObject{
			Type:      AuthTypeX5C,
			Challenge: "n-123",
			Signature: "eyJ...",
			X5C:       []string{"MIIB...(leaf)...", "MIIC...(issuer)..."},
		},
	}

	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"auth":{"type":"x5c"`) {
		t.Fatalf("auth not marshalled: %s", data)
	}

	var decoded SessionCreateResult
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Auth == nil || decoded.Auth.Type != AuthTypeX5C || decoded.Auth.Challenge != "n-123" {
		t.Fatalf("auth: got %+v", decoded.Auth)
	}

	// Without an auth the member is absent, keeping the wire shape of
	// create results that predate 4.4.5.
	result.Auth = nil
	data, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"auth"`) {
		t.Fatalf("auth must be omitted without a value: %s", data)
	}
}
