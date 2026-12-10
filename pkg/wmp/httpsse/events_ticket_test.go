package httpsse

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
)

// The event-stream ticket of wmp-transport 4.3.1: a browser EventSource
// cannot set an Authorization header, so the stream is authenticated by a
// single-use ticket minted by an authenticated POST and redeemed by the
// GET that opens it.
func TestEventsTicket(t *testing.T) {
	f := newSecuredFixture(t, nil)
	id, _ := f.create("Bearer alice")

	// Mint: authenticated, the session named in the Wmp-Session-Id header.
	minted := ticketFor(t, f, "Bearer alice", id, "")
	if minted == "" {
		t.Fatal("no ticket minted")
	}

	// Redeem: the stream GET carries no Authorization header at all — the
	// ticket is the credential, bound to one session and one principal,
	// replaying from the cursor it was issued for (none: from now).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened := make(chan int, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.ts.URL+eventsStreamPath+"?session_id="+id+"&ticket="+minted, nil)
		resp, err := f.ts.Client().Do(req)
		if err != nil {
			opened <- 0
			return
		}
		defer resp.Body.Close()
		opened <- resp.StatusCode
		if resp.StatusCode == http.StatusOK {
			_, _ = bufio.NewReader(resp.Body).ReadString(0) // ends with the cancel
		}
	}()
	select {
	case status := <-opened:
		if status != http.StatusOK {
			t.Fatalf("the ticket did not open the stream: %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the ticket did not open the stream")
	}
	cancel()

	// Single-use: the same ticket again is refused 401.
	if status := ticketStreamStatus(t, f, id, minted); status != http.StatusUnauthorized {
		t.Fatalf("a spent ticket: %d, want 401", status)
	}

	// A ticket bound to another session is refused 401.
	other, _ := f.create("Bearer bob")
	bobs := ticketFor(t, f, "Bearer bob", other, "")
	if status := ticketStreamStatus(t, f, id, bobs); status != http.StatusUnauthorized {
		t.Fatalf("a ticket bound to another session: %d, want 401", status)
	}
}

func ticketFor(t *testing.T, f *securedFixture, auth, sessionID, cursor string) string {
	t.Helper()
	body := "{}"
	if cursor != "" {
		body = `{"last_event_id":"` + cursor + `"}`
	}
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+eventsTicketPath, strings.NewReader(body))
	req.Header.Set("Authorization", auth)
	req.Header.Set("Wmp-Session-Id", sessionID)
	resp, err := f.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mint: %d %s", resp.StatusCode, buf.String())
	}
	var out struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ExpiresIn <= 0 || out.ExpiresIn > 60 {
		t.Fatalf("minted = %+v, want a ticket of at most 60 seconds (4.3.1)", out)
	}
	return out.Ticket
}

// ticketStreamStatus opens the ticket stream and returns its status.
func ticketStreamStatus(t *testing.T, f *securedFixture, sessionID, ticket string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+eventsStreamPath+"?session_id="+sessionID+"&ticket="+ticket, nil)
	resp, err := f.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// The ticket POST validates the client's cursor there (wmp-transport
// 4.3.1): an invented cursor is a gap, answered 410 where the page can
// observe it; no cursor is fine — a stream opened with no cursor never
// gaps.
func TestEventsTicketValidatesCursor(t *testing.T) {
	f := newSecuredFixture(t, nil)
	id, _ := f.create("Bearer alice")

	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+eventsTicketPath,
		strings.NewReader(`{"last_event_id":"invented"}`))
	req.Header.Set("Authorization", "Bearer alice")
	req.Header.Set("Wmp-Session-Id", id)
	resp, err := f.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("an invented cursor at the ticket POST: %d, want 410", resp.StatusCode)
	}

	if ticket := ticketFor(t, f, "Bearer alice", id, ""); ticket == "" {
		t.Fatal("no cursor at the ticket POST must mint fine")
	}
}

// The unauthenticated stream GET: no ticket and no header is refused, and
// a long-lived query token is no credential for the stream either
// (wmp-transport 4.3.1: the ticket is the stream's query credential, and
// nothing else).
func TestEventsStreamWithoutTicket(t *testing.T) {
	f := newSecuredFixture(t, nil)
	id, _ := f.create("Bearer alice")

	for name, q := range map[string]string{
		"no ticket":     "session_id=" + id,
		"a query token": "session_id=" + id + "&token=bearer-alice",
		"a bad ticket":  "session_id=" + id + "&ticket=not-a-ticket",
	} {
		req, _ := http.NewRequest(http.MethodGet, f.ts.URL+eventsStreamPath+"?"+q, nil)
		resp, err := f.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("%s opened the stream: %d", name, resp.StatusCode)
		}
	}
}

// warningLog captures the dev mode's warnings.
type warningLog struct {
	mu   sync.Mutex
	seen []string
}

func (l *warningLog) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, r.Message)
	return nil
}

func (*warningLog) Enabled(context.Context, slog.Level) bool { return true }
func (*warningLog) WithAttrs([]slog.Attr) slog.Handler       { return nilWarningLog }
func (*warningLog) WithGroup(string) slog.Handler            { return nilWarningLog }

var nilWarningLog slog.Handler = nopHandler{}

type nopHandler struct{}

func (nopHandler) Handle(context.Context, slog.Record) error { return nil }
func (nopHandler) Enabled(context.Context, slog.Level) bool  { return false }
func (nopHandler) WithAttrs([]slog.Attr) slog.Handler        { return nopHandler{} }
func (nopHandler) WithGroup(string) slog.Handler             { return nopHandler{} }

// The dev mode of WMP Core 8.2.1: an explicit opt-in (never a default)
// that warns at start and per session, accepts a raw bearer as the subject,
// and never serves an mls session or a capability whose guarantees rest on
// authentication.
func TestDevMode(t *testing.T) {
	logs := &warningLog{}
	auth, dev := NewDevMode(slog.New(logs))
	logs.mu.Lock()
	start := len(logs.seen)
	logs.mu.Unlock()
	if start == 0 {
		t.Fatal("the mode's start warning was not logged")
	}

	store := wmp.NewMemorySessionStore()
	f := newSecuredFixture(t, func(cfg *ServerConfig) {
		// The modes are allowed here so that what refuses the mls create
		// is the dev gate (8.2.1), not the service's mode list; sign is
		// in Supported so a create offering it would negotiate it, and
		// the gate is what refuses (8.2.1: the mode is never used with
		// signing, even by a deployment misconfigured to serve it).
		cfg.Service = wmp.NewSessionService(wmp.SessionServiceConfig{
			Store:         store,
			SecurityModes: []string{"tls", "mls", "mls-optional"},
			Supported:     wmp.Capabilities{"sign": json.RawMessage(`{}`)},
		})
		cfg.Authenticate = auth
		cfg.NewHandler = func(_ context.Context, _ wmp.Principal, _ string) (wmp.Handler, []wmp.PeerOption) {
			// The dev-mode gates ride the peer of every session, the way
			// a deployment wires them (Peer.Use, WMP Core 8.2.1).
			return wmp.NewSessionHandler(cfg.Service), []wmp.PeerOption{wmp.WithProfile(dev.Profile())}
		}
	})

	// A raw bearer is the subject verbatim (8.2.1's development posture):
	// distinct bearers are distinct principals.
	id, _ := f.create("Bearer anyone-at-all")
	if id == "" {
		t.Fatal("the raw bearer did not create a session")
	}
	logs.mu.Lock()
	warned := len(logs.seen)
	logs.mu.Unlock()
	if warned < 2 {
		t.Fatal("the per-session warning was not logged")
	}

	// A request without a bearer is refused (8.2.1: the mode accepts
	// unverified bearers, it does not accept none).
	if r := f.post("", nil, createBody("no-auth")); r.Status != http.StatusUnauthorized {
		t.Fatalf("no bearer at all: %d, want 401", r.Status)
	}

	// Never with mls (8.2.1).
	if r := f.post("Bearer dev", nil, map[string]any{
		"jsonrpc": "2.0", "id": "m1", "method": wmp.MethodSessionCreate,
		"params": map[string]any{
			"wmp":      map[string]any{"version": wmp.Version},
			"security": map[string]any{"mode": "mls"},
		},
	}); rpcCode(r) != wmp.ErrNotAuthorized {
		t.Fatalf("an mls create in the dev mode: %s, want -31002", r.Raw)
	}

	// Never with signing (8.2.1: a capability whose guarantees rest on
	// authentication).
	if r := f.post("Bearer dev", nil, map[string]any{
		"jsonrpc": "2.0", "id": "m2", "method": wmp.MethodSessionCreate,
		"params": map[string]any{
			"wmp":                  map[string]any{"version": wmp.Version},
			"security":             map[string]any{"mode": "tls"},
			"capabilities_offered": map[string]any{"sign": map[string]any{}},
		},
	}); rpcCode(r) != wmp.ErrNotAuthorized {
		t.Fatalf("a signing create in the dev mode: %s, want -31002", r.Raw)
	}
}

// A jti replay cache that cannot be consulted refuses the request with 503
// and does not accept the proof unchecked (WMP Core 4.4.8, replay cache) —
// the proof is not wrong, so it is never 401.
func TestProofWithUnavailableReplayCacheIs503(t *testing.T) {
	pki := newProofPKI(t)
	wallet := pki.wallet(t, "https://wallet.example.com")
	f := newSecuredFixture(t, func(cfg *ServerConfig) {
		cfg.Proof = &ProofConfig{
			Verifier: &proof.Verifier{Roots: pki.roots, Replay: unavailableCache{}},
			Principal: func(p *proof.Proof) (wmp.Principal, error) {
				if len(p.Chain) == 0 || len(p.Chain[0].URIs) != 1 {
					return wmp.Principal{}, errors.New("no identity")
				}
				return wmp.Principal{Subject: p.Chain[0].URIs[0].String()}, nil
			},
		}
	})
	id, _ := f.create("Bearer alice")
	auth := f.proofFor(wallet, http.MethodPost, "/", id)
	resp := f.post(auth, nil, rpc("1", wmp.MethodMessageDeliver, id, nil))
	if resp.Status != http.StatusServiceUnavailable {
		t.Fatalf("a proof with an unavailable cache: %d, want 503", resp.Status)
	}
}

// unavailableCache fails every consultation.
type unavailableCache struct{}

func (unavailableCache) Seen(string, time.Time) (bool, error) {
	return false, errors.New("store down")
}
