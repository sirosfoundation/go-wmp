package wmp_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// The invited-create vectors of errors.json (wmp-invitation 5.2, 5.3, 5.4):
// a replayed nonce answers invitation_consumed (the tombstone of 2.4, kept
// until expires_at so the replay is told from an unknown nonce); a create
// whose inline credential is missing answers invitation_credential_invalid
// and never runs anonymously; a join create whose join_session_id differs
// from the session stored with the invitation answers the nonce's own
// reason, spent.
//
// Each vector's notes describe the responder state it needs, which the
// harness seeds: a tombstone, a live nonce with no client certificate on
// the connection, a live nonce naming ses-join001 with the invitee's
// certificate verified.
func TestSessionServiceInvitationVectors(t *testing.T) {
	ran := 0
	for _, v := range loadVectors(t, "errors.json") {
		if !strings.HasPrefix(v.ID, "error-invitation-") || !hasJSONValue(v.ExpectedError) {
			continue
		}
		ran++
		t.Run(v.ID, func(t *testing.T) {
			var in struct {
				Params struct {
					WMP struct {
						Sender    string `json:"sender"`
						SessionID string `json:"session_id"`
					} `json:"wmp"`
					InvitationNonce string `json:"invitation_nonce"`
					JoinSessionID   string `json:"join_session_id"`
				} `json:"params"`
			}
			if err := json.Unmarshal(v.Input, &in); err != nil {
				t.Fatal(err)
			}

			invStore := wmp.NewMemoryInvitationStore()
			inv := &wmp.Invitation{
				Provider:  "x509:san:dns:inviter.example.com",
				Sender:    "x509:san:dns:inviter.example.com",
				Nonce:     in.Params.InvitationNonce,
				Purpose:   wmp.InvitationPurposeSession,
				ExpiresAt: time.Now().Add(10 * time.Minute),
			}
			principal := ""
			switch {
			case strings.HasSuffix(v.ID, "-consumed"):
				// The nonce was consumed by an earlier create: its
				// tombstone is kept until expires_at (2.4, 5.2).
				if err := invStore.Put(inv.Nonce, inv); err != nil {
					t.Fatal(err)
				}
				if _, err := invStore.Reserve(inv.Nonce); err != nil {
					t.Fatal(err)
				}
				if err := invStore.Consume(inv.Nonce); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(v.ID, "-credential-invalid"):
				// A live nonce; the TLS connection presented no client
				// certificate (5.4).
				if err := invStore.Put(inv.Nonce, inv); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(v.ID, "-join-session-mismatch"):
				// The invitation names ses-join001 and the client
				// certificate verifies (5.3): the mismatch is the
				// create's, and the nonce is spent.
				inv.Purpose, inv.SessionID = wmp.InvitationPurposeJoin, "ses-join001"
				if err := invStore.Put(inv.Nonce, inv); err != nil {
					t.Fatal(err)
				}
				principal = in.Params.WMP.Sender
			}

			sessions := wmp.NewMemorySessionStore()
			gate := wmp.NewInvitationGate(wmp.InvitationGateConfig{
				Store:    invStore,
				Sessions: sessions,
			})
			svc := wmp.NewSessionService(wmp.SessionServiceConfig{Store: sessions, Versions: v.Setup.SupportedVersions})
			peer := wmp.NewPeer(nil, wmp.NewSessionHandler(svc), wmp.WithSessionStore(sessions))
			peer.UseMiddleware(gate.Middleware())

			ctx := context.Background()
			if principal != "" {
				// The verified client certificate: the authenticated
				// principal is the sender.
				ctx = wmp.ContextWithPrincipal(ctx, wmp.Principal{Subject: principal})
			}
			resp, err := peer.HandleRequestSync(ctx, v.Input)
			if err != nil {
				t.Fatal(err)
			}
			if !jsonEqual(t, resp, v.ExpectedError) {
				t.Fatalf("response %s\nwant %s", resp, v.ExpectedError)
			}
		})
	}
	if ran == 0 {
		t.Skip("no invitation vectors in this spec checkout")
	}
}
