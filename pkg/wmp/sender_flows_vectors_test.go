package wmp_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// The sender/flows vectors of errors.json (WMP Core 5.1 and 6.1, spec #74
// and #83):
//
//   - a deliver whose wmp.sender is not the participant identifier of the
//     authenticated principal the session is bound to is refused -31002 and
//     neither stored nor forwarded;
//   - a wmp.flow.start whose flow_id was already used in the session, live
//     or ended, is refused -31006 {"reason":"flow_id_in_use",
//     "retryable": false} and the flow that holds the id is untouched.
func TestSessionServiceSenderAndFlowIDVectors(t *testing.T) {
	ran := 0
	for _, v := range loadVectors(t, "errors.json") {
		if !hasJSONValue(v.ExpectedError) {
			continue
		}
		if !strings.HasPrefix(v.ID, "error-deliver-sender-") && !strings.HasPrefix(v.ID, "error-flow-start-id-") {
			continue
		}
		ran++
		t.Run(v.ID, func(t *testing.T) {
			var in struct {
				Params struct {
					WMP wmp.Metadata `json:"wmp"`
				} `json:"params"`
			}
			if err := json.Unmarshal(v.Input, &in); err != nil {
				t.Fatal(err)
			}

			store := wmp.NewMemorySessionStore()
			svc := wmp.NewSessionService(wmp.SessionServiceConfig{Store: store, Versions: v.Setup.SupportedVersions})
			peer := wmp.NewPeer(nil, wmp.NewSessionHandler(svc), wmp.WithSessionStore(store))

			// Session ses-a1b2c3d4 of the vectors' notes (Core 8.7.1): the
			// principal it is bound to is alice, and bob is its other
			// participant.
			if err := store.Create(&wmp.Session{
				ID:           in.Params.WMP.SessionID,
				Participants: []string{"x509:san:dns:alice.example.com", "x509:san:dns:bob.example.com"},
				Capabilities: wmp.Capabilities{"messaging": json.RawMessage(`{"max_size":65536}`)},
				Security:     wmp.SecurityMode{Mode: "tls"},
			}); err != nil {
				t.Fatal(err)
			}
			ctx := wmp.ContextWithPrincipal(context.Background(), wmp.Principal{
				Subject: "x509:san:dns:alice.example.com",
			})

			if strings.HasPrefix(v.ID, "error-flow-start-id-") {
				// flow-1 is live in the session: a plain profile that
				// starts any oid4vp flow and records what it was asked.
				profile := &liveFlowProfile{}
				if err := peer.Use(profile); err != nil {
					t.Fatal(err)
				}
				first, err := wmp.NewRequest("flow-1-first", wmp.MethodFlowStart, wmp.FlowStartParams{
					WMP:      in.Params.WMP,
					FlowType: "oid4vp",
					FlowID:   "flow-1",
				})
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(first)
				if _, err := peer.HandleRequestSync(ctx, raw); err != nil {
					t.Fatal(err)
				}
				resp, err := peer.HandleRequestSync(ctx, v.Input)
				if err != nil {
					t.Fatal(err)
				}
				if !jsonEqual(t, resp, v.ExpectedError) {
					t.Fatalf("response %s\nwant %s", resp, v.ExpectedError)
				}
				if profile.starts != 1 {
					t.Fatalf("the refused restart touched the flow: %d starts", profile.starts)
				}
				return
			}

			// error-deliver-sender-not-principal: the deliver of a sender
			// the session's principal is not (Core 5.1, spec #74).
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
		t.Skip("no sender or flow-id vectors in this spec checkout")
	}
}

// liveFlowProfile starts any flow and keeps it live, recording starts.
type liveFlowProfile struct {
	mu     sync.Mutex
	starts int
}

func (p *liveFlowProfile) Name() string           { return "live-flows" }
func (p *liveFlowProfile) Capabilities() []string { return nil }
func (p *liveFlowProfile) Init(wmp.PeerContext) error {
	return nil
}

func (p *liveFlowProfile) FlowTypes() []string { return []string{"oid4vp"} }

func (p *liveFlowProfile) StartFlow(_ context.Context, ps *wmp.FlowStartParams) (*wmp.FlowStartResult, error) {
	p.mu.Lock()
	p.starts++
	p.mu.Unlock()
	<-time.After(0) // the flow stays live for the vector's second start
	return &wmp.FlowStartResult{
		WMP:      wmp.Metadata{Version: wmp.Version, SessionID: ps.WMP.SessionID},
		FlowID:   ps.FlowID,
		FlowType: ps.FlowType,
	}, nil
}

func (*liveFlowProfile) HandleAction(context.Context, *wmp.FlowActionParams) (*wmp.FlowActionResult, error) {
	return nil, nil
}
func (*liveFlowProfile) HandleProgress(context.Context, *wmp.FlowProgressParams) {}
func (*liveFlowProfile) HandleComplete(context.Context, *wmp.FlowCompleteParams) {}
func (*liveFlowProfile) HandleError(context.Context, *wmp.FlowErrorParams)       {}
