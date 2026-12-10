package mls

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// directoryHandler is an MLSHandler that is also a GroupDirectory: one
// group the session holds, with the members given.
type directoryHandler struct {
	BaseMLSHandler
	group   string
	members map[string]bool
	creates int
	calls   []string
}

func (h *directoryHandler) SessionGroup(string) string { return h.group }

func (h *directoryHandler) GroupMember(_, participant string) bool { return h.members[participant] }

func (h *directoryHandler) GroupCreate(_ context.Context, p *GroupCreateParams) (*GroupCreateResult, error) {
	h.creates++
	return &GroupCreateResult{WMP: wmp.Metadata{Version: wmp.Version}, GroupID: p.GroupID, Epoch: 1}, nil
}

func (h *directoryHandler) GroupAdd(_ context.Context, p *GroupAddParams) (*GroupAddResult, error) {
	h.calls = append(h.calls, "add:"+p.Participant)
	return &GroupAddResult{WMP: wmp.Metadata{Version: wmp.Version}, Epoch: 2}, nil
}

// mlsRequest builds a wmp.mls.* request for the session, as the peer would
// dispatch it. extra, when given, is merged into the params object.
func mlsRequest(t *testing.T, method string, params any, extra string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if extra != "" {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			t.Fatal(raw)
		}
		_ = json.Unmarshal([]byte(extra), &obj)
		raw, err = json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
	}
	req, err := wmp.NewRequest("m-1", method, json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mlsCtx(mode string) context.Context {
	return wmp.ContextWithSession(context.Background(), &wmp.Session{
		ID:       "ses-1",
		Security: wmp.SecurityMode{Mode: mode},
	})
}

// A wmp.mls.* request in a session whose mode does not establish MLS is
// -31005 {"unsupported": "mls"} (WMP Core 3.8.0, spec #80); mls-optional
// establishes MLS too (Core 4.2.3), so the same request runs.
func TestMLSWithoutMLSModeIsUnsupported(t *testing.T) {
	h := &directoryHandler{group: "g1", members: map[string]bool{"did:key:z6MkA": true}}
	p := wmp.NewPeer(nil, &wmp.BaseHandler{})
	if err := p.Use(NewProfile(h)); err != nil {
		t.Fatal(err)
	}

	add := mlsRequest(t, MethodGroupAdd, GroupAddParams{
		WMP:         wmp.Metadata{Version: wmp.Version, SessionID: "ses-1", Sender: "did:key:z6MkA"},
		Participant: "did:key:z6MkB",
	}, "")

	resp, err := p.HandleRequestSync(mlsCtx("tls"), add)
	if err != nil {
		t.Fatal(err)
	}
	var msg wmp.Message
	if json.Unmarshal(resp, &msg) != nil {
		t.Fatal(resp)
	}
	if msg.Error == nil || msg.Error.Code != wmp.ErrCapabilityNotSupported || string(msg.Error.Data) != `{"unsupported":"mls"}` {
		t.Fatalf("refusal = %+v, want -31005 {\"unsupported\":\"mls\"}", msg.Error)
	}
	if len(h.calls) != 0 {
		t.Fatal("a refused MLS request must not reach the handler")
	}

	if resp2, err := p.HandleRequestSync(mlsCtx("mls-optional"), add); err != nil {
		t.Fatal(err)
	} else {
		var ok wmp.Message
		if json.Unmarshal(resp2, &ok) != nil || ok.Error != nil {
			t.Fatalf("mls-optional add: %s", resp2)
		}
	}
}

// In an MLS session, a group-acting method is -31022 when the session holds
// no group, when the named group_id is one the session does not hold, or
// when the sender is not a member of the group (Core 8.12: a removed
// member); wmp.mls.group.create is exempt, and the -31004 of a processing
// error stays the engine's own answer for a group that is known (WMP Core
// 3.8.0, spec #83).
func TestMLSGroupRefusals(t *testing.T) {
	newPeer := func(h *directoryHandler) *wmp.Peer {
		p := wmp.NewPeer(nil, &wmp.BaseHandler{})
		if err := p.Use(NewProfile(h)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	update := func(sender, extra string) json.RawMessage {
		return mlsRequest(t, MethodGroupUpdate, GroupUpdateParams{
			WMP:    wmp.Metadata{Version: wmp.Version, SessionID: "ses-1", Sender: sender},
			Commit: "c",
		}, extra)
	}

	t.Run("no group held", func(t *testing.T) {
		h := &directoryHandler{group: "", members: map[string]bool{"did:key:z6MkA": true}}
		resp, err := newPeer(h).HandleRequestSync(mlsCtx("mls"), update("did:key:z6MkA", ""))
		if err != nil {
			t.Fatal(err)
		}
		var msg wmp.Message
		_ = json.Unmarshal(resp, &msg)
		if msg.Error == nil || msg.Error.Code != wmp.ErrGroupNotFound {
			t.Fatalf("refusal = %+v, want -31022", msg.Error)
		}
	})

	t.Run("a named group the session does not hold", func(t *testing.T) {
		h := &directoryHandler{group: "g1", members: map[string]bool{"did:key:z6MkA": true}}
		resp, err := newPeer(h).HandleRequestSync(mlsCtx("mls"), update("did:key:z6MkA", `{"group_id":"g-other"}`))
		if err != nil {
			t.Fatal(err)
		}
		var msg wmp.Message
		_ = json.Unmarshal(resp, &msg)
		if msg.Error == nil || msg.Error.Code != wmp.ErrGroupNotFound {
			t.Fatalf("refusal = %+v, want -31022", msg.Error)
		}
	})

	t.Run("the sender is not a member", func(t *testing.T) {
		h := &directoryHandler{group: "g1", members: map[string]bool{"did:key:z6MkA": true}}
		resp, err := newPeer(h).HandleRequestSync(mlsCtx("mls"), update("did:key:z6MkRemoved", ""))
		if err != nil {
			t.Fatal(err)
		}
		var msg wmp.Message
		_ = json.Unmarshal(resp, &msg)
		if msg.Error == nil || msg.Error.Code != wmp.ErrGroupNotFound {
			t.Fatalf("refusal = %+v, want -31022 (Core 8.12: a removed member)", msg.Error)
		}
	})

	t.Run("group.create is exempt", func(t *testing.T) {
		h := &directoryHandler{group: "", members: map[string]bool{}}
		resp, err := newPeer(h).HandleRequestSync(mlsCtx("mls"), mlsRequest(t, MethodGroupCreate, GroupCreateParams{
			WMP:      wmp.Metadata{Version: wmp.Version, SessionID: "ses-1", Sender: "did:key:z6MkA"},
			GroupID:  "g-new",
			Welcomes: map[string]string{},
		}, ""))
		if err != nil {
			t.Fatal(err)
		}
		var msg wmp.Message
		_ = json.Unmarshal(resp, &msg)
		if msg.Error != nil || h.creates != 1 {
			t.Fatalf("group.create = %s (creates %d), want it to run: %v", resp, h.creates, msg.Error)
		}
	})

	t.Run("a member of the held group runs", func(t *testing.T) {
		h := &directoryHandler{group: "g1", members: map[string]bool{"did:key:z6MkA": true}}
		if _, err := newPeer(h).HandleRequestSync(mlsCtx("mls"), mlsRequest(t, MethodGroupAdd, GroupAddParams{
			WMP:         wmp.Metadata{Version: wmp.Version, SessionID: "ses-1", Sender: "did:key:z6MkA"},
			Participant: "did:key:z6MkB",
		}, "")); err != nil {
			t.Fatal(err)
		}
		if len(h.calls) != 1 || h.calls[0] != "add:did:key:z6MkB" {
			t.Fatalf("calls = %v", h.calls)
		}
	})
}

// A handler without a GroupDirectory answers the group refusals itself: the
// profile passes group-acting requests to it (the engine owns the state,
// WMP Core 3.8.0) — the request reaches the handler, and the profile adds
// no refusal of its own.
func TestMLSWithoutDirectoryPassesToHandler(t *testing.T) {
	h := &recordingHandler{}
	p := wmp.NewPeer(nil, &wmp.BaseHandler{})
	if err := p.Use(NewProfile(h)); err != nil {
		t.Fatal(err)
	}
	resp, err := p.HandleRequestSync(mlsCtx("mls"), mlsRequest(t, MethodGroupUpdate, GroupUpdateParams{
		WMP:    wmp.Metadata{Version: wmp.Version, SessionID: "ses-1", Sender: "did:key:z6MkA"},
		Commit: "c",
	}, ""))
	if err != nil {
		t.Fatal(err)
	}
	var msg wmp.Message
	_ = json.Unmarshal(resp, &msg)
	if msg.Error != nil {
		t.Fatalf("the profile refused what the handler owns: %v", msg.Error)
	}
	if h.updates != 1 {
		t.Fatalf("the request reached the handler %d times, want 1", h.updates)
	}
}

// recordingHandler records its calls and is no GroupDirectory.
type recordingHandler struct {
	BaseMLSHandler
	updates int
}

func (h *recordingHandler) GroupUpdate(context.Context, *GroupUpdateParams) { h.updates++ }
