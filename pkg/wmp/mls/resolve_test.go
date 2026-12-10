package mls

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// testKeyPackage builds a published KeyPackage the way WMP MLS 2.3 (spec
// #63) requires: its id is the KeyPackageRef (RFC 9420 5.2) of its
// key_package, so the publisher-side id computation and the recipient-side
// validation both accept it.
func testKeyPackage(id string) KeyPackage {
	raw := keyPackage(CipherSuiteX25519AES128GCM, []byte(id))
	ref, err := KeyPackageRef(raw)
	if err != nil {
		panic(err)
	}
	return KeyPackage{
		ID:          ref,
		CipherSuite: CipherSuiteX25519AES128GCM,
		KeyPackage:  base64.RawURLEncoding.EncodeToString(raw),
		Expires:     "2026-12-31T00:00:00Z",
	}
}

func TestNewKeyPackagesResolveResult(t *testing.T) {
	result, err := NewKeyPackagesResolveResult("ses-a1b2c3d4", "ebcore:iso6523:0007:5567164818", []KeyPackage{testKeyPackage("kp-1")})
	if err != nil {
		t.Fatal(err)
	}
	if result.Type != wmp.ResolveTypeMLSKeyPackages {
		t.Fatalf("type: got %q", result.Type)
	}
	if result.URI != "ebcore:iso6523:0007:5567164818" {
		t.Fatalf("uri: got %q", result.URI)
	}
	if result.WMP.SessionID != "ses-a1b2c3d4" {
		t.Fatalf("session_id: got %q", result.WMP.SessionID)
	}

	// The metadata carries the same shape as the well-known endpoint's
	// key_packages array (WMP MLS 2.3), and the id is the KeyPackageRef of
	// the key_package it carries (spec #63).
	var resp KeyPackagesResponse
	if err := json.Unmarshal(result.Metadata, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.KeyPackages) != 1 {
		t.Fatalf("key_packages: got %+v", resp.KeyPackages)
	}
	if err := ValidateKeyPackages(resp.KeyPackages); err != nil {
		t.Fatalf("published entry: %v", err)
	}
}

func TestNewKeyPackagesResolveResultEmpty(t *testing.T) {
	if _, err := NewKeyPackagesResolveResult("ses-1", "did:key:z6Mk", nil); err == nil {
		t.Fatal("expected error with no key packages")
	}
}

// keyPackageResolveProfile serves the mls_key_packages resolution type
// in-band: one fresh, previously-unpublished package per request, as
// RFC 9420 5.3 single-use requires.
type keyPackageResolveProfile struct {
	next int
}

func (p *keyPackageResolveProfile) Name() string           { return "mls-key-packages" }
func (p *keyPackageResolveProfile) Capabilities() []string { return nil }
func (p *keyPackageResolveProfile) Init(_ wmp.PeerContext) error {
	return nil
}

func (p *keyPackageResolveProfile) ResolveTypes() []string {
	return []string{wmp.ResolveTypeMLSKeyPackages}
}

func (p *keyPackageResolveProfile) HandleResolve(_ context.Context, params *wmp.ResolveParams) (*wmp.ResolveResult, error) {
	p.next++
	kp := testKeyPackage(fmt.Sprintf("fresh-%d", p.next))
	return NewKeyPackagesResolveResult(params.WMP.SessionID, params.URI, []KeyPackage{kp})
}

// The in-band KeyPackage publication mechanism (WMP MLS 2.3): a
// wmp.resolve with type mls_key_packages dispatches to the profile that
// registered the type, and each request resolves a fresh package.
func TestKeyPackagesResolveDispatch(t *testing.T) {
	profile := &keyPackageResolveProfile{}
	p := wmp.NewPeer(nil, &wmp.BaseHandler{})
	if err := p.Use(profile); err != nil {
		t.Fatal(err)
	}

	resolve := func() KeyPackage {
		t.Helper()
		req, err := wmp.NewRequest("res-1", wmp.MethodResolve, wmp.ResolveParams{
			WMP:  wmp.Metadata{Version: wmp.Version, SessionID: "ses-a1b2c3d4"},
			Type: wmp.ResolveTypeMLSKeyPackages,
			URI:  "ebcore:iso6523:0007:5567164818",
		})
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := p.HandleRequestSync(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		var msg wmp.Message
		if err := json.Unmarshal(resp, &msg); err != nil {
			t.Fatal(err)
		}
		if msg.Error != nil {
			t.Fatalf("resolve error: %v", msg.Error)
		}
		var result wmp.ResolveResult
		if err := json.Unmarshal(msg.Result, &result); err != nil {
			t.Fatal(err)
		}
		if result.Type != wmp.ResolveTypeMLSKeyPackages {
			t.Fatalf("type: got %q", result.Type)
		}
		var kps KeyPackagesResponse
		if err := json.Unmarshal(result.Metadata, &kps); err != nil {
			t.Fatal(err)
		}
		if len(kps.KeyPackages) != 1 {
			t.Fatalf("key_packages: got %+v", kps.KeyPackages)
		}
		return kps.KeyPackages[0]
	}

	first := resolve()
	second := resolve()
	if first.ID == second.ID {
		t.Fatalf("resolver handed out the same package twice: %q", first.ID)
	}
}
