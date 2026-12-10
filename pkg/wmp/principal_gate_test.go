package wmp

import (
	"testing"
	"time"
)

// The gates apply to every principal type, and a gate whose input is
// absent refuses (WMP Core 8.2.2): the value comes from the credential the
// principal carries, else from the configuration of the trust anchor that
// vouches for it — nowhere means not admitted.
func TestPrincipalGateRefusesAbsentInputs(t *testing.T) {
	alice := Principal{Subject: "x509:san:dns:alice.example.eu"}
	cutoff := time.Unix(1795000000, 0)

	t.Run("allow list", func(t *testing.T) {
		g := &PrincipalGate{HasAllowList: true, AllowList: map[string]bool{"x509:san:dns:alice.example.eu": true}}
		if err := g.Admit(alice, GateInputs{}, GateInputs{}); err != nil {
			t.Fatalf("a listed principal: %v", err)
		}
		outside := Principal{Subject: "x509:san:dns:mallory.example.eu"}
		if err := g.Admit(outside, GateInputs{}, GateInputs{}); err == nil {
			t.Fatal("a principal outside the list must be refused")
		}
	})

	t.Run("issued-at cutoff from the credential", func(t *testing.T) {
		g := &PrincipalGate{HasIssuedAtCutoff: true, IssuedAtCutoff: cutoff}
		fresh := GateInputs{IssuedAt: cutoff.Add(time.Hour)}
		stale := GateInputs{IssuedAt: cutoff.Add(-time.Hour)}
		if err := g.Admit(alice, fresh, GateInputs{}); err != nil {
			t.Fatalf("a credential after the cutoff: %v", err)
		}
		if err := g.Admit(alice, stale, GateInputs{}); err == nil {
			t.Fatal("a credential before the cutoff must be refused")
		}
	})

	t.Run("a cutoff the credential carries not comes from the anchor", func(t *testing.T) {
		g := &PrincipalGate{HasIssuedAtCutoff: true, IssuedAtCutoff: cutoff}
		// A DPoP proof carries no issued-at time (8.2.2): the anchor's
		// configured value stands in.
		fromAnchor := GateInputs{IssuedAt: cutoff.Add(time.Hour)}
		if err := g.Admit(alice, GateInputs{}, fromAnchor); err != nil {
			t.Fatalf("the anchor's value: %v", err)
		}
		// And when the anchor's configuration has no value either, the
		// gate refuses — it does not pass on an absent input.
		if err := g.Admit(alice, GateInputs{}, GateInputs{}); err == nil {
			t.Fatal("a gate must not pass because its input is absent")
		}
	})

	t.Run("tenant gate", func(t *testing.T) {
		g := &PrincipalGate{HasTenants: true, Tenants: map[string]bool{"acme": true}}
		if err := g.Admit(alice, GateInputs{Tenant: "acme"}, GateInputs{}); err != nil {
			t.Fatalf("an admitted tenant: %v", err)
		}
		if err := g.Admit(alice, GateInputs{Tenant: "evil"}, GateInputs{}); err == nil {
			t.Fatal("a tenant outside must be refused")
		}
		// No tenant carried, none configured on the anchor: refused.
		if err := g.Admit(alice, GateInputs{}, GateInputs{}); err == nil {
			t.Fatal("a tenantless principal must not pass the tenant gate")
		}
		if err := g.Admit(alice, GateInputs{}, GateInputs{Tenant: "acme"}); err != nil {
			t.Fatalf("the anchor's tenant: %v", err)
		}
	})

	t.Run("a nil gate is a deployment that runs none", func(t *testing.T) {
		var g *PrincipalGate
		if err := g.Admit(alice, GateInputs{}, GateInputs{}); err != nil {
			t.Fatalf("nil gate: %v", err)
		}
	})
}
