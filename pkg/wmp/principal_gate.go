package wmp

import (
	"fmt"
	"time"
)

// GateInputs are what a credential carries into the principal gates
// (WMP Core 8.2.2): a token's issued-at time and its tenant, for the gates
// that need them. A credential that carries none of a gate's inputs — a
// DPoP proof carries no tenant claim and no token issued-at time — leaves
// that gate to the value configured on the trust anchor that vouches for
// the principal, and when that configuration has no value the gate
// refuses: a gate MUST NOT pass because its input is absent.
type GateInputs struct {
	// IssuedAt is when the credential was issued; zero when the
	// credential carries no issued-at time.
	IssuedAt time.Time
	// Tenant is the credential's tenant claim; empty when it carries
	// none.
	Tenant string
}

// Carried reports whether input is present (non-zero) for the gate.
func (in GateInputs) Carried() bool { return !in.IssuedAt.IsZero() || in.Tenant != "" }

// PrincipalGate applies a deployment's principal gates (WMP Core 8.2.2) —
// and they apply to EVERY principal type: a deployment that gates bearer
// principals gates its x5c, mtls and DPoP principals the same way.
//
// Each gate is configured individually; a nil gate, or one with no gate
// turned on, is a deployment that stated it runs none. A gate that IS
// turned on refuses when its input is absent — carried by neither the
// principal's credential nor the configuration of the trust anchor that
// vouches for it (8.2.2: a gate MUST NOT pass because its input is absent).
type PrincipalGate struct {
	// AllowList admits exactly these participant identifiers. When
	// HasAllowList is set and the principal's identifier is not a member,
	// the gate refuses.
	AllowList map[string]bool
	// HasAllowList turns the allow-list gate on.
	HasAllowList bool
	// IssuedAtCutoff refuses a credential issued before this time (the
	// #319-style lifecycle gate); the cutoff is the gate's configuration
	// and always has a value when HasIssuedAtCutoff is set.
	HasIssuedAtCutoff bool
	IssuedAtCutoff    time.Time
	// Tenants admits these tenants; HasTenants turns the tenant gate on.
	HasTenants bool
	Tenants    map[string]bool
}

// Admit runs the gates for one principal (WMP Core 8.2.2): carried is what
// the principal's own credential carries into them, fromAnchor the values
// configured on the trust anchor that vouches for it. A gate whose input is
// carried nowhere refuses — the principal is not admitted.
func (g *PrincipalGate) Admit(principal Principal, carried, fromAnchor GateInputs) error {
	if g == nil {
		return nil
	}
	if g.HasAllowList && !g.AllowList[principal.Subject] {
		return fmt.Errorf("wmp: %q is not in the allow list", principal.Subject)
	}
	if g.HasIssuedAtCutoff {
		issued := carried.IssuedAt
		if issued.IsZero() {
			// The credential carries no issued-at (a DPoP proof carries
			// none): the anchor's configured value, and none means refuse
			// (8.2.2).
			issued = fromAnchor.IssuedAt
		}
		if issued.IsZero() {
			return fmt.Errorf("wmp: the issued-at gate has no value for %q", principal.Subject)
		}
		if issued.Before(g.IssuedAtCutoff) {
			return fmt.Errorf("wmp: %q's credential predates the cutoff", principal.Subject)
		}
	}
	if g.HasTenants {
		tenant := carried.Tenant
		if tenant == "" {
			tenant = fromAnchor.Tenant
		}
		if tenant == "" {
			return fmt.Errorf("wmp: the tenant gate has no value for %q", principal.Subject)
		}
		if !g.Tenants[tenant] {
			return fmt.Errorf("wmp: tenant %q is not admitted", tenant)
		}
	}
	return nil
}
