package openid4x

import (
	"encoding/json"
	"testing"
)

// The members are additive: absent stays absent, and deferred=false is sent.
func TestSignSubFlowParams_CredentialResponseEncryptionAbsent(t *testing.T) {
	b, err := json.Marshal(SignSubFlowParams{Action: "generate_proof"})
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"credential_response_encryption", "jwe", "deferred"} {
		if _, ok := wire[k]; ok {
			t.Errorf("%s must be omitted: %s", k, b)
		}
	}
}

func TestSignSubFlowParams_CredentialResponseEncryptionRoundTrip(t *testing.T) {
	no := false
	in := SignSubFlowParams{
		Action:                       "generate_proof",
		CredentialResponseEncryption: &CredentialResponseEncryption{Alg: "ECDH-ES", Enc: "A256GCM", Required: false},
	}
	b, _ := json.Marshal(in)
	var wire struct {
		CRE map[string]any `json:"credential_response_encryption"`
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.CRE["required"] != false || wire.CRE["alg"] != "ECDH-ES" || wire.CRE["enc"] != "A256GCM" {
		t.Errorf("required=false must be sent explicitly: %s", b)
	}

	dec := SignSubFlowParams{Action: "decrypt_credential_response", JWE: "a.b.c.d.e", Deferred: &no}
	b, _ = json.Marshal(dec)
	var back SignSubFlowParams
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.JWE != "a.b.c.d.e" || back.Deferred == nil || *back.Deferred {
		t.Errorf("round trip lost jwe/deferred=false: %s", b)
	}
	var wire2 map[string]json.RawMessage
	_ = json.Unmarshal(b, &wire2)
	if string(wire2["deferred"]) != "false" {
		t.Errorf("deferred=false must be on the wire: %s", b)
	}
}

// required is true when the issuer requires encryption, or when the
// configuration's auxiliary_data_supported.to_wallet lists a type whose
// entries carry a Secret Value; otherwise false and the client may decline
// the key (WMP OpenID4x 3.1.5.1, spec #32).
func TestCredentialResponseEncryptionRequired(t *testing.T) {
	cases := []struct {
		name           string
		issuerRequires bool
		toWallet       []json.RawMessage
		want           bool
	}{
		{"issuer requires encryption", true, nil, true},
		{"a secret-value type on to_wallet", false, []json.RawMessage{
			json.RawMessage(`{"type":"hash_commitment","alg":"sha-256","path":"/credential","required":true}`),
		}, true},
		{"a secret-value type among others", false, []json.RawMessage{
			json.RawMessage(`{"type":"display"}`),
			json.RawMessage(`{"type":"hash_commitment","alg":"sha-256","path":"/credential"}`),
		}, true},
		{"no secret-value type", false, []json.RawMessage{
			json.RawMessage(`{"type":"display","required":true}`),
		}, false},
		{"no to_wallet entries", false, nil, false},
		{"entries without a usable type", false, []json.RawMessage{
			json.RawMessage(`{"alg":"sha-256"}`),
			json.RawMessage(`"hash_commitment"`),
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CredentialResponseEncryptionRequired(tc.issuerRequires, tc.toWallet); got != tc.want {
				t.Fatalf("required = %v, want %v", got, tc.want)
			}
		})
	}
}

// crv_values_supported: absent or empty means ["P-256"], so a request that
// predates the member keeps its meaning (WMP OpenID4x 3.1.5.1).
func TestCredentialResponseEncryptionCrvValues(t *testing.T) {
	if got := (&CredentialResponseEncryption{}).CrvValues(); len(got) != 1 || got[0] != "P-256" {
		t.Fatalf("default = %v, want [P-256]", got)
	}
	var none *CredentialResponseEncryption
	if got := none.CrvValues(); len(got) != 1 || got[0] != "P-256" {
		t.Fatalf("nil receiver default = %v, want [P-256]", got)
	}
	cre := &CredentialResponseEncryption{CrvValuesSupported: []string{"P-384", "P-256"}}
	if got := cre.CrvValues(); len(got) != 2 || got[0] != "P-384" || got[1] != "P-256" {
		t.Fatalf("crv values = %v, want the server's order", got)
	}
}

// The typed member keeps every sub-member of the engine-blind design (WMP
// OpenID4x 3.1.5.1, spec #32): an orchestrator that decodes SignSubFlowParams
// and re-encodes it must not lose crv_values_supported on the way.
func TestCredentialResponseEncryptionSubMemberRoundTrip(t *testing.T) {
	in := json.RawMessage(`{"alg":"ECDH-ES","enc":"A256GCM","required":true,"crv_values_supported":["P-256","P-384"]}`)
	var cre CredentialResponseEncryption
	if err := json.Unmarshal(in, &cre); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(cre)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(in) {
		t.Fatalf("round trip %s, want %s", out, in)
	}
}
