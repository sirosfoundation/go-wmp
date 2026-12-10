package schema

import (
	"encoding/json"
	"testing"
)

func TestNewValidator(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}
	if v == nil {
		t.Fatal("validator is nil")
	}
}

func TestValidateSessionCreate(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	// Valid session.create request.
	valid := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "wmp.session.create",
		"params": map[string]interface{}{
			"wmp": map[string]interface{}{
				"version": "0.1",
			},
		},
	}
	data, _ := json.Marshal(valid)
	if err := v.ValidateMethod("wmp.session.create", data); err != nil {
		t.Errorf("valid message failed: %v", err)
	}

	// Invalid: missing params.
	invalid := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "wmp.session.create",
	}
	data, _ = json.Marshal(invalid)
	if err := v.ValidateMethod("wmp.session.create", data); err == nil {
		t.Error("expected error for missing params")
	}
}

func TestValidateFlowStart(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	valid := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      "flow-1",
		"method":  "wmp.flow.start",
		"params": map[string]interface{}{
			"wmp":       map[string]interface{}{"version": "0.1"},
			"flow_type": "oid4vci",
			"flow_id":   "f-001",
		},
	}
	data, _ := json.Marshal(valid)
	if err := v.ValidateMethod("wmp.flow.start", data); err != nil {
		t.Errorf("valid flow.start failed: %v", err)
	}

	// Missing flow_type.
	invalid := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      "flow-1",
		"method":  "wmp.flow.start",
		"params": map[string]interface{}{
			"wmp":     map[string]interface{}{"version": "0.1"},
			"flow_id": "f-001",
		},
	}
	data, _ = json.Marshal(invalid)
	if err := v.ValidateMethod("wmp.flow.start", data); err == nil {
		t.Error("expected error for missing flow_type")
	}
}

func TestValidateFlowProgress(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	valid := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "wmp.flow.progress",
		"params": map[string]interface{}{
			"wmp":     map[string]interface{}{"version": "0.1"},
			"flow_id": "f-001",
			"step":    "metadata_fetched",
			"payload": map[string]interface{}{
				"issuer_metadata": map[string]interface{}{},
			},
		},
	}
	data, _ := json.Marshal(valid)
	if err := v.ValidateMethod("wmp.flow.progress", data); err != nil {
		t.Errorf("valid flow.progress failed: %v", err)
	}
}

func TestValidateResolve(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	valid := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      "r-1",
		"method":  "wmp.resolve",
		"params": map[string]interface{}{
			"wmp":  map[string]interface{}{"version": "0.1"},
			"type": "vctm",
			"uri":  "https://example.com/vctm/pid",
		},
	}
	data, _ := json.Marshal(valid)
	if err := v.ValidateMethod("wmp.resolve", data); err != nil {
		t.Errorf("valid resolve failed: %v", err)
	}
}

func TestValidateUnknownMethod(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	// Unknown method should pass (no schema).
	data := []byte(`{"jsonrpc":"2.0","method":"unknown","id":1}`)
	if err := v.ValidateMethod("unknown", data); err != nil {
		t.Errorf("unknown method should not error: %v", err)
	}
}

func TestMethodSchemas(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	methods := v.MethodSchemas()
	if len(methods) == 0 {
		t.Error("expected at least one method schema")
	}

	// Should include key methods.
	found := make(map[string]bool)
	for _, m := range methods {
		found[m] = true
	}
	for _, want := range []string{"wmp.session.create", "wmp.flow.start", "wmp.resolve"} {
		if !found[want] {
			t.Errorf("missing method schema for %s", want)
		}
	}
}

func TestValidateMessageAckReason(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	// A rejected ack with a reason (WMP Core 5.3, spec #62): the status
	// enum admits "rejected" and the reason carries the event_reason fields.
	valid := []byte(`{"jsonrpc":"2.0","method":"wmp.message.ack","params":{"wmp":{"version":"0.1","session_id":"ses-abc123"},"message_ids":["msg-1"],"status":"rejected","reason":{"code":"decryption_failed","text":"Recipient could not decrypt the message"}}}`)
	if err := v.ValidateMethod("wmp.message.ack", valid); err != nil {
		t.Errorf("rejected ack with reason rejected: %v", err)
	}

	// A reason without a code is not an event_reason object.
	noCode := []byte(`{"jsonrpc":"2.0","method":"wmp.message.ack","params":{"wmp":{"version":"0.1"},"message_ids":["msg-1"],"status":"failed","reason":{"text":"no code"}}}`)
	if err := v.ValidateMethod("wmp.message.ack", noCode); err == nil {
		t.Error("reason without code must be refused")
	}

	// An unknown status is still refused.
	badStatus := []byte(`{"jsonrpc":"2.0","method":"wmp.message.ack","params":{"wmp":{"version":"0.1"},"message_ids":["msg-1"],"status":"seen"}}`)
	if err := v.ValidateMethod("wmp.message.ack", badStatus); err == nil {
		t.Error("unknown status must be refused")
	}
}

func TestValidateSessionCreateResponse(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}

	valid := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]interface{}{
			"wmp": map[string]interface{}{
				"version": "0.1",
			},
			"capabilities": map[string]interface{}{},
		},
	}
	data, _ := json.Marshal(valid)
	if err := v.ValidateResponse("wmp.session.create", data); err != nil {
		t.Errorf("valid response failed: %v", err)
	}
}

func TestWithStrict(t *testing.T) {
	v, err := NewValidator(WithStrict(true))
	if err != nil {
		t.Fatalf("NewValidator error: %v", err)
	}

	if err := v.ValidateMethod("unknown.method", []byte(`{}`)); err == nil {
		t.Error("expected error for unknown method in strict mode")
	}
	if err := v.ValidateResponse("unknown.method", []byte(`{}`)); err == nil {
		t.Error("expected error for unknown response in strict mode")
	}
}

func TestValidateMetadata(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator error: %v", err)
	}
	valid := map[string]interface{}{
		"version": "0.1",
	}
	data, _ := json.Marshal(valid)
	if err := v.ValidateMetadata(data); err != nil {
		t.Errorf("valid metadata failed: %v", err)
	}

	if err := v.ValidateMetadata([]byte(`{`)); err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestSchemaCaching(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator error: %v", err)
	}
	data := []byte(`{"jsonrpc":"2.0","id":1,"method":"wmp.session.create","params":{"wmp":{"version":"0.1"}}}`)
	if err := v.ValidateMethod("wmp.session.create", data); err != nil {
		t.Fatalf("first validation failed: %v", err)
	}
	if err := v.ValidateMethod("wmp.session.create", data); err != nil {
		t.Fatalf("second validation (cached) failed: %v", err)
	}
}

func sessionCreateWithCaps(t *testing.T, caps map[string]interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "wmp.session.create",
		"params": map[string]interface{}{
			"wmp":                  map[string]interface{}{"version": "0.1"},
			"capabilities_offered": caps,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The transaction_data capability (OpenID4x profile, Section 2.3) is defined,
// not just tolerated through the generic custom-capability fallback: a typo in
// a member name or a version of 0 is rejected.
func TestValidateTransactionDataCapability(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		caps  map[string]interface{}
		valid bool
	}{
		{"version 1", map[string]interface{}{"transaction_data": map[string]interface{}{"versions": []int{1}}}, true},
		{"with hash algs", map[string]interface{}{"transaction_data": map[string]interface{}{"versions": []int{1}, "hash_algs": []string{"sha-256"}}}, true},
		{"no versions", map[string]interface{}{"transaction_data": map[string]interface{}{}}, false},
		{"empty versions", map[string]interface{}{"transaction_data": map[string]interface{}{"versions": []int{}}}, false},
		{"version zero", map[string]interface{}{"transaction_data": map[string]interface{}{"versions": []int{0}}}, false},
		{"unknown member", map[string]interface{}{"transaction_data": map[string]interface{}{"versions": []int{1}, "hash_alg": "sha-256"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := v.ValidateMethod("wmp.session.create", sessionCreateWithCaps(t, c.caps))
			if c.valid && err != nil {
				t.Fatalf("want valid, got %v", err)
			}
			if !c.valid && err == nil {
				t.Fatal("want invalid, got nil")
			}
		})
	}
}

func TestValidateFlowCompleteEngineBlind(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}
	complete := func(result string) []byte {
		return []byte(`{"jsonrpc":"2.0","method":"wmp.flow.complete","params":{"wmp":{"version":"0.1"},"flow_id":"f1","result":` + result + `}}`)
	}
	aux := `{"auxiliary_data":[{"type":"hash_commitment","opening":"00112233445566778899aabbccddeeff"}]}`
	for _, ok := range []string{
		`{"credentials":[{"format":"mso_mdoc"}],"credential_response_encrypted":true,"refresh_token":"rt"}`,
		`{"credentials":[{"format":"mso_mdoc","credential":"x"}],"credential_metadata":{"display":[]}}`,
		`{"credential_count":1}`,
		`{"transaction_id":"tx","interval":5}`,
		`{"response_jwe":"h..iv.ct.tag"}`,
	} {
		if err := v.ValidateMethod("wmp.flow.complete", complete(ok)); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"credential_metadata":` + aux + `}`,
		`{"credential_metadata":{"display":[],"auxiliary_data":[{"type":"hash_commitment","opening":"x"}]}}`,
		`{"credential_response_encrypted":true,"credential_metadata":` + aux + `}`,
		`{"credential_response_encrypted":true,"credential_metadata":{"display":[]}}`,
		`{"credential_response_encrypted":true,"credentials":[{"credential":"x"}]}`,
		`{"redacted_members":["credential_metadata"]}`,
		`{"transaction_id":"tx","credential_count":1}`,
		`{"credential_count":0}`,
		`{"credential_count":1,"credentials":[{"credential":"x"}]}`,
		`{"transaction_id":"tx","credential_metadata":{}}`,
		`{"response_jwe":"h.k.iv.ct.tag","vp_token":"x"}`,
		`{"response_jwe":"a.b"}`,
		`{"interval":5}`,
		`{"credential_count":1,"interval":5}`,
	} {
		if err := v.ValidateMethod("wmp.flow.complete", complete(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestValidateResolveResponseVCTM(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}
	resp := func(result string) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"result":{"wmp":{"version":"0.1"},"type":"vctm","uri":"https://c.example/id",` + result + `}}`)
	}
	for _, ok := range []string{
		`"metadata":{"vct":"https://c.example/id","name":"N","display":[],"claims":[],"schema":{}}`,
		`"metadata":null`,
		`"metadata":{"vct":"v","extends":"x"}`, // Core 9.5: schemas are open
	} {
		if err := v.ValidateResponse("wmp.resolve", resp(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`"metadata":{"name":"N"}`,
		`"metadata":[]`,
		`"content_type":"application/vctm+json","body":{"vct":"v"}`,
	} {
		if err := v.ValidateResponse("wmp.resolve", resp(bad)); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

// The embedded match-result.json backs ValidateMatchResult: the closed set
// of a match flow's result — satisfiable, satisfiable_query_ids and code
// only, code exactly when satisfiable is false (WMP OpenID4x 3.3.2, 3.3.3,
// spec #30). The caller selects it by the flow type it recorded for the
// flow_id, never by the result's members.
func TestValidateMatchResultSchema(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() error: %v", err)
	}
	for _, ok := range []string{
		`{"satisfiable":true}`,
		`{"satisfiable":true,"satisfiable_query_ids":["q1","q2"]}`,
		`{"satisfiable":false,"code":"no_match"}`,
	} {
		if err := v.ValidateMatchResult([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{}`,                                     // a match result cannot omit satisfiable
		`{"satisfiable":"yes"}`,                  // not a boolean
		`{"satisfiable":true,"code":"no_match"}`, // code exactly when satisfiable is false
		`{"satisfiable":false}`,                  // ...and never without it
		`{"satisfiable":true,"credentials":[]}`,  // nothing but the closed set can ride along
		`{"satisfiable":true,"text":"hi"}`,
		`{"satisfiable":true,"satisfiable_query_ids":["q1","q1"]}`,
	} {
		if err := v.ValidateMatchResult([]byte(bad)); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
