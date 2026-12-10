package wmp

import (
	"encoding/json"
	"testing"
)

// The generator proof of WMP Evidence 5.1: a relay that passes on a
// notification of an event another relay generated signs its OWN
// notification (wmp.sender is that relay), carries the generator's signed
// record as generator_record, and the record's signer must be the party
// the outer names as evidence_issuer — with every claim the outer
// attributes to the generator equal in the record.
func TestValidateGeneratorRecord(t *testing.T) {
	generatorParams := json.RawMessage(`{
		"wmp": {"version": "0.1", "sender": "x509:san:dns:relay-b.example.eu", "signature": "sig-of-relay-b"},
		"evidence_id": "ev-1",
		"event_type": "delivered",
		"message_id": "msg-1",
		"session_id": "ses-1",
		"sender": "x509:san:dns:alice.example.eu",
		"recipient": "x509:san:dns:bob.example.eu",
		"timestamp": "2026-12-10T08:00:00Z",
		"evidence_issuer": {"id": "x509:san:dns:relay-b.example.eu"}
	}`)
	outerParams := json.RawMessage(`{
		"params": {
			"wmp": {"version": "0.1", "sender": "x509:san:dns:relay-a.example.eu"},
			"evidence_id": "ev-2",
			"event_type": "delivered",
			"message_id": "msg-1",
			"session_id": "ses-1",
			"sender": "x509:san:dns:alice.example.eu",
			"recipient": "x509:san:dns:bob.example.eu",
			"timestamp": "2026-12-10T08:00:00Z",
			"evidence_issuer": {"id": "x509:san:dns:relay-b.example.eu"}
		}
	}`)

	t.Run("the record binds", func(t *testing.T) {
		err := ValidateGeneratorRecord(outerParams, generatorParams, func(json.RawMessage) (string, error) {
			return "x509:san:dns:relay-b.example.eu", nil
		})
		if err != nil {
			t.Fatalf("a matching record: %v", err)
		}
	})

	t.Run("the signer must be the issuer the outer names", func(t *testing.T) {
		err := ValidateGeneratorRecord(outerParams, generatorParams, func(json.RawMessage) (string, error) {
			return "x509:san:dns:relay-evil.example.eu", nil
		})
		if err == nil {
			t.Fatal("a record signed by another party is not generator proof")
		}
	})

	t.Run("a claim the record does not support is not proven", func(t *testing.T) {
		diverted := json.RawMessage(`{
			"params": {
				"wmp": {"version": "0.1", "sender": "x509:san:dns:relay-a.example.eu"},
				"event_type": "delivered",
				"message_id": "msg-OTHER",
				"evidence_issuer": {"id": "x509:san:dns:relay-b.example.eu"}
			}
		}`)
		err := ValidateGeneratorRecord(diverted, generatorParams, func(json.RawMessage) (string, error) {
			return "x509:san:dns:relay-b.example.eu", nil
		})
		if err == nil {
			t.Fatal("a claim the record does not support must be refused")
		}
	})

	t.Run("an unsigned record is not generator proof", func(t *testing.T) {
		unsigned := json.RawMessage(`{"wmp": {"version": "0.1", "sender": "x509:san:dns:relay-b.example.eu"}, "event_type": "delivered"}`)
		err := ValidateGeneratorRecord(outerParams, unsigned, func(json.RawMessage) (string, error) {
			return "x509:san:dns:relay-b.example.eu", nil
		})
		if err == nil {
			t.Fatal("a record without a signature is not generator proof")
		}
	})
}
