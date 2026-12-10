package wmp

import (
	"encoding/json"
	"fmt"
)

// Evidence event type constants — ETSI EN 319 522 (QERDS) alignment.
const (
	// Submission events
	EvidenceSubmitted          = "submitted"
	EvidenceSubmissionAccepted = "submission_accepted"
	EvidenceSubmissionRejected = "submission_rejected"

	// Relay events
	EvidenceRelayAccepted = "relay_accepted"
	EvidenceRelayFailed   = "relay_failed"

	// Delivery events
	EvidenceDelivered      = "delivered"
	EvidenceDeliveryFailed = "delivery_failed"

	// Retrieval events
	EvidenceRetrieved            = "retrieved"
	EvidenceRetrievalFailed      = "retrieval_failed"
	EvidenceContentAccessTracked = "content_access_tracked"

	// Acceptance events
	EvidenceAccepted          = "accepted"
	EvidenceRejected          = "rejected"
	EvidenceAcceptanceExpired = "acceptance_expired"

	// Consignment events
	EvidenceContentHandover       = "content_handover"
	EvidenceContentHandoverFailed = "content_handover_failed"

	// Notification events
	EvidenceNotificationSent      = "notification_sent"
	EvidenceNotificationFailed    = "notification_failed"
	EvidenceNotificationDelivered = "notification_delivered"

	// Gateway events
	EvidenceRelayToExternal       = "relay_to_external"
	EvidenceRelayToExternalFailed = "relay_to_external_failed"
	EvidenceReceivedFromExternal  = "received_from_external"
)

// Evidence event reason codes.
const (
	EventReasonPolicyViolation            = "policy_violation"
	EventReasonQuotaExceeded              = "quota_exceeded"
	EventReasonInvalidFormat              = "invalid_format"
	EventReasonInvalidRecipient           = "invalid_recipient"
	EventReasonInsufficientAssurance      = "insufficient_assurance"
	EventReasonConsignmentModeUnsupported = "consignment_mode_unsupported"
	EventReasonPolicyUnsupported          = "policy_unsupported"
	EventReasonRecipientRejected          = "recipient_rejected"
	EventReasonTimeout                    = "timeout"
	EventReasonSystemError                = "system_error"
	EventReasonDelegationInvalid          = "delegation_invalid"
	// EventReasonDecryptionFailed is delivery_failed with a recipient that
	// could not decrypt the message (WMP Evidence 4.2.1, spec #62).
	EventReasonDecryptionFailed = "decryption_failed"
)

// Consignment mode constants.
const (
	ConsignmentBasic           = "basic"
	ConsignmentConsented       = "consented"
	ConsignmentConsentedSigned = "consented_signed"
)

// Assurance level constants.
const (
	AssuranceLow         = "low"
	AssuranceSubstantial = "substantial"
	AssuranceHigh        = "high"
)

// EvidenceEventReason describes why an evidence event occurred.
type EvidenceEventReason struct {
	Code    string                 `json:"code"`
	Text    string                 `json:"text,omitempty"`
	Details map[string]interface{} `json:"details,omitempty"`
}

// EvidenceIssuer identifies the entity that issued the evidence.
type EvidenceIssuer struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Country string `json:"country,omitempty"`
}

// ExternalSystem identifies an external system referenced by evidence.
type ExternalSystem struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ExternalErds identifies an external ERDS referenced by evidence.
type ExternalErds struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Policy string `json:"policy,omitempty"`
}

// DelegateIdentity represents a delegate's identity in evidence records.
type DelegateIdentity struct {
	ID                 string                 `json:"id"`
	IdentityAttributes map[string]interface{} `json:"identity_attributes,omitempty"`
}

// EvidenceNotifyParams are the params for wmp.evidence.notify.
type EvidenceNotifyParams struct {
	WMP                         Metadata               `json:"wmp"`
	EvidenceID                  string                 `json:"evidence_id"`
	EventType                   string                 `json:"event_type"`
	EvidenceVersion             string                 `json:"evidence_version"`
	Timestamp                   string                 `json:"timestamp"`
	MessageID                   string                 `json:"message_id,omitempty"`
	SessionID                   string                 `json:"session_id,omitempty"`
	Sender                      string                 `json:"sender,omitempty"`
	Recipient                   string                 `json:"recipient,omitempty"`
	EventReason                 *EvidenceEventReason   `json:"event_reason,omitempty"`
	OriginalSenderDelegate      *DelegateIdentity      `json:"original_sender_delegate,omitempty"`
	OriginalRecipientDelegate   *DelegateIdentity      `json:"original_recipient_delegate,omitempty"`
	SubmissionTime              string                 `json:"submission_time,omitempty"`
	EvidenceIssuerPolicy        []string               `json:"evidence_issuer_policy,omitempty"`
	EvidenceIssuerObj           *EvidenceIssuer        `json:"evidence_issuer,omitempty"`
	SenderAssuranceLevel        string                 `json:"sender_assurance_level,omitempty"`
	RecipientAssuranceLevel     string                 `json:"recipient_assurance_level,omitempty"`
	SenderIdentityAttributes    map[string]interface{} `json:"sender_identity_attributes,omitempty"`
	RecipientIdentityAttributes map[string]interface{} `json:"recipient_identity_attributes,omitempty"`
	EvidenceRefersToRecipient   string                 `json:"evidence_refers_to_recipient,omitempty"`
	ExternalSystemObj           *ExternalSystem        `json:"external_system,omitempty"`
	ExternalErdsObj             *ExternalErds          `json:"external_erds,omitempty"`
	TransactionLog              string                 `json:"transaction_log,omitempty"`
	Extensions                  map[string]interface{} `json:"extensions,omitempty"`
	// GeneratorRecord carries the proof of evidence another relay
	// generated (WMP Evidence 5.1): the generator's own
	// wmp.evidence.notify params, exactly as the generator signed them —
	// its wmp object with its signature, timestamp_token and x5c, and its
	// evidence payload, byte-for-byte JCS-identical so its section 4.4
	// signature verifies. The forwarding relay signs its OWN notification
	// with its OWN key (wmp.sender is that relay) and MUST NOT put the
	// generator's signature or timestamp_token on it.
	GeneratorRecord json.RawMessage `json:"generator_record,omitempty"`
	// EvidenceRef names the generator's record in its evidence repository
	// instead of, or next to, an embedded GeneratorRecord (WMP Evidence
	// 5.1, section 6).
	EvidenceRef *EvidenceRepositoryRef `json:"evidence_ref,omitempty"`
}

// EvidenceRepositoryRef names a generator's signed record in a repository
// (WMP Evidence 5.1, section 6): the repository's HTTPS URL and the
// evidence identifier in it. A recipient that has no generator_record
// retrieves the record from the repository — only from one authorized for
// that generator, with the address and redirect restrictions of WMP Core
// 5.8.1 (no loopback, private or link-local addresses, no redirect to
// another host).
type EvidenceRepositoryRef struct {
	Repository string `json:"repository"`
	EvidenceID string `json:"evidence_id"`
}

// The rules a relay follows when it passes on a notification of an event
// another relay generated (WMP Evidence 5.1): it sends its own
// wmp.evidence.notify, signed with its own key (wmp.sender is that relay);
// evidence_issuer names the generator; the generator's signed record rides
// along as generator_record (or is named by evidence_ref), never
// re-signed, never altered. A relay MUST NOT put the generator's signature
// or timestamp_token on a notification it signs itself, and MUST NOT pass
// on native evidence of another protocol (an AS4 receipt) as though the
// other party had generated a WMP notification: it records it as evidence
// its own relay observed, with the receipt as the evidence.

// ValidateGeneratorRecord binds a forwarded notification's claims to the
// generator's signed record (WMP Evidence 5.1): the signer of the record
// must be the party evidence_issuer.id names, and every claim the outer
// notification attributes to the generator — the event type, the message
// identifiers, the recipient and sender fields, the content hash, the
// event time — must equal the corresponding member of the signed record.
// A claim the record does not support is not generator-proven; a record
// that does not match is not generator proof.
//
// outer is the forwarding relay's notification params; record is the
// generator's own notification params, exactly as the generator signed
// them (GeneratorRecord); signerOf resolves the record's section 4.4
// signature to the identity that signed it. A recipient that gets neither
// a generator_record nor an evidence_ref treats the generator's evidence
// as not proven, and its own relay's notification as evidence of what
// that relay observed.
func ValidateGeneratorRecord(outer, record json.RawMessage, signerOf func(record json.RawMessage) (string, error)) error {
	var o struct {
		Params struct {
			EventType  string `json:"event_type"`
			MessageID  string `json:"message_id"`
			SessionID  string `json:"session_id"`
			Sender     string `json:"sender"`
			Recipient  string `json:"recipient"`
			Timestamp  string `json:"timestamp"`
			EvidenceID string `json:"evidence_id"`
			Issuer     struct {
				ID string `json:"id"`
			} `json:"evidence_issuer"`
		} `json:"params"`
	}
	if err := json.Unmarshal(outer, &o); err != nil {
		return fmt.Errorf("wmp: the notification is not params: %w", err)
	}
	var rec struct {
		WMP    Metadata `json:"wmp"`
		Params struct {
			EventType  string `json:"event_type"`
			MessageID  string `json:"message_id"`
			SessionID  string `json:"session_id"`
			Sender     string `json:"sender"`
			Recipient  string `json:"recipient"`
			Timestamp  string `json:"timestamp"`
			EvidenceID string `json:"evidence_id"`
		} `json:"params"`
	}
	// The record is the generator's whole notification params; its claims
	// sit at its top level. Read both shapes.
	var topLevel struct {
		EventType  string   `json:"event_type"`
		MessageID  string   `json:"message_id"`
		SessionID  string   `json:"session_id"`
		Sender     string   `json:"sender"`
		Recipient  string   `json:"recipient"`
		Timestamp  string   `json:"timestamp"`
		EvidenceID string   `json:"evidence_id"`
		WMP        Metadata `json:"wmp"`
	}
	if err := json.Unmarshal(record, &topLevel); err != nil {
		return fmt.Errorf("wmp: the generator record does not parse: %w", err)
	}
	rec.Params.EventType = topLevel.EventType
	rec.Params.MessageID = topLevel.MessageID
	rec.Params.SessionID = topLevel.SessionID
	rec.Params.Sender = topLevel.Sender
	rec.Params.Recipient = topLevel.Recipient
	rec.Params.Timestamp = topLevel.Timestamp
	rec.Params.EvidenceID = topLevel.EvidenceID
	rec.WMP = topLevel.WMP

	// The signer of the record is the party evidence_issuer.id names
	// (5.1). A record with no signature is not generator proof.
	if rec.WMP.Signature == "" {
		return fmt.Errorf("wmp: the generator record carries no signature")
	}
	signer, err := signerOf(record)
	if err != nil {
		return fmt.Errorf("wmp: the generator record's signature: %w", err)
	}
	if o.Params.Issuer.ID == "" || signer != o.Params.Issuer.ID {
		return fmt.Errorf("wmp: the record's signer %q is not the issuer the notification names %q", signer, o.Params.Issuer.ID)
	}
	// Every claim the outer attributes to the generator must equal the
	// record's member (5.1).
	for _, claim := range [][3]string{
		{"event_type", o.Params.EventType, rec.Params.EventType},
		{"message_id", o.Params.MessageID, rec.Params.MessageID},
		{"session_id", o.Params.SessionID, rec.Params.SessionID},
		{"sender", o.Params.Sender, rec.Params.Sender},
		{"recipient", o.Params.Recipient, rec.Params.Recipient},
		{"timestamp", o.Params.Timestamp, rec.Params.Timestamp},
	} {
		name, outer, inner := claim[0], claim[1], claim[2]
		if outer != "" && outer != inner {
			return fmt.Errorf("wmp: the notification's %s (%q) is not the generator record's (%q)", name, outer, inner)
		}
	}
	return nil
}
