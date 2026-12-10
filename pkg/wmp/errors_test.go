package wmp

import "testing"

// specErrorTable is the error table of WMP Core 3.8 (spec #91): every code
// the base protocol and the wmp profile define, with its fixed message.
// -31021 is reserved and deliberately absent.
var specErrorTable = map[int]string{
	-32700: "Parse error",
	-32600: "Invalid Request",
	-32601: "Method not found",
	-32602: "Invalid params",
	-32603: "Internal error",
	-31000: "Session not found",
	-31001: "Session expired",
	-31002: "Not authorized",
	-31003: "Encryption required",
	-31004: "MLS error",
	-31005: "Capability not supported",
	-31006: "Flow error",
	-31007: "Rate limited",
	-31008: "Participant not found",
	-31009: "Evidence required",
	-31010: "Signature invalid",
	-31011: "Timestamp invalid",
	-31012: "Identity assertion invalid",
	-31013: "Version not supported",
	-31014: "Queue full",
	-31015: "Delegation invalid",
	-31016: "Consignment mode unsupported",
	-31017: "Assurance level unsupported",
	-31018: "Policy unsupported",
	-31019: "Plaintext hash mismatch",
	-31020: "Issuer not entitled",
	-31022: "Group not found",
}

// wmpErrorConstants is every WMP-range error constant this package defines,
// so the tests can walk them (Go constants cannot be reflected on).
var wmpErrorConstants = map[int]string{
	ErrSessionNotFound:            "ErrSessionNotFound",
	ErrSessionExpired:             "ErrSessionExpired",
	ErrNotAuthorized:              "ErrNotAuthorized",
	ErrEncryptionRequired:         "ErrEncryptionRequired",
	ErrMLSError:                   "ErrMLSError",
	ErrCapabilityNotSupported:     "ErrCapabilityNotSupported",
	ErrFlowError:                  "ErrFlowError",
	ErrRateLimited:                "ErrRateLimited",
	ErrParticipantNotFound:        "ErrParticipantNotFound",
	ErrEvidenceRequired:           "ErrEvidenceRequired",
	ErrSignatureInvalid:           "ErrSignatureInvalid",
	ErrTimestampInvalid:           "ErrTimestampInvalid",
	ErrIdentityAssertionInvalid:   "ErrIdentityAssertionInvalid",
	ErrVersionNotSupported:        "ErrVersionNotSupported",
	ErrQueueFull:                  "ErrQueueFull",
	ErrDelegationInvalid:          "ErrDelegationInvalid",
	ErrConsignmentModeUnsupported: "ErrConsignmentModeUnsupported",
	ErrAssuranceLevelUnsupported:  "ErrAssuranceLevelUnsupported",
	ErrPolicyUnsupported:          "ErrPolicyUnsupported",
	ErrPlaintextHashMismatch:      "ErrPlaintextHashMismatch",
	ErrIssuerNotEntitled:          "ErrIssuerNotEntitled",
	ErrGroupNotFound:              "ErrGroupNotFound",
}

// The constants match WMP Core 3.8's table exactly (spec #91): every
// WMP-range constant is in -31000..-31099 and appears in the table with the
// spec's message; nothing outside the table is defined; and -31021 stays
// reserved — no constant may hold it and it has no message.
func TestErrorConstantsMatchSpecTable(t *testing.T) {
	for code, want := range specErrorTable {
		if got := ErrorMessage(code); got != want {
			t.Errorf("ErrorMessage(%d) = %q, want %q", code, got, want)
		}
	}
	for code, name := range wmpErrorConstants {
		if code < ErrCodeMin || code > ErrCodeMax {
			t.Errorf("%s = %d is outside the WMP error range %d..%d", name, code, ErrCodeMin, ErrCodeMax)
		}
		if code == ReservedErrorCode {
			t.Errorf("%s = %d holds the reserved code", name, code)
		}
		msg, inTable := specErrorTable[code]
		if !inTable {
			t.Errorf("%s = %d is not in the WMP Core 3.8 table", name, code)
			continue
		}
		if got := ErrorMessage(code); got != msg {
			t.Errorf("ErrorMessage(%s) = %q, want %q", name, got, msg)
		}
	}
	if _, inTable := specErrorTable[ReservedErrorCode]; inTable {
		t.Errorf("the reserved code %d must not be in the table", ReservedErrorCode)
	}
	if got := ErrorMessage(ReservedErrorCode); got != "Unknown error" {
		t.Errorf("ErrorMessage(%d) = %q, want no message (\"Unknown error\")", ReservedErrorCode, got)
	}
}

func TestErrorMessage(t *testing.T) {
	tests := []struct {
		code int
		want string
	}{
		{ErrSessionNotFound, "Session not found"},
		{ErrSessionExpired, "Session expired"},
		{ErrNotAuthorized, "Not authorized"},
		{ErrEncryptionRequired, "Encryption required"},
		{ErrMLSError, "MLS error"},
		{ErrCapabilityNotSupported, "Capability not supported"},
		{ErrFlowError, "Flow error"},
		{ErrRateLimited, "Rate limited"},
		{ErrParticipantNotFound, "Participant not found"},
		{ErrEvidenceRequired, "Evidence required"},
		{ErrSignatureInvalid, "Signature invalid"},
		{ErrTimestampInvalid, "Timestamp invalid"},
		{ErrIdentityAssertionInvalid, "Identity assertion invalid"},
		{ErrVersionNotSupported, "Version not supported"},
		{ErrQueueFull, "Queue full"},
		{ErrDelegationInvalid, "Delegation invalid"},
		{ErrConsignmentModeUnsupported, "Consignment mode unsupported"},
		{ErrAssuranceLevelUnsupported, "Assurance level unsupported"},
		{ErrPolicyUnsupported, "Policy unsupported"},
		{ErrPlaintextHashMismatch, "Plaintext hash mismatch"},
		{ErrIssuerNotEntitled, "Issuer not entitled"},
		{ErrGroupNotFound, "Group not found"},
		{ErrParseError, "Parse error"},
		{ErrInvalidRequest, "Invalid Request"},
		{ErrMethodNotFound, "Method not found"},
		{ErrInvalidParams, "Invalid params"},
		{ErrInternalError, "Internal error"},
		{999999, "Unknown error"},
	}
	for _, tt := range tests {
		if got := ErrorMessage(tt.code); got != tt.want {
			t.Errorf("ErrorMessage(%d) = %q, want %q", tt.code, got, tt.want)
		}
	}
}
