package wmp

import (
	"fmt"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp/jcs"
)

// challengeSignature is the object a challenge-response signature signs
// (WMP Core 4.4.3). ChallengeSignaturePayload emits it in RFC 8785 form.
type challengeSignature struct {
	Challenge string `json:"challenge"`
	SessionID string `json:"session_id"`
	Sender    string `json:"sender"`
	Timestamp string `json:"timestamp"`
}

// ChallengeSignaturePayload returns the payload M that a challenge-response
// signature signs (WMP Core 4.4.3): the challenge, the session it is bound
// to, the sender's identifier and the signing timestamp, serialized in the
// RFC 8785 (JCS) form the section's signature construction requires. The
// session_id binding prevents replay of the signature to a different session.
// The caller builds the detached JWS of section 5.4 over exactly these bytes —
// the same role Invitation.SigningPayload plays for invitations.
func ChallengeSignaturePayload(challenge, sessionID, sender string, timestamp time.Time) ([]byte, error) {
	if challenge == "" || sessionID == "" || sender == "" {
		return nil, fmt.Errorf("wmp: challenge signature payload needs a challenge, session_id and sender")
	}
	if timestamp.IsZero() {
		return nil, fmt.Errorf("wmp: challenge signature payload needs a timestamp")
	}
	return jcs.Marshal(challengeSignature{
		Challenge: challenge,
		SessionID: sessionID,
		Sender:    sender,
		Timestamp: timestamp.UTC().Format(time.RFC3339),
	})
}

// ResponderAuthPayload returns the signature payload for the responder's
// own auth in a session create result (WMP Core 4.4.5): the initiator MAY
// include a nonce in wmp.session.create params, and the responder signs it
// in its auth response as the 4.4.3 object — the nonce as
// challenge, the responder's identifier as sender, and the result's
// wmp.timestamp as timestamp. The result MUST carry a wmp.timestamp for the
// responder to sign.
func ResponderAuthPayload(nonce, responderID string, result *SessionCreateResult) ([]byte, error) {
	if result == nil {
		return nil, fmt.Errorf("wmp: no session create result")
	}
	if result.WMP.SessionID == "" {
		return nil, fmt.Errorf("wmp: session create result carries no session_id")
	}
	if result.WMP.Timestamp == nil {
		return nil, fmt.Errorf("wmp: session create result carries no wmp.timestamp to sign")
	}
	return ChallengeSignaturePayload(nonce, result.WMP.SessionID, responderID, *result.WMP.Timestamp)
}
