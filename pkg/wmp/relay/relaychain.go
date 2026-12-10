package relay

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/jcs"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/signature"
)

// The relay provenance of WMP Core 5.7: every relay that accepts a
// message appends its entry to wmp.relay_chain ON INTAKE — when it accepts
// the message from the previous hop, before it queues, forwards or
// delivers it — and the relay that delivers to the recipient appends its
// entry too, so every relay that handled the message appears in the
// chain, whatever carries the hop that follows (WMP, or AS4 as
// wmp-edelivery 7.4 describes).
//
// `relay` is the appending relay's own WMP endpoint, as published in its
// configuration, never an endpoint of another protocol (an AS4 endpoint):
// the hop that protocol carries has its own identifiers and receipt.
const (
	// MediaTypeWMPJSON is the media type of a WMP-over-AS4 payload
	// (wmp-edelivery 7.4, provisional): one complete JSON-RPC message,
	// exactly as the sending relay would send it over WMP.
	MediaTypeWMPJSON = "application/wmp+json"
)

// EntryPayload is the relay signing object of WMP Core 5.7: what a relay
// entry's signature covers. It binds the relay's attestation to the message
// content (via the hash) and to the relay's own identity and timestamp,
// while the entry stays compact — the content is not repeated.
type EntryPayload struct {
	ContentHash string `json:"content_hash"`
	Relay       string `json:"relay"`
	RelayID     string `json:"relay_id"`
	Timestamp   string `json:"timestamp"`
	// PreviousChain holds the prior relay entries' signatures, in order,
	// when this is not the first hop — the provenance chain.
	PreviousChain []string `json:"previous_chain,omitempty"`
}

// ContentHash is the content hash of WMP Core 5.7 step 1: the content
// object (params minus wmp, section 5.4's extraction) JCS-canonicalized
// and SHA-256 hashed, base64url without padding.
func ContentHash(params []byte) (string, error) {
	content, err := signature.ContentObject(params)
	if err != nil {
		return "", fmt.Errorf("relay: content object: %w", err)
	}
	canonical, err := jcs.Canonicalize(content)
	if err != nil {
		return "", fmt.Errorf("relay: canonical form: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// SigningPayload returns the payload M the entry's signature covers
// (WMP Core 5.7 steps 1 to 3): the relay signing object of the entry, over
// the content of params, JCS-canonicalized. previousChain holds the prior
// entries' signatures, in order; nil for the first hop.
func SigningPayload(entry wmp.RelayEntry, params []byte, previousChain []string) ([]byte, error) {
	hash, err := ContentHash(params)
	if err != nil {
		return nil, err
	}
	return jcs.Marshal(EntryPayload{
		ContentHash:   hash,
		Relay:         entry.Relay,
		RelayID:       entry.RelayID,
		Timestamp:     entry.Timestamp.UTC().Format("2006-01-02T15:04:05Z07:00"),
		PreviousChain: previousChain,
	})
}

// SignEntry signs a relay chain entry (WMP Core 5.7): the detached JWS of
// section 5.4 over the entry's signing object — the content hash of the
// message's params, the relay's own endpoint and identifier and timestamp,
// and the previous entries' signatures in order. The relay MUST sign its
// entry on every relay-to-relay request and notification, whether or not
// the evidence capability is active, and including over AS4 (8.7.3); the
// signature is OPTIONAL only for a hop between a participant and its
// relay.
func SignEntry(entry *wmp.RelayEntry, params []byte, previousChain []string, signer proof.Signer, opts signature.Options) error {
	payload, err := SigningPayload(*entry, params, previousChain)
	if err != nil {
		return err
	}
	sig, err := signature.Sign(payload, signer, opts)
	if err != nil {
		return err
	}
	entry.Signature = sig
	return nil
}

// AppendIntake appends this relay's entry to the chain on intake (WMP Core
// 5.7): when the relay accepts the message from the previous hop, before it
// queues, forwards or delivers it. endpoint is the relay's own WMP
// endpoint as its configuration publishes it — never an endpoint of
// another protocol (an AS4 endpoint); relayID is its WMP identifier; the
// entry is signed (8.7.3: chain entry signatures are mandatory between
// relays), over the message's content and the previous entries'
// signatures.
func AppendIntake(meta *wmp.Metadata, params []byte, endpoint, relayID string, signer proof.Signer, opts signature.Options) error {
	entry := wmp.RelayEntry{
		Relay:     endpoint,
		RelayID:   relayID,
		Timestamp: time.Now(),
	}
	previous := make([]string, 0, len(meta.RelayChain))
	for _, e := range meta.RelayChain {
		if e.Signature != "" {
			previous = append(previous, e.Signature)
		}
	}
	if err := SignEntry(&entry, params, previous, signer, opts); err != nil {
		return err
	}
	meta.RelayChain = append(meta.RelayChain, entry)
	return nil
}

// VerifyChain verifies every entry of the chain against the message's
// content (WMP Core 5.7): each signed entry's signature must verify over
// its signing object — the content hash, the entry's own relay, identifier
// and timestamp, and the signatures of the entries before it, in order.
//
// The signatures are mandatory between relays (8.7.3): every entry but the
// first — the hop between a participant and its relay, where the signature
// is OPTIONAL (5.7) — must be signed. verify is the section 5.4 JWS
// verifier for the relay signatures (signature.Verifier.Verify).
func VerifyChain(chain []wmp.RelayEntry, params []byte, verify func(sig string, payload []byte) error) error {
	previous := make([]string, 0, len(chain))
	for i, entry := range chain {
		if entry.Signature == "" {
			if i > 0 {
				// A relay-to-relay hop (8.7.3): the signature is
				// mandatory, whatever the evidence capability says.
				return fmt.Errorf("relay: chain entry %d carries no signature", i)
			}
			// The participant hop: unsigned is allowed; nothing to check.
			continue
		}
		payload, err := SigningPayload(entry, params, previous)
		if err != nil {
			return err
		}
		if err := verify(entry.Signature, payload); err != nil {
			return fmt.Errorf("relay: chain entry %d: %w", i, err)
		}
		previous = append(previous, entry.Signature)
	}
	return nil
}
