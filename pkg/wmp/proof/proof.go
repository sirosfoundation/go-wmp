// Package proof implements the per-request proof for HTTPS sessions of WMP
// Core section 4.4.8: a compact JWS, modelled on DPoP (RFC 9449), that binds
// one HTTP request to one WMP session and proves possession of the key the
// session was authenticated with.
//
// A client makes proofs with a Creator and sends each one as
// "Authorization: DPoP <proof>". A server checks them with a Verifier.
package proof

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

const (
	// Type is the "typ" header parameter of a proof.
	Type = "wmp-proof+jwt"
	// Scheme is the Authorization scheme a proof is sent under.
	Scheme = "DPoP"
	// ProofHeader is the HTTP header that carries the proof in the RFC 9449
	// form (section 4.1): the proof in this header, the access token it is
	// presented with in Authorization under Scheme.
	ProofHeader = "DPoP"
	// DefaultSkew is the default clock-skew tolerance (WMP Core section 8.5.1).
	DefaultSkew = 30 * time.Second
)

// JWS algorithms of a proof, from the algorithm registry of WMP Core
// section 5.4a. Every identifier is fully specified — the identifier plus
// the key parameters determine the cryptographic operations (RFC 9864
// section 1) — except AlgEdDSA, which this package keeps for Ed25519 keys
// only: the wire format proofs already carry, and the one legacy name the
// registry still lists.
const (
	AlgES256 = "ES256"
	AlgES384 = "ES384"
	AlgES512 = "ES512"
	// AlgEdDSA is the polymorphic JOSE name RFC 8037 section 3.1 gives
	// both Edwards curves. WMP Core section 5.4a calls it legacy; this
	// package maps only an Ed25519 key to it and never accepts it for an
	// Ed448 key: the identifier alone would not say which curve signed,
	// which is exactly what RFC 9864's fully-specified names exist to fix.
	AlgEdDSA = "EdDSA"
	// AlgEd448 is the fully-specified JOSE identifier of an Ed448 key
	// (RFC 9864 section 4.1.1; WMP Core section 5.4a). The legacy form
	// is "EdDSA" with "crv" "Ed448" (RFC 8037 section 2), which a proof
	// header cannot express: it carries no "crv" member.
	AlgEd448 = "Ed448"
	// The ML-DSA identifiers of RFC 9964 section 8.1.4 (WMP Core
	// section 5.4a). The alg names the parameter set (FIPS 204 Table 1):
	// an ML-DSA-44 key signs no other algorithm, and the sizes follow the
	// set — an ML-DSA-87 signature is 4,627 bytes, so nothing on this
	// surface may assume a fixed signature size.
	AlgMLDSA44 = "ML-DSA-44"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

var b64 = base64.RawURLEncoding.Strict()

// Claims is the payload of a proof.
type Claims struct {
	// Method is "htm": the HTTP request method.
	Method string
	// URL is "htu": the HTTP request URI without query and fragment.
	URL string
	// IssuedAt is "iat" in unix seconds.
	IssuedAt int64
	// ID is "jti": the unique identifier of this proof.
	ID string
	// SessionID is "sid": the WMP session the proof is bound to. Empty for
	// the proof of a wmp.session.create, which carries no "sid".
	SessionID string
	// TokenHash is "ath": the base64url SHA-256 of the access token the
	// request also carries (RFC 9449 section 4.2). Empty when there is none.
	TokenHash string
}

// canonical returns the JCS (RFC 8785) serialisation of the claims.
func (c Claims) canonical() ([]byte, error) {
	var b []byte
	b = append(b, '{')
	if c.TokenHash != "" {
		b = appendMember(b, "ath", c.TokenHash)
		b = append(b, ',')
	}
	b = appendMember(b, "htm", c.Method)
	b = append(b, ',')
	b = appendMember(b, "htu", c.URL)
	b = append(b, `,"iat":`...)
	b = strconv.AppendInt(b, c.IssuedAt, 10)
	b = append(b, ',')
	b = appendMember(b, "jti", c.ID)
	if c.SessionID != "" {
		b = append(b, ',')
		b = appendMember(b, "sid", c.SessionID)
	}
	b = append(b, '}')
	for _, s := range []string{c.TokenHash, c.Method, c.URL, c.ID, c.SessionID} {
		if !utf8.ValidString(s) {
			return nil, errors.New("proof: claim is not valid UTF-8")
		}
	}
	return b, nil
}

func appendMember(b []byte, name, value string) []byte {
	b = append(b, '"')
	b = append(b, name...)
	b = append(b, '"', ':')
	return appendJCSString(b, value)
}

// appendJCSString appends s as a JSON string in the RFC 8785 form: only the
// quote, the backslash and the C0 controls are escaped.
func appendJCSString(b []byte, s string) []byte {
	const hexDigits = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c == '\b':
			b = append(b, '\\', 'b')
		case c == '\t':
			b = append(b, '\\', 't')
		case c == '\n':
			b = append(b, '\\', 'n')
		case c == '\f':
			b = append(b, '\\', 'f')
		case c == '\r':
			b = append(b, '\\', 'r')
		case c < 0x20:
			b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
		default:
			b = append(b, c)
		}
	}
	return append(b, '"')
}

// Signer signs the JWS signing input of a proof.
type Signer interface {
	// Algorithm is the JWS "alg" of the signatures Sign makes.
	Algorithm() string
	// Sign returns the JWS signature over input: for ECDSA the fixed-width
	// R||S form of RFC 7518 section 3.4, for every other algorithm the
	// signature of the input itself (RFC 7515's JWS Signature).
	Sign(input []byte) ([]byte, error)
}

type keySigner struct {
	alg string
	key crypto.Signer
}

// NewSigner returns a Signer for a key of the registry of WMP Core
// section 5.4a that this package implements: an ECDSA key on P-256,
// P-384 or P-521, an Ed25519 key, an Ed448 key (go-cryptoutil/ed448) or
// an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key (Go 1.27's crypto/mldsa).
// The key may live in hardware: only crypto.Signer is used.
func NewSigner(key crypto.Signer) (Signer, error) {
	if key == nil {
		return nil, errors.New("proof: nil key")
	}
	alg, err := algorithmFor(key.Public())
	if err != nil {
		return nil, err
	}
	return keySigner{alg: alg, key: key}, nil
}

func (s keySigner) Algorithm() string { return s.alg }

func (s keySigner) Sign(input []byte) ([]byte, error) {
	switch s.alg {
	case AlgES256, AlgES384, AlgES512:
		h, size := ecParams(s.alg)
		hh := h.New()
		hh.Write(input)
		der, err := s.key.Sign(rand.Reader, hh.Sum(nil), h)
		if err != nil {
			return nil, err
		}
		return derToRaw(der, size)
	}
	// Every other algorithm signs the input itself, and nothing may ask
	// for a prehashed or contextual variant: RFC 8037 section 3.1.1 signs
	// the JWS signing input as the message with pure EdDSA, and RFC 9964
	// section 5 requires the ML-DSA ctx parameter to be the empty string.
	// crypto.Hash(0) selects exactly that form on every signer this
	// package knows — the zero hash means "sign the message itself" to
	// Ed25519, to go-cryptoutil/ed448 (which refuses any other opts) and
	// to ML-DSA (whose Sign takes the empty context for it).
	return s.key.Sign(rand.Reader, input, crypto.Hash(0))
}

// algorithmFor returns the JWS algorithm the registry of WMP Core
// section 5.4a gives pub. One key fits exactly one algorithm, so the
// proof header's "alg" and the key must agree; an identifier the key does
// not fit is refused, never fallen back from (section 5.4a: "it MUST
// refuse what it does not support, MUST NOT silently fall back").
func algorithmFor(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return AlgES256, nil
		case elliptic.P384():
			return AlgES384, nil
		case elliptic.P521():
			return AlgES512, nil
		}
		return "", errors.New("proof: unsupported curve")
	case ed25519.PublicKey:
		return AlgEdDSA, nil
	case ed448.PublicKey:
		return AlgEd448, nil
	case *mldsa.PublicKey:
		return mldsaAlgorithm(k)
	}
	return "", fmt.Errorf("proof: unsupported key type %T", pub)
}

// mldsaAlgorithm names the parameter set of an ML-DSA key. RFC 9964
// section 3 requires an AKP key's "alg" to name it, and the identifier
// alone carries the set (FIPS 204): an ML-DSA-44 key signs no other
// algorithm.
func mldsaAlgorithm(pub *mldsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("proof: nil ML-DSA key")
	}
	switch pub.Parameters() {
	case mldsa.MLDSA44():
		return AlgMLDSA44, nil
	case mldsa.MLDSA65():
		return AlgMLDSA65, nil
	case mldsa.MLDSA87():
		return AlgMLDSA87, nil
	}
	return "", errors.New("proof: unknown ML-DSA parameter set")
}

// ecParams returns the hash and the coordinate size of an ECDSA algorithm.
func ecParams(alg string) (crypto.Hash, int) {
	switch alg {
	case AlgES384:
		return crypto.SHA384, 48
	case AlgES512:
		return crypto.SHA512, 66
	}
	return crypto.SHA256, 32
}

func newHash(h crypto.Hash) hash.Hash {
	switch h {
	case crypto.SHA384:
		return sha512.New384()
	case crypto.SHA512:
		return sha512.New()
	}
	return sha256.New()
}

// Creator makes proofs for one key.
type Creator struct {
	// Signer signs the proofs. Required.
	Signer Signer
	// Chain is the certificate chain of the key, leaf first, placed in the
	// "x5c" header. Set it for sessions authenticated with x5c.
	Chain []*x509.Certificate
	// KeyID is the DID Document key id placed in the "kid" header. Set it,
	// instead of Chain, for sessions authenticated with signed_challenge.
	KeyID string
	// Now returns the current time. Default time.Now.
	Now func() time.Time
}

// Request names the HTTP request a proof is made for.
type Request struct {
	// Method is the HTTP method.
	Method string
	// URL is the request URL. Its query and fragment are left out of "htu".
	URL string
	// SessionID is the WMP session of the request. It is empty only for a
	// wmp.session.create, whose proof carries no "sid".
	SessionID string
	// AccessToken is the bearer token the request also carries (the dpop
	// auth type); its hash becomes "ath". Empty when there is none.
	AccessToken string
}

// Proof returns a compact JWS proof for req.
func (c *Creator) Proof(req Request) (string, error) {
	if c.Signer == nil {
		return "", errors.New("proof: no signer")
	}
	if (len(c.Chain) == 0) == (c.KeyID == "") {
		return "", errors.New("proof: exactly one of Chain and KeyID is required")
	}
	if req.Method == "" {
		return "", errors.New("proof: method is required")
	}
	htu, err := normalizeURL(req.URL, true)
	if err != nil {
		return "", err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	claims := Claims{
		Method:    req.Method,
		URL:       htu,
		IssuedAt:  now().Unix(),
		ID:        hex.EncodeToString(id),
		SessionID: req.SessionID,
		TokenHash: tokenHash(req.AccessToken),
	}
	payload, err := claims.canonical()
	if err != nil {
		return "", err
	}

	header := map[string]any{"alg": c.Signer.Algorithm(), "typ": Type}
	if c.KeyID != "" {
		header["kid"] = c.KeyID
	} else {
		x5c := make([]string, len(c.Chain))
		for i, cert := range c.Chain {
			x5c[i] = base64.StdEncoding.EncodeToString(cert.Raw)
		}
		header["x5c"] = x5c
	}
	hdr, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hdr) + "." + b64.EncodeToString(payload)
	sig, err := c.Signer.Sign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("proof: sign: %w", err)
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// Authorize sets the Authorization header of r to a proof for it on the
// session sessionID. sessionID is empty only for a wmp.session.create.
func (c *Creator) Authorize(r *http.Request, sessionID string) error {
	p, err := c.Proof(Request{Method: r.Method, URL: r.URL.String(), SessionID: sessionID})
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", Scheme+" "+p)
	return nil
}

// AuthorizeWithToken sets the headers of r to the RFC 9449 form for a request
// that also carries the access token token (section 7.1): the proof in the
// DPoP header, the token in Authorization under the DPoP scheme, and the
// proof's "ath" the hash of the token (section 4.3 step 12). sessionID is
// empty only for a wmp.session.create. A request to a resource server that
// knows the sender-constrained token uses this form; the WMP profile's own
// form (proof alone in Authorization) is Authorize.
func (c *Creator) AuthorizeWithToken(r *http.Request, sessionID, token string) error {
	if token == "" {
		return errors.New("proof: no access token")
	}
	p, err := c.Proof(Request{Method: r.Method, URL: r.URL.String(), SessionID: sessionID, AccessToken: token})
	if err != nil {
		return err
	}
	r.Header.Set(ProofHeader, p)
	r.Header.Set("Authorization", Scheme+" "+token)
	return nil
}

func tokenHash(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return b64.EncodeToString(sum[:])
}

func derToRaw(der []byte, size int) ([]byte, error) {
	r, s, err := parseECDSASignature(der)
	if err != nil {
		return nil, err
	}
	if r.BitLen() > size*8 || s.BitLen() > size*8 {
		return nil, errors.New("proof: signature out of range")
	}
	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])
	return out, nil
}

// FromHeader returns the proof in an Authorization header value. ok is false
// when the value does not use the DPoP scheme.
func FromHeader(authorization string) (proof string, ok bool) {
	scheme, rest, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, Scheme) {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	return rest, rest != ""
}

// FromRequest returns the proof of an HTTP request and the access token it is
// presented with, when there is one. Two wire forms carry a proof:
//
//   - the WMP form (WMP Core section 4.4.8): the proof alone in
//     "Authorization: DPoP <proof>"; there is no token;
//   - the RFC 9449 form (section 7.1): the proof in the DPoP header and the
//     access token in "Authorization: DPoP <token>". This is what a standard
//     RFC 9449 client sends to a protected resource.
//
// A DPoP header takes precedence: its value is the proof, and the token, when
// the request carries one, is the Authorization value under the DPoP scheme
// (a request with no Authorization — a token-endpoint request — carries the
// proof alone). ok is false only when the request carries no proof at all.
func FromRequest(r *http.Request) (compact, token string, ok bool) {
	if dpop := strings.TrimSpace(r.Header.Get(ProofHeader)); dpop != "" {
		token, _ = FromHeader(r.Header.Get("Authorization"))
		return dpop, token, true
	}
	compact, ok = FromHeader(r.Header.Get("Authorization"))
	return compact, "", ok
}

func bigFromBytes(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
